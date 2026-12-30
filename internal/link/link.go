// Package link connects routers over QUIC.
//
// QUIC gives us TLS 1.3 with a post-quantum key exchange (X25519MLKEM768),
// stateless retries against spoofed floods, path migration for laptops, and
// both reliable streams (control messages) and datagrams (tunnel cells).
//
// TLS certificates carry no identity here. Both sides sign a value that is
// unique to this TLS session (RFC 5705 exporter) with their hybrid router key.
// Someone in the middle has two different sessions, so the signatures fail.
package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/limit"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/wire"
)

// Every datagram has the same size, whatever it carries.
const (
	FrameHeader = 5
	BodySize    = 1395
	FrameSize   = FrameHeader + BodySize

	KindCell    = 1 // onion cell for a tunnel hop
	KindGateway = 2 // packet for the entrance of an inbound tunnel
	KindRouter  = 3 // packet for this router itself (DHT through a tunnel)
	KindBroken  = 4 // the tunnel with this id does not work any more; since 0.4, older nodes ignore it
)

// RPC numbers below 16 are handled inside this package.
const (
	rpcIntroduce   = 1
	rpcPunch       = 2
	rpcDialback    = 3
	rpcDialbackFor = 4

	MaxMessage = 128 << 10 // an answer
	maxRequest = 20 << 10  // the largest one builds a tunnel
)

var (
	ErrUnreachable = errors.New("link: router is not reachable")
	ErrRefused     = errors.New("link: request refused")
	ErrClosed      = errors.New("link: closed")
)

type Handler interface {
	Frame(p *Peer, kind byte, tunnel uint32, body []byte)
	Request(ctx context.Context, p *Peer, typ byte, payload []byte) ([]byte, error)
	PeerUp(p *Peer) error // an error refuses the connection
	PeerDown(p *Peer)
}

type Options struct {
	Keys         *ident.Keys
	NetID        [8]byte
	PSK          string
	Bind         string
	Family       string // auto, ipv4 or ipv6
	Port         int
	MaxPeers     int
	AllowPrivate bool
	Info         func() *wire.RouterInfo // our current signed RouterInfo
	Handler      Handler
	Log          *logx.Logger
	Control      func(network, address string, c syscall.RawConn) error // keeps our socket out of the VPN
	OnRemote     func(a netip.Addr, up bool)                            // host routes on BSD
	Needed       func() map[ident.Hash]bool                             // links that tunnels depend on
}

type Transport struct {
	failed [2]atomic.Int32 // failures in a row over IPv4 and IPv6
	o      Options
	cert   tls.Certificate
	mu     sync.Mutex
	tr     *quic.Transport
	ln     *quic.Listener
	peers  map[ident.Hash]*Peer
	links  map[*Peer]bool // all links, also a duplicate that will close soon
	dials  map[ident.Hash]*dial
	gen    int
	port   int

	handshakes *limit.Bucket              // above this rate everyone must prove its address
	unproven   *limit.Keyed[netip.Prefix] // and above this rate for one range
	perRange   *limit.Keyed[netip.Prefix] // new connections per network range
	diag       *limit.Keyed[ident.Hash]   // introductions and dialbacks per peer
	work       *limit.Keyed[ident.Hash]   // all other requests per peer
	favours    *limit.Keyed[netip.Prefix] // packets that others make us send to a network
	greeting   map[*quic.Conn]time.Time   // connections that did not say yet who they are
	needed     map[ident.Hash]bool        // see Options.Needed, a second old at most
	neededAt   time.Time
	reset      quic.StatelessResetKey

	In, Out, Dropped atomic.Uint64
}

type dial struct {
	done chan struct{}
	p    *Peer
	err  error
}

func New(o Options) (*Transport, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	// Same generic certificate for everybody, no name in it.
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	t := &Transport{o: o, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		peers: map[ident.Hash]*Peer{}, links: map[*Peer]bool{}, dials: map[ident.Hash]*dial{}, greeting: map[*quic.Conn]time.Time{},
		handshakes: limit.NewBucket(30, 60),
		unproven:   limit.NewKeyed[netip.Prefix](0.5, 5, 20000),
		perRange:   limit.NewKeyed[netip.Prefix](2, 20, 20000),
		diag:       limit.NewKeyed[ident.Hash](0.2, 10, 20000),
		work:       limit.NewKeyed[ident.Hash](10, 60, 20000),
		favours:    limit.NewKeyed[netip.Prefix](0.2, 10, 20000)}
	if o.AllowPrivate {
		t.favours = limit.NewKeyed[netip.Prefix](1000, 1000, 20000)
		t.perRange = limit.NewKeyed[netip.Prefix](1000, 1000, 20000)
	}
	rand.Read(t.reset[:])
	return t, t.open()
}

func (t *Transport) open() error {
	lc := net.ListenConfig{Control: t.o.Control}
	port := t.o.Port
	if t.port != 0 {
		port = t.port
	}
	c, err := lc.ListenPacket(context.Background(), t.udp(), net.JoinHostPort(t.o.Bind, fmt.Sprint(port)))
	if err != nil {
		return err
	}
	if u, ok := c.(*net.UDPConn); ok { // best effort, the OS may cap it
		u.SetReadBuffer(4 << 20)
		u.SetWriteBuffer(4 << 20)
	}
	tr := &quic.Transport{Conn: c, StatelessResetKey: &t.reset, ConnectionIDLength: 6, DisableVersionNegotiationPackets: true,
		// Under a flood: answer with a Retry token instead of keeping state.
		VerifySourceAddress: func(a net.Addr) bool {
			x, ok := addrOf(a)
			return !ok || !t.unproven.Allow(connRange(x.Addr()), 1) || !t.handshakes.Allow(1)
		},
		ConnContext: func(ctx context.Context, ci *quic.ClientInfo) (context.Context, error) {
			a, ok := addrOf(ci.RemoteAddr)
			// Only a proven address counts. Otherwise anyone could lock out a
			// router by sending packets in its name.
			if !ok || ci.AddrVerified && !t.perRange.Allow(connRange(a.Addr()), 1) {
				t.Dropped.Add(1)
				return nil, ErrRefused
			}
			return ctx, nil
		}}
	ln, err := tr.Listen(t.tls(), quicConfig())
	if err != nil {
		c.Close()
		return err
	}
	t.mu.Lock()
	t.tr, t.ln, t.port = tr, ln, c.LocalAddr().(*net.UDPAddr).Port
	t.gen++
	gen := t.gen
	t.mu.Unlock()
	go t.accept(ln, gen)
	go t.strays(context.Background(), tr) // ends when tr closes
	return nil
}

func (t *Transport) Port() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.port
}

// udp is the network for our sockets.
func (t *Transport) udp() string {
	switch t.o.Family {
	case "ipv4":
		return "udp4"
	case "ipv6":
		return "udp6"
	}
	return "udp"
}

func (t *Transport) tls() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"dwaalspoor/1"},
		Certificates: []tls.Certificate{t.cert},
		// Post-quantum or nothing: no fallback to a classic key exchange.
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true, // identity is proven by authenticate(), see package comment
	}
}

func quicConfig() *quic.Config {
	return &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 12 * time.Second, MaxIdleTimeout: 45 * time.Second,
		HandshakeIdleTimeout: 6 * time.Second, MaxIncomingStreams: 64, MaxIncomingUniStreams: 2,
		MaxStreamReceiveWindow: 512 << 10, MaxConnectionReceiveWindow: 2 << 20}
}

func (t *Transport) accept(ln *quic.Listener, gen int) {
	for {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		t.greet(c)
		go func() {
			defer t.greeted(c)
			ctx, cancel := context.WithTimeout(c.Context(), 6*time.Second)
			defer cancel()
			if _, err := t.authenticate(ctx, c, ident.Hash{}, false); err != nil {
				t.o.Log.Debug("link", "incoming connection refused: %v", err)
				c.CloseWithError(1, "")
			}
		}()
	}
}

// greet makes room for a connection that has not said who it is. A honest one
// needs a fraction of a second. So when there are too many, the one that is busy
// with it for the longest time goes: that is somebody who only keeps a place.
func (t *Transport) greet(c *quic.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.greeting) >= 200 {
		var old *quic.Conn
		for x, at := range t.greeting {
			if old == nil || at.Before(t.greeting[old]) {
				old = x
			}
		}
		delete(t.greeting, old)
		go old.CloseWithError(1, "")
	}
	t.greeting[c] = time.Now()
}

func (t *Transport) greeted(c *quic.Conn) {
	t.mu.Lock()
	delete(t.greeting, c)
	t.mu.Unlock()
}

// spare finds the link we can miss best, when all places are taken. Somebody who
// takes places to keep others out has many links from few networks, or links that
// do nothing. So: first the links that no tunnel needs, of those the network with
// the most links, and of those the one that was quiet for the longest time. A link
// that tunnels do need only goes when its network has more places than the
// newcomer's would get: otherwise knocking would be a way to break tunnels.
// t.mu is held.
func (t *Transport) spare(need map[ident.Hash]bool, from netip.Addr) (out *Peer) {
	crowd := map[netip.Prefix]int{}
	for _, p := range t.peers {
		crowd[connRange(p.Remote.Addr())]++
	}
	best := [3]int64{-1}
	for h, p := range t.peers {
		k := [3]int64{0, int64(crowd[connRange(p.Remote.Addr())]), time.Now().Unix() - p.busy.Load()}
		if !p.Client && !need[h] && !t.introduces(p.Info()) {
			k[0] = 1
		}
		if slices.Compare(k[:], best[:]) > 0 {
			best, out = k, p
		}
	}
	if best[0] == 0 && best[1] <= int64(crowd[connRange(from)])+1 {
		return nil
	}
	return
}

// introduces: a relay behind NAT can only be found through its links with us.
func (t *Transport) introduces(r *wire.RouterInfo) bool {
	return r.Has(wire.CapRelay) && slices.ContainsFunc(r.Introducers, func(i wire.Introducer) bool { return i.Router == t.o.Keys.Hash })
}

// authenticate exchanges signed hellos and registers the peer.
func (t *Transport) authenticate(ctx context.Context, c *quic.Conn, want ident.Hash, client bool) (*Peer, error) {
	remote, ok := addrOf(c.RemoteAddr())
	if !ok {
		return nil, ErrRefused
	}
	select {
	case <-c.HandshakeComplete():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	cs := c.ConnectionState().TLS
	exp, err := cs.ExportKeyingMaterial("EXPORTER-dwaalspoor-link", nil, 32)
	if err != nil {
		return nil, err
	}
	proof := func(isClient bool, h ident.Hash) []byte {
		role := byte(0)
		if isClient {
			role = 1
		}
		w := &wire.Writer{}
		w.U8(role).Raw(t.o.NetID[:]).Raw(exp).Hash(h).Raw(cryptox.Derive([]byte("psk:"+t.o.PSK), "link-psk", exp, 32))
		return w.B
	}
	var s *quic.Stream
	if client {
		s, err = c.OpenStreamSync(ctx)
	} else {
		s, err = c.AcceptStream(ctx)
	}
	if err != nil {
		return nil, err
	}
	d, _ := ctx.Deadline()
	s.SetDeadline(d)
	send := func() error {
		w := &wire.Writer{}
		w.Raw(t.o.NetID[:]).Bytes(t.o.Info().Encode()).Addr(remote).Raw(t.o.Keys.Sig.Sign("link-hello", proof(client, t.o.Keys.Hash)))
		return writeMsg(s, 0, w.B)
	}
	if client {
		if err := send(); err != nil {
			return nil, err
		}
	}
	_, b, err := readMsg(s, 32<<10)
	if err != nil {
		return nil, err
	}
	r := &wire.Reader{B: b}
	if string(r.Raw(8)) != string(t.o.NetID[:]) {
		return nil, errors.New("other network")
	}
	raw, seen, sig := r.Bytes(16<<10), r.Addr(), r.Raw(cryptox.SigSize)
	if err := r.Done(); err != nil {
		return nil, err
	}
	info, err := wire.DecodeRouterInfo(raw)
	if err != nil {
		return nil, err
	}
	h := info.Hash()
	if h == t.o.Keys.Hash {
		return nil, errors.New("connected to myself")
	}
	if !want.IsZero() && h != want {
		return nil, errors.New("another router answered: possible interception")
	}
	if info.NetID != t.o.NetID {
		return nil, errors.New("other network")
	}
	if err := cryptox.Verify(info.SigPub, "link-hello", proof(!client, h), sig); err != nil {
		return nil, err
	}
	p := &Peer{t: t, c: c, Hash: h, Client: client, Remote: remote, Since: time.Now(), queue: make(chan []byte, 768), Seen: seen}
	p.info.Store(info)
	p.used.Store(time.Now().Unix())
	p.busy.Store(time.Now().Unix())
	if err := t.o.Handler.PeerUp(p); err != nil {
		return nil, err
	}
	if !client { // answer only after the other side proved who it is
		if err := send(); err != nil {
			return nil, err
		}
	}
	s.Close()
	s.SetDeadline(time.Time{})
	t.mu.Lock()
	var out *Peer
	if len(t.peers) >= t.o.MaxPeers && t.peers[h] == nil {
		if t.o.Needed != nil && time.Since(t.neededAt) > time.Second {
			t.mu.Unlock()
			need := t.o.Needed()
			t.mu.Lock()
			t.needed, t.neededAt = need, time.Now()
		}
		if out = t.spare(t.needed, remote.Addr()); out == nil {
			t.mu.Unlock()
			return nil, errors.New("too many peers")
		}
		delete(t.peers, out.Hash)
	}
	stay, old := p, t.peers[h]
	if old != nil && old.Alive() && time.Since(old.Since) < 10*time.Second && old.first(p, t.o.Keys.Hash) {
		stay, old = old, p
	}
	t.peers[h], t.links[p] = stay, true
	t.mu.Unlock()
	if out != nil {
		t.o.Log.Debug("link", "all %d places taken, closing the link with %s", t.o.MaxPeers, out.Hash.Short())
		go func() {
			out.Close("full")
			t.o.Handler.PeerDown(out)
		}()
	}
	if old != nil {
		old.retire()
	}
	if t.o.OnRemote != nil {
		t.o.OnRemote(remote.Addr(), true)
	}
	t.tried(remote.Addr(), true)
	go p.writer()
	go p.datagrams()
	go p.streams()
	go p.cells()
	go func() {
		<-c.Context().Done()
		t.mu.Lock()
		delete(t.links, p)
		gone := t.peers[h] == p
		if gone {
			delete(t.peers, h)
			// Did they hang up because they looked for somebody else at our address? Then
			// the link that we already had is still good, and they never stopped using it.
			for q := range t.links {
				if q.Hash == h && q.Alive() {
					t.peers[h], gone = q, false
				}
			}
		}
		t.mu.Unlock()
		if t.o.OnRemote != nil {
			t.o.OnRemote(remote.Addr(), false)
		}
		if gone {
			t.o.Handler.PeerDown(p)
		}
	}()
	return stay, nil
}

// Favour tells whether we may still connect to a network because a stranger asks
// for it. Otherwise we knock on doors for everybody.
func (t *Transport) Favour(a netip.AddrPort) bool {
	return t.Dialable(a) && t.favours.Allow(connRange(a.Addr()), 1)
}

func (t *Transport) Peer(h ident.Hash) *Peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.peers[h]
}

// Links counts the routers that we have contact with.
func (t *Transport) Links() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.peers)
}

func (t *Transport) Peers() []*Peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*Peer, 0, len(t.peers))
	for _, p := range t.peers {
		out = append(out, p)
	}
	return out
}

// Target is what is needed to connect: a hash plus ways to get there.
type Target struct {
	Hash        ident.Hash
	Addrs       []netip.AddrPort
	Introducers []wire.Introducer
}

func TargetOf(r *wire.RouterInfo) Target { return Target{r.Hash(), r.Addrs, r.Introducers} }

// Connect returns the existing link or makes one. Parallel calls for the same
// router share a single attempt.
func (t *Transport) Connect(ctx context.Context, g Target) (*Peer, error) {
	t.mu.Lock()
	if p := t.peers[g.Hash]; p != nil {
		t.mu.Unlock()
		return p, nil
	}
	d := t.dials[g.Hash]
	if d == nil || g.Hash.IsZero() {
		d = &dial{done: make(chan struct{})}
		if !g.Hash.IsZero() {
			t.dials[g.Hash] = d
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			defer cancel()
			d.p, d.err = t.connect(ctx, g)
			t.mu.Lock()
			if t.dials[g.Hash] == d {
				delete(t.dials, g.Hash)
			}
			t.mu.Unlock()
			close(d.done)
		}()
	}
	t.mu.Unlock()
	select {
	case <-d.done:
		return d.p, d.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (t *Transport) connect(ctx context.Context, g Target) (*Peer, error) {
	if len(g.Addrs) > 0 {
		if p, err := t.race(ctx, g.Addrs, g.Hash); err == nil {
			return p, nil
		} else if len(g.Introducers) == 0 {
			return nil, err
		}
	}
	// Behind NAT: ask a router that already has a link to open the door.
	for _, i := range g.Introducers {
		if i.Router == t.o.Keys.Hash {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		p, err := t.punchVia(c, i, g.Hash)
		cancel()
		if err == nil {
			t.o.Log.Debug("link", "hole punched to %s with the help of %s", g.Hash.Short(), i.Router.Short())
			return p, nil
		}
	}
	return nil, ErrUnreachable
}

// race tries all addresses, 250 ms apart, and keeps the first that works.
func (t *Transport) race(ctx context.Context, addrs []netip.AddrPort, want ident.Hash) (*Peer, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		p   *Peer
		err error
	}
	ch := make(chan res, len(addrs))
	n := 0
	for _, a := range addrs {
		if !t.Dialable(a) {
			continue
		}
		delay := time.Duration(n) * 250 * time.Millisecond
		n++
		go func() {
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				ch <- res{nil, ctx.Err()}
				return
			}
			p, err := t.dialAddr(ctx, a, want)
			ch <- res{p, err}
		}()
	}
	err := ErrUnreachable
	for range n {
		r := <-ch
		if r.err == nil {
			return r.p, nil
		}
		err = r.err
	}
	return nil, err
}

func (t *Transport) dialAddr(ctx context.Context, a netip.AddrPort, want ident.Hash) (*Peer, error) {
	t.mu.Lock()
	tr := t.tr
	t.mu.Unlock()
	if tr == nil {
		return nil, ErrClosed
	}
	if t.o.OnRemote != nil {
		t.o.OnRemote(a.Addr(), true)
		defer t.o.OnRemote(a.Addr(), false)
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	c, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(a), t.tls(), quicConfig())
	if ctx.Err() == nil || err == nil {
		t.tried(a.Addr(), err == nil)
	}
	if err != nil {
		return nil, err
	}
	p, err := t.authenticate(ctx, c, want, true)
	if err != nil {
		c.CloseWithError(1, "")
		return nil, err
	}
	return p, nil
}

// punchVia performs UDP hole punching with the help of an introducer.
func (t *Transport) punchVia(ctx context.Context, i wire.Introducer, target ident.Hash) (*Peer, error) {
	in, err := t.Connect(ctx, Target{Hash: i.Router, Addrs: []netip.AddrPort{i.Addr}})
	if err != nil {
		return nil, err
	}
	b, err := in.Request(ctx, rpcIntroduce, target[:])
	if err != nil {
		return nil, err
	}
	r := &wire.Reader{B: b}
	a := r.Addr()
	if err := r.Done(); err != nil {
		return nil, err
	}
	if !t.Dialable(a) {
		return nil, ErrUnreachable
	}
	return t.dialAddr(ctx, a, target)
}

// Dialable filters addresses we never want to send packets to because some
// record told us so.
func (t *Transport) Dialable(a netip.AddrPort) bool {
	v4, v6 := t.Allows()
	return t.Valid(a) && (a.Addr().Unmap().Is4() && v4 || !a.Addr().Unmap().Is4() && v6)
}

// Allows tells which internet protocols the settings permit.
func (t *Transport) Allows() (v4, v6 bool) { return t.o.Family != "ipv6", t.o.Family != "ipv4" }

// Talks tells which internet protocols seem to work here right now. After five
// failures in a row, without anything that did work, we stop claiming one.
func (t *Transport) Talks() (v4, v6 bool) {
	var up [2]bool // a link that works proves more than any number of failures
	for _, p := range t.Peers() {
		up[family(p.Remote.Addr())] = true
	}
	v4, v6 = t.Allows()
	return v4 && (up[0] || t.failed[0].Load() < 5), v6 && (up[1] || t.failed[1].Load() < 5)
}

func family(a netip.Addr) int {
	if a.Unmap().Is4() {
		return 0
	}
	return 1
}

func (t *Transport) tried(a netip.Addr, ok bool) {
	if i := family(a); ok {
		t.failed[i].Store(0)
	} else {
		t.failed[i].Add(1)
	}
}

// Valid is Dialable without looking at our own internet protocols: for
// addresses that others are going to use.
func (t *Transport) Valid(a netip.AddrPort) bool {
	ip := a.Addr().Unmap()
	if !a.IsValid() || a.Port() == 0 || ip.IsUnspecified() || ip.IsMulticast() || ident.IsOverlayAddr(ip) {
		return false
	}
	return t.o.AllowPrivate || Public(ip)
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("fec0::/10"), netip.MustParsePrefix("::/96"),
}

// Public reports whether ip is an ordinary address on the internet.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func connRange(a netip.Addr) netip.Prefix {
	n := 24
	if a.Is6() {
		n = 48
	}
	p, _ := a.Prefix(n)
	return p
}

// Range is the network neighbourhood of an address: one operator can easily
// own many addresses in it, so we count it as one party.
func Range(a netip.Addr) string {
	a = a.Unmap()
	n := 16
	if a.Is6() {
		n = 32
	}
	p, _ := a.Prefix(n)
	return p.String()
}

func addrOf(a net.Addr) (netip.AddrPort, bool) {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := u.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()), true
}

// CheckReachable asks a peer to have a THIRD router connect to our port. The
// peer itself would always succeed, because our NAT already knows it.
func (t *Transport) CheckReachable(ctx context.Context, p *Peer, port uint16) (bool, error) {
	w := &wire.Writer{}
	b, err := p.Request(ctx, rpcDialback, w.U16(port).B)
	if err != nil || len(b) != 1 {
		return false, errors.Join(err, ErrRefused)
	}
	return b[0] == 1, nil
}

func (t *Transport) internal(ctx context.Context, p *Peer, typ byte, b []byte) ([]byte, error) {
	if typ != rpcPunch && !t.diag.Allow(p.Hash, 1) {
		return nil, ErrRefused
	}
	r := &wire.Reader{B: b}
	w := &wire.Writer{}
	switch typ {
	case rpcIntroduce:
		// Only for a router that says itself that we introduce it. Otherwise anyone
		// could ask who has a link with us.
		target := t.Peer(r.Hash())
		if r.Done() != nil || target == nil || !t.introduces(target.Info()) {
			return nil, ErrRefused
		}
		if _, err := target.Request(ctx, rpcPunch, w.Addr(p.Remote).B); err != nil {
			return nil, err
		}
		return (&wire.Writer{}).Addr(target.Remote).B, nil
	case rpcPunch:
		a := r.Addr()
		if r.Done() != nil || !t.diag.Allow(p.Hash, 0.25) || !t.Favour(a) {
			return nil, ErrRefused
		}
		t.mu.Lock()
		tr := t.tr
		t.mu.Unlock()
		if tr == nil { // between two sockets, see Rebind
			return nil, ErrRefused
		}
		go func() { // three tiny packets open our side of the NAT
			for range 3 {
				tr.WriteTo(append([]byte{0}, cryptox.Random(15)...), net.UDPAddrFromAddrPort(a))
				time.Sleep(60 * time.Millisecond)
			}
		}()
		return nil, nil
	case rpcDialback:
		a := netip.AddrPortFrom(p.Remote.Addr(), r.U16()) // only ever the address the request came from
		// When nobody would dial it, all others would refuse, one after the other.
		if r.Done() != nil || !t.Valid(a) {
			return nil, ErrRefused
		}
		tries := 0
		req := w.Hash(p.Hash).Addr(a).B
		for _, q := range t.Peers() { // map order is random
			if q != p && q.Info().Has(wire.CapRelay|wire.CapReachable) && q.Info().Address([]netip.AddrPort{a}).IsValid() && Range(q.Remote.Addr()) != Range(p.Remote.Addr()) {
				if out, err := q.Request(ctx, rpcDialbackFor, req); err == nil {
					return out, nil
				}
				if tries++; tries == 3 {
					break
				}
			}
		}
		return t.probe(ctx, p.Hash, a), nil
	case rpcDialbackFor:
		h, a := r.Hash(), r.Addr()
		if r.Done() != nil || !t.Favour(a) {
			return nil, ErrRefused
		}
		return t.probe(ctx, h, a), nil
	}
	return nil, ErrRefused
}

// probe connects from a fresh socket, so existing NAT state does not help.
func (t *Transport) probe(ctx context.Context, h ident.Hash, a netip.AddrPort) []byte {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	lc := net.ListenConfig{Control: t.o.Control}
	// From our own address: on a computer with several nodes, another address
	// would show that they belong together.
	pc, err := lc.ListenPacket(ctx, t.udp(), net.JoinHostPort(t.o.Bind, "0"))
	if err != nil {
		return []byte{0}
	}
	defer pc.Close()
	if t.o.OnRemote != nil {
		t.o.OnRemote(a.Addr(), true)
		defer t.o.OnRemote(a.Addr(), false)
	}
	tr := &quic.Transport{Conn: pc}
	defer tr.Close()
	c, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(a), t.tls(), quicConfig())
	if err != nil {
		return []byte{0}
	}
	c.CloseWithError(0, "")
	return []byte{1}
}

// Rebind replaces the socket after a network change (new Wi-Fi, wake-up).
func (t *Transport) Rebind() error {
	t.failed[0].Store(0)
	t.failed[1].Store(0)
	t.shutdown()
	for i := range 20 {
		if err := t.open(); err == nil {
			return nil
		} else if i == 19 {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil
}

func (t *Transport) shutdown() {
	t.mu.Lock()
	tr, ln := t.tr, t.ln
	t.tr, t.ln = nil, nil
	// When two routers called each other at the same time, there are two links for
	// a moment, and the other side can use the one that we do not.
	all := slices.Collect(maps.Keys(t.links))
	t.mu.Unlock()
	for _, p := range all {
		p.c.CloseWithError(0, "bye")
	}
	if tr != nil {
		ln.Close()
		tr.Close()
		tr.Conn.Close()
	}
}

func (t *Transport) Close() { t.shutdown() }

// first decides which of two links stays when two routers called each other at the
// same moment. Both must choose the same one, or they each close the other's: it
// is the one that the router with the lowest hash made.
func (p *Peer) first(other *Peer, self ident.Hash) bool {
	return p.Client != other.Client && p.Client == (bytes.Compare(self[:], p.Hash[:]) < 0)
}

// ---------------------------------------------------------------------------

// Peer is an authenticated link to another router.
type Peer struct {
	t      *Transport
	c      *quic.Conn
	Hash   ident.Hash
	Client bool           // we dialled
	Remote netip.AddrPort // their address
	Seen   netip.AddrPort // our address, as they see it
	Since  time.Time
	info   atomic.Pointer[wire.RouterInfo]
	queue  chan []byte
	used   atomic.Int64 // for something of the link itself
	busy   atomic.Int64 // for anything, also the tunnels of others
	slow   atomic.Bool  // path MTU too small: cells use a stream
}

func (p *Peer) Info() *wire.RouterInfo     { return p.info.Load() }
func (p *Peer) SetInfo(r *wire.RouterInfo) { p.info.Store(r) }
func (p *Peer) RTT() time.Duration         { return p.c.ConnectionStats().SmoothedRTT }
func (p *Peer) Idle() time.Duration        { return time.Since(time.Unix(p.used.Load(), 0)) }
func (p *Peer) Alive() bool                { return p.c.Context().Err() == nil }

// Left reports whether the other side ended the link itself (it stopped).
func (p *Peer) Left() bool {
	var e *quic.ApplicationError
	return errors.As(context.Cause(p.c.Context()), &e) && e.Remote && e.ErrorMessage == "bye"
}
func (p *Peer) Close(reason string) { p.c.CloseWithError(0, reason) }

// retire closes a superseded duplicate after in-flight cells had their chance.
func (p *Peer) retire() {
	time.AfterFunc(20*time.Second, func() {
		if p.t.Peer(p.Hash) != p { // it can be in use again
			p.Close("duplicate")
		}
	})
}

// NewFrame returns a full-size buffer; the caller fills frame[FrameHeader:].
func NewFrame(kind byte, tunnel uint32) []byte {
	f := make([]byte, FrameSize)
	SetHeader(f, kind, tunnel)
	return f
}
func SetHeader(f []byte, kind byte, tunnel uint32) {
	f[0] = kind
	binary.BigEndian.PutUint32(f[1:], tunnel)
}

// Send queues a frame and takes ownership. A full queue drops the frame: for
// tunnelled IP traffic loss is a signal, waiting would stall all other tunnels.
func (p *Peer) Send(f []byte) bool {
	select {
	case p.queue <- f:
		return true
	default:
		p.t.Dropped.Add(1)
		return false
	}
}

func (p *Peer) writer() {
	var st *quic.SendStream
	for {
		var f []byte
		select {
		case f = <-p.queue:
		case <-p.c.Context().Done():
			return
		}
		p.t.Out.Add(FrameSize)
		p.busy.Store(time.Now().Unix())
		if f[0] != KindCell { // links with only tunnel cells are kept alive by those tunnels
			p.used.Store(time.Now().Unix())
		}
		err := p.c.SendDatagram(f)
		var big *quic.DatagramTooLargeError
		if err == nil {
			p.slow.Store(false)
			continue
		}
		if !errors.As(err, &big) {
			return
		}
		// The path cannot carry a full cell (or MTU discovery is still busy).
		p.slow.Store(true)
		if st == nil {
			if st, err = p.c.OpenUniStreamSync(p.c.Context()); err != nil {
				return
			}
		}
		if _, err = st.Write(f); err != nil {
			return
		}
	}
}

// survive is logx.Survive, and the neighbour has to connect again.
func (p *Peer) survive() {
	if x := recover(); x != nil {
		p.t.o.Log.Bug("link", x)
		go p.Close("error")
	}
}

func (p *Peer) deliver(f []byte) {
	defer p.survive()
	p.t.In.Add(uint64(len(f)))
	if len(f) == FrameSize {
		p.t.o.Handler.Frame(p, f[0], binary.BigEndian.Uint32(f[1:]), f)
	}
}

func (p *Peer) datagrams() {
	for {
		f, err := p.c.ReceiveDatagram(p.c.Context())
		if err != nil {
			return
		}
		p.deliver(f)
	}
}

func (p *Peer) cells() {
	for {
		s, err := p.c.AcceptUniStream(p.c.Context())
		if err != nil {
			return
		}
		go func() {
			for {
				f := make([]byte, FrameSize)
				if _, err := io.ReadFull(s, f); err != nil {
					return
				}
				p.deliver(f)
			}
		}()
	}
}

func (p *Peer) streams() {
	for {
		s, err := p.c.AcceptStream(p.c.Context())
		if err != nil {
			return
		}
		go func() {
			defer p.survive()
			defer s.Close()
			defer s.CancelRead(0)
			// A request that comes in drop by drop keeps memory busy.
			s.SetDeadline(time.Now().Add(10 * time.Second))
			typ, b, err := readMsg(s, maxRequest)
			if err != nil {
				return
			}
			s.SetDeadline(time.Now().Add(25 * time.Second))
			p.t.In.Add(uint64(len(b)))
			ctx, cancel := context.WithTimeout(p.c.Context(), 22*time.Second)
			defer cancel()
			var out []byte
			if typ < 16 {
				out, err = p.t.internal(ctx, p, typ, b)
			} else if !p.t.work.Allow(p.Hash, 1) {
				err = ErrRefused
			} else {
				p.used.Store(time.Now().Unix())
				out, err = p.t.o.Handler.Request(ctx, p, typ, b)
			}
			if err != nil { // never tell a stranger why
				writeMsg(s, 1, nil)
				return
			}
			p.t.Out.Add(uint64(len(out)))
			writeMsg(s, 0, out)
		}()
	}
}

// Request performs one RPC on its own stream, so a lost packet in one request
// never delays another.
func (p *Peer) Request(ctx context.Context, typ byte, payload []byte) ([]byte, error) {
	p.used.Store(time.Now().Unix())
	s, err := p.c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { s.CancelRead(0); s.CancelWrite(0) })
	defer stop()
	defer s.CancelRead(0)
	if err := writeMsg(s, typ, payload); err != nil {
		return nil, err
	}
	s.Close()
	p.t.Out.Add(uint64(len(payload)))
	st, b, err := readMsg(s, MaxMessage)
	if err != nil {
		return nil, errors.Join(ctx.Err(), err)
	}
	p.t.In.Add(uint64(len(b)))
	if st != 0 {
		return nil, ErrRefused
	}
	return b, nil
}

func writeMsg(w io.Writer, typ byte, b []byte) error {
	h := make([]byte, 5, 5+len(b))
	h[0] = typ
	binary.BigEndian.PutUint32(h[1:], uint32(len(b)))
	_, err := w.Write(append(h, b...))
	return err
}

func readMsg(r io.Reader, limit int) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if uint64(n) > uint64(limit) {
		return 0, nil, wire.ErrFormat
	}
	// The memory follows what really comes in: a promise of 128 kB costs nothing.
	b := make([]byte, 0, min(n, 4096))
	for uint32(len(b)) < n {
		if len(b) == cap(b) {
			b = slices.Grow(b, len(b))
		}
		k, err := r.Read(b[len(b):min(cap(b), int(n))])
		b = b[:len(b)+k]
		if err != nil && uint32(len(b)) < n {
			return 0, nil, io.ErrUnexpectedEOF
		}
	}
	return h[0], b, nil
}

// ConnectLAN connects to a private address we discovered ourselves. Addresses
// from the network never get this exception.
func (t *Transport) ConnectLAN(ctx context.Context, h ident.Hash, a netip.AddrPort) error {
	if !a.Addr().IsPrivate() && !a.Addr().IsLinkLocalUnicast() && !a.Addr().IsLoopback() {
		return ErrUnreachable
	}
	_, err := t.dialAddr(ctx, a, h)
	return err
}
