package vnet

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/session"
)

// Fixed addresses on this side of the tunnel. 198.18.0.0/15 is reserved for
// tests (RFC 2544) and does not clash with home or company networks.
var (
	TUN4   = netip.MustParseAddr("198.18.77.1")
	local4 = netip.MustParseAddr("198.18.77.2")
	DNS4   = netip.MustParseAddr("198.18.77.53")
	DNS6   = netip.MustParseAddr("fd5a::53")

	reserved4 = netip.MustParsePrefix("198.18.0.0/15") // never a real address on the internet
)

// Device is a TUN interface: Read and Write move one IP packet at a time.
type Device interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	Close() error
}

type Options struct {
	Cfg    *config.Config
	Log    *logx.Logger
	Client *session.Endpoint // our own outgoing connections
	Svc    *session.Endpoint // reachable under our name
	Exit   *session.Endpoint // nil when we are no exit

	Resolve     func(ctx context.Context, name string) (ident.Hash, error)
	ResolveAddr func(ctx context.Context, a netip.Addr) (ident.Hash, error)
	PickExit    func() (h ident.Hash, own, ok bool)                    // own: a node of the owner, reached under its name
	Check       func() error                                           // is the network usable at all?
	Self        func(netip.Addr) bool                                  // do others know this node by this address?
	Dialer      func(network, address string, c syscall.RawConn) error // keeps exit traffic out of our own tunnel
}

type Net struct {
	o     Options
	dev   atomic.Pointer[Device]
	ns    *userStack
	ct    conntrack
	exit  *exitNode
	gw    atomic.Pointer[gateway]
	reach []config.Reach
	cliA  netip.Addr
	svcA  netip.Addr
	ctx   context.Context
	stop  context.CancelFunc
	socks net.Listener

	mu     sync.RWMutex
	hashes map[netip.Addr]ident.Hash
	misses map[netip.Addr]time.Time
	svcs   map[svcKey]*service
	allow  map[string]ident.Hash // resolved names of allow lists
	NoIPv6 atomic.Bool           // the interface has no IPv6: DNS only answers with IPv4

	dests    *aliases // the IPv4 addresses of destinations that we use
	visitors *aliases // and of those that use us

	loop                    atomic.Pointer[loops]            // set in loopback mode
	SystemDNS               atomic.Pointer[[]netip.AddrPort] // set when we took over resolv.conf
	watch                   atomic.Pointer[watched]
	TunUp, TunDown, Blocked atomic.Uint64
	ServiceErrs             atomic.Uint64
}

type svcKey struct {
	proto uint8
	port  uint16
}

func New(ctx context.Context, o Options) (*Net, error) {
	n := &Net{o: o, cliA: o.Client.Keys.Addr(), svcA: o.Svc.Keys.Addr(), hashes: map[netip.Addr]ident.Hash{},
		misses: map[netip.Addr]time.Time{}, svcs: map[svcKey]*service{}, allow: map[string]ident.Hash{},
		dests: newAliases(aliasNet), visitors: newAliases(visitorNet)}
	n.ct.m = map[flow]*state{}
	n.ctx, n.stop = context.WithCancel(ctx)
	var err error
	if n.ns, err = newStack(false, n.cliA, n.svcA, local4, svc4, DNS4, DNS6); err != nil {
		return nil, err
	}
	n.learn(o.Svc.Keys.Hash)
	n.learn(o.Client.Keys.Hash)
	o.Client.OnIP, o.Svc.OnIP = n.fromClientSession, n.fromServiceSession
	if o.Exit != nil || len(o.Cfg.Exit.Allow) > 0 || len(o.Cfg.LAN.Share) > 0 {
		if n.exit, err = newExit(n); err != nil {
			n.Close()
			return nil, err
		}
		n.learnNames(o.Cfg.Exit.Allow...)
		n.learnNames(o.Cfg.LAN.Allow...)
	}
	if o.Exit != nil {
		o.Exit.OnIP = n.exit.strangers
	}
	for _, x := range o.Cfg.LAN.Reach {
		r, err := config.ParseReach(x)
		if err != nil {
			n.Close()
			return nil, err
		}
		n.reach = append(n.reach, r)
		n.learnNames(r.Via)
	}
	go n.ns.pump(n.ctx, n.fromLocal)
	go n.serveDNS()
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for i := 1; ; i++ {
			select {
			case <-n.ctx.Done():
				return
			case <-t.C:
				if i%180 == 0 { // a name can get another owner
					n.reviewNames()
				}
				n.ct.sweep()
				if n.exit != nil {
					n.exit.sweep()
				}
			}
		}
	}()
	if o.Cfg.Socks.Enabled {
		if err := n.serveSOCKS(o.Cfg.Socks.Listen); err != nil {
			n.Close()
			return nil, err
		}
	}
	return n, nil
}

func (n *Net) Close() {
	n.stop()
	if n.socks != nil {
		n.socks.Close()
	}
	if d := n.dev.Load(); d != nil {
		(*d).Close()
	}
	n.ns.close()
	if n.exit != nil {
		n.exit.st.close()
	}
	if g := n.gw.Load(); g != nil {
		g.st.close()
	}
}

// learn remembers which hash belongs to an address. Safe to repeat: an address
// is derived from the hash, so there is only one correct answer.
func (n *Net) learn(h ident.Hash) netip.Addr {
	a := ident.Addr(h)
	n.mu.RLock()
	_, ok := n.hashes[a]
	n.mu.RUnlock()
	if !ok {
		n.mu.Lock()
		if len(n.hashes) > 50000 {
			clear(n.hashes)
		}
		n.hashes[a] = h
		n.mu.Unlock()
	}
	return a
}

func (n *Net) hashOf(a netip.Addr) (ident.Hash, bool) {
	n.mu.RLock()
	h, ok := n.hashes[a]
	n.mu.RUnlock()
	return h, ok
}

// Attach starts moving packets between a TUN interface and the overlay.
func (n *Net) Attach(d Device) {
	n.dev.Store(&d)
	go func() {
		b := make([]byte, 65536)
		for {
			k, err := d.Read(b)
			if err != nil {
				if n.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					n.o.Log.Error("tun", "interface stopped: %v", err)
				}
				return
			}
			if k > 0 {
				n.TunUp.Add(uint64(k))
				n.fromTUN(b[:k])
			}
		}
	}()
}

func (n *Net) toTUN(b []byte) {
	if d := n.dev.Load(); d != nil {
		n.TunDown.Add(uint64(len(b)))
		(*d).Write(b)
	}
}

func (n *Net) fromTUN(b []byte) {
	i, ok := parse(b)
	if !ok {
		return
	}
	if g := n.gw.Load(); g != nil && g.serves(i.src) {
		g.take(&i, b)
		return
	}
	switch {
	case i.dst == DNS4 || i.dst == DNS6:
		n.ns.inject(b)
	case i.src != n.cliA && i.src != TUN4:
		n.Blocked.Add(1) // would reveal an address of another interface
	case i.dst == n.svcA || i.dst == svc4: // our own service, from this computer
		if n.serviceAllowed(&i, n.o.Client.Keys.Hash) {
			n.ns.inject(b)
		}
	default:
		n.route(&i, b, fromTUN)
	}
}

// fromLocal gets what our user-space stack sends.
func (n *Net) fromLocal(b []byte) {
	i, ok := parse(b)
	if !ok {
		return
	}
	switch {
	case i.src == DNS4 || i.src == DNS6:
		n.toTUN(b)
	case i.dst == n.svcA:
		if n.serviceAllowed(&i, n.o.Client.Keys.Hash) {
			n.ns.inject(b)
		}
	case i.src == n.svcA && i.dst == n.cliA:
		if o, ok := n.ct.incoming(&i, b); ok && o == fromTUN {
			n.toTUN(b)
		} else {
			n.ns.inject(b)
		}
	case i.src == svc4 && i.dst == TUN4:
		n.toTUN(b)
	case i.src == svc4:
		if h, ok := n.visitors.hash(i.dst); ok {
			send4(n.o.Svc, h, b)
		}
	case i.src == n.svcA: // an answer of one of our services
		if h, ok := n.hashOf(i.dst); ok {
			n.o.Svc.Send(h, session.KindIP, b)
		}
	case i.src == n.cliA || i.src == local4:
		n.route(&i, b, fromLocal)
	}
}

// route sends a packet of ourselves into the overlay.
func (n *Net) route(i *info, b []byte, o origin) {
	if len(b) > session.MTU || !n.ct.outgoing(i, o) {
		n.Blocked.Add(1)
		return
	}
	if ident.IsOverlayAddr(i.dst) {
		if h, ok := n.hashOf(i.dst); ok {
			n.o.Client.Send(h, session.KindIP, b)
			return
		}
		n.lookup(i.dst, append([]byte(nil), b...))
		return
	}
	if reserved4.Contains(i.dst) {
		if h, ok := n.dests.hash(i.dst); ok {
			send4(n.o.Client, h, b)
		} else {
			n.Blocked.Add(1)
		}
		return
	}
	if r := n.behind(i.dst); r != nil {
		n.mu.RLock()
		h := n.known(r.Via)
		n.mu.RUnlock()
		if h.IsZero() || h == n.o.Svc.Keys.Hash {
			n.Blocked.Add(1)
			return
		}
		if r.As != r.Net {
			rewrite4(b, 16, shift(i.dst, r.Net))
		}
		n.o.Svc.Send(h, session.KindExit, b) // under our own name: that is how they know us there
		return
	}
	if o == fromTUN && n.o.Cfg.VPN.Mode != "full" {
		n.Blocked.Add(1)
		return
	}
	switch h, own, ok := n.o.PickExit(); {
	case !ok:
		n.Blocked.Add(1)
	case own:
		n.o.Svc.Send(h, session.KindExit, b)
	default:
		n.o.Client.Send(h, session.KindExit, b)
	}
}

// behind finds the network of our own that an address is in.
func (n *Net) behind(a netip.Addr) *config.Reach {
	for i := range n.reach {
		if n.reach[i].As.Contains(a) {
			return &n.reach[i]
		}
	}
	return nil
}

// shift moves an IPv4 address to the same place in another network.
func shift(a netip.Addr, to netip.Prefix) netip.Addr {
	x, y, mask := binary.BigEndian.Uint32(a.AsSlice()), binary.BigEndian.Uint32(to.Addr().AsSlice()), uint32(1<<(32-to.Bits())-1)
	return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, y&^mask|x&mask)))
}

// lookup finds the destination behind an address nobody resolved here before.
func (n *Net) lookup(a netip.Addr, pkt []byte) {
	n.mu.Lock()
	if t, ok := n.misses[a]; ok && time.Since(t) < 10*time.Second || len(n.misses) > 1000 {
		if len(n.misses) > 1000 {
			clear(n.misses)
		}
		n.mu.Unlock()
		return
	}
	n.misses[a] = time.Now()
	n.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(n.ctx, 20*time.Second)
		defer cancel()
		if h, err := n.o.ResolveAddr(ctx, a); err == nil && ident.Addr(h) == a {
			n.learn(h)
			n.o.Client.Send(h, session.KindIP, pkt)
		}
	}()
}

// fromClientSession gets answers to connections we made.
func (n *Net) fromClientSession(s *session.Session, kind byte, b []byte) {
	i, ok := parse(b)
	if !ok {
		return
	}
	if kind == session.KindIP && i.src.Is4() {
		if !n.receive4(n.dests, s.Remote, &i, b, TUN4) {
			n.Blocked.Add(1)
			return
		}
	} else if kind == session.KindIP {
		// The session proves who sent this. A spoofed source is a lie.
		if i.src != s.Addr || i.dst != n.cliA {
			n.Blocked.Add(1)
			return
		}
	} else if h, own, ok := n.o.PickExit(); !ok || own || h != s.Remote || !outside(i.src) {
		n.Blocked.Add(1)
		return
	}
	if !n.answered(&i, b) {
		n.Blocked.Add(1)
	}
}

// outside: an exit has no business with addresses inside the overlay.
func outside(a netip.Addr) bool { return !ident.IsOverlayAddr(a) && !reserved4.Contains(a) }

// answered lets a packet in when it belongs to something we started.
func (n *Net) answered(i *info, b []byte) bool {
	o, ok := n.ct.incoming(i, b)
	if ok && o == fromTUN {
		n.toTUN(b)
	} else if ok {
		n.ns.inject(b)
	}
	return ok
}

// fromFriend gets packets between nodes of one owner: answers to what we sent,
// or requests for our exit or our local network.
func (n *Net) fromFriend(s *session.Session, i *info, b []byte) {
	if i.dst != TUN4 && i.dst != local4 && i.dst != n.cliA {
		if n.exit != nil && n.exit.friend(s.Remote) {
			n.exit.take(s, b, true)
			return
		}
		n.Blocked.Add(1)
		return
	}
	// Only from the node that this address is behind, or from the exit we chose.
	for _, r := range n.reach {
		n.mu.RLock()
		h := n.known(r.Via)
		n.mu.RUnlock()
		if h != s.Remote || !r.Net.Contains(i.src) {
			continue
		}
		if r.As == r.Net {
			if n.answered(i, b) {
				return
			}
			continue // one network can be here under two addresses
		}
		x := *i
		x.src = shift(i.src, r.As)
		rewrite4(b, 12, x.src)
		if n.answered(&x, b) {
			return
		}
		rewrite4(b, 12, i.src)
	}
	if h, own, ok := n.o.PickExit(); ok && own && h == s.Remote && outside(i.src) && n.behind(i.src) == nil && n.answered(i, b) {
		return
	}
	n.Blocked.Add(1)
}

// fromServiceSession gets connections to our name.
func (n *Net) fromServiceSession(s *session.Session, kind byte, b []byte) {
	i, ok := parse(b)
	if ok && kind == session.KindExit {
		n.fromFriend(s, &i, b)
		return
	}
	// First whether he may come in: an IPv4 alias is a place in a table that is full
	// one day, so a stranger at a closed door does not get one.
	if ok = ok && kind == session.KindIP && n.serviceAllowed(&i, s.Remote); ok && i.src.Is4() {
		ok = n.receive4(n.visitors, s.Remote, &i, b, svc4)
	} else {
		ok = ok && i.src == s.Addr && i.dst == n.svcA
	}
	if !ok {
		n.Blocked.Add(1)
		return // no answer at all: a closed port looks the same as no port
	}
	n.learn(s.Remote)
	n.ns.inject(b)
}

// Dial opens a TCP connection to host:port through the overlay. Used by the
// SOCKS5 proxy, the built-in tools and the MCP server.
func (n *Net) Dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if err := n.o.Check(); err != nil { // say so now, instead of a timeout later
		return nil, err
	}
	// First the name: "::ffff:192.0.2.1%.dwaalspoor" is also an address with a zone.
	if IsOverlayName(host) {
		h, err := n.o.Resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		return n.dialIP(ctx, netip.AddrPortFrom(n.learn(h), port))
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return n.dialIP(ctx, netip.AddrPortFrom(ip.Unmap(), port))
	}
	if _, _, ok := n.o.PickExit(); !ok {
		return nil, errors.New("no exit available for clearnet addresses")
	}
	ips, err := n.lookupClearnet(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		var c net.Conn
		if c, err = n.dialIP(ctx, netip.AddrPortFrom(ip, port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

func (n *Net) dialIP(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
	a = n.named(a)
	from := n.cliA
	if a.Addr().Is4() {
		from = local4
	}
	return n.ns.dial(ctx, from, a)
}

// named replaces the IPv4 alias of a destination by its real address. Our own
// stack always uses that one.
func (n *Net) named(a netip.AddrPort) netip.AddrPort {
	if a.Addr() == svc4 {
		return netip.AddrPortFrom(n.svcA, a.Port())
	}
	if h, ok := n.dests.hash(a.Addr()); ok {
		return netip.AddrPortFrom(n.learn(h), a.Port())
	}
	return a
}

// DialUDP opens a UDP flow to a .dwaalspoor name.
func (n *Net) DialUDP(host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(n.ctx, 20*time.Second)
	defer cancel()
	h, err := n.o.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	return n.ns.dialUDP(n.cliA, netip.AddrPortFrom(n.learn(h), port))
}
