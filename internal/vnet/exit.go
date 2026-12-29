package vnet

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/session"
)

// exitNode forwards traffic to addresses outside the overlay. It works
// completely in user space: no NAT rules, no root, the same on every OS.
//
// There are two ways in, and they are strictly apart:
//
//	exit address   for everyone, when exit.enabled is on: only the internet
//	our own name   only for the nodes in exit.allow (the internet) and in
//	               lan.allow (the networks in lan.share)
//
// Someone who is not in a list gets no answer on our own name. Otherwise anyone
// could find out which name belongs to which IP address.
type exitNode struct {
	n      *Net
	st     *userStack
	block  []netip.Prefix
	share  []netip.Prefix
	mu     sync.Mutex
	alias  map[aliasKey]netip.Addr // every client looks like 198.18.77.x: give each its own
	back   map[netip.Addr]*aliasRef
	next   uint32
	who    map[ident.Hash]*guest
	open   atomic.Int64 // of everybody together
	live   map[*live]bool
	Denied atomic.Uint64
}

// maxExitFlows is for all clients together. A new client costs an attacker
// nothing, so a limit per client is not enough: every flow is an open file, and
// without files the whole node stops working.
const maxExitFlows = 8192

// A client chooses its own IPv4 address, so without a limit it could take all
// places in the table. It needs one for its programs and one for the node itself.
const (
	maxExitAddrs = 60000
	maxPerGuest  = 8
)

// guest is one client, with all its addresses.
type guest struct {
	flows atomic.Int64
	addrs int
}

// aliasKey is a client, not a session: a flow survives when a client makes a
// new session.
type aliasKey struct {
	h   ident.Hash
	a   netip.Addr
	own bool // came in on our own name
}
type aliasRef struct {
	key  aliasKey
	s    *session.Session // the last one we heard from
	last int64
}

func newExit(n *Net) (*exitNode, error) {
	st, err := newStack(true)
	if err != nil {
		return nil, err
	}
	e := &exitNode{n: n, st: st, alias: map[aliasKey]netip.Addr{}, back: map[netip.Addr]*aliasRef{}, who: map[ident.Hash]*guest{}, live: map[*live]bool{}}
	for _, p := range n.o.Cfg.Exit.BlockNets {
		x, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, err
		}
		e.block = append(e.block, x)
	}
	for _, p := range n.o.Cfg.LAN.Share {
		x, err := config.LocalNet(p)
		if err != nil {
			return nil, err
		}
		e.share = append(e.share, x)
	}
	st.s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(st.s, 0, 4096, e.tcp).HandlePacket)
	st.s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(st.s, e.udp).HandlePacket)
	go st.pump(n.ctx, e.toSession)
	return e, nil
}

// permitted decides for every new flow. Private networks are never reachable for
// strangers: an exit must not become a way into the home of its operator.
func (e *exitNode) permitted(from netip.Addr, a netip.AddrPort) bool {
	e.mu.Lock()
	r := e.back[from]
	e.mu.Unlock()
	if r == nil {
		return false
	}
	cfg, ip := e.n.o.Cfg, a.Addr().Unmap()
	if r.key.own {
		for _, p := range e.share {
			if p.Contains(ip) {
				return e.n.allowed(cfg.LAN.Allow, r.key.h)
			}
		}
		if !e.n.allowed(cfg.Exit.Allow, r.key.h) {
			return false
		}
	}
	if !link.Public(ip) && !cfg.Dev.AllowPrivate || slices.Contains(cfg.Exit.BlockPorts, int(a.Port())) {
		return false
	}
	for _, p := range e.block {
		if p.Contains(ip) {
			return false
		}
	}
	if !cfg.Dev.AllowPrivate { // the machine itself, or the router in front of it, on its public address
		if e.n.o.Self(ip) {
			return false
		}
		if l, err := net.InterfaceAddrs(); err == nil {
			for _, x := range l {
				if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Unmap() == ip {
					return false
				}
			}
		}
	}
	return true
}

// friend tells whether h may use us on our own name.
func (e *exitNode) friend(h ident.Hash) bool {
	return e.n.allowed(e.n.o.Cfg.Exit.Allow, h) || len(e.share) > 0 && e.n.allowed(e.n.o.Cfg.LAN.Allow, h)
}

// strangers get packets in on the exit address.
func (e *exitNode) strangers(s *session.Session, kind byte, b []byte) {
	if kind == session.KindExit {
		e.take(s, b, false)
	}
}

func (e *exitNode) take(s *session.Session, b []byte, own bool) {
	i, ok := parse(b)
	if !ok || i.proto != protoTCP && i.proto != protoUDP {
		return
	}
	k, now := aliasKey{s.Remote, i.src, own}, time.Now().Unix()
	if i.src.Is6() && !own && i.src != s.Addr {
		return
	}
	a, ok := e.place(k, s, now)
	if !ok {
		return
	}
	if a.Is4() {
		rewrite4(b, 12, a)
	}
	e.st.inject(b)
}

// place finds the address that a client has in our stack, or gives it one.
func (e *exitNode) place(k aliasKey, s *session.Session, now int64) (a netip.Addr, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a = k.a
	if a.Is4() {
		a = e.alias[k]
	}
	r := e.back[a]
	if r != nil && r.key != k {
		if now-r.last < 600 { // somebody else has this address
			return a, false
		}
		e.forget(a, r)
		r = nil
	}
	if r == nil {
		if len(e.back) >= maxExitAddrs && !e.tidy(now) {
			return a, false
		}
		g := e.who[k.h]
		if g == nil {
			g = &guest{}
			e.who[k.h] = g
		}
		if g.addrs >= maxPerGuest {
			return a, false
		}
		g.addrs++
		if k.a.Is4() {
			for { // 100.64.0.0/10
				e.next = (e.next + 1) & 0x3fffff
				a = netip.AddrFrom4([4]byte{100, 64 | byte(e.next>>16), byte(e.next >> 8), byte(e.next)})
				if e.back[a] == nil {
					break
				}
			}
			e.alias[k] = a
		}
	}
	e.back[a] = &aliasRef{k, s, now}
	return a, true
}

// forget drops one address. e.mu is held.
func (e *exitNode) forget(a netip.Addr, r *aliasRef) {
	delete(e.back, a)
	delete(e.alias, r.key)
	if g := e.who[r.key.h]; g != nil {
		if g.addrs--; g.addrs <= 0 && g.flows.Load() == 0 {
			delete(e.who, r.key.h)
		}
	}
}

// tidy makes room in a full table: it looks at a few addresses and drops those that
// were quiet for a minute and have no connections.
func (e *exitNode) tidy(now int64) (found bool) {
	n := 0
	for a, r := range e.back {
		if g := e.who[r.key.h]; now-r.last > 60 && (g == nil || g.flows.Load() == 0) {
			e.forget(a, r)
			found = true
		}
		if n++; n >= 100 {
			break
		}
	}
	return
}

func (e *exitNode) toSession(b []byte) {
	i, ok := parse(b)
	if !ok {
		return
	}
	e.mu.Lock()
	r := e.back[i.dst]
	e.mu.Unlock()
	if r == nil {
		return
	}
	if i.dst.Is4() {
		rewrite4(b, 16, r.key.a)
	}
	r.s.Send(session.KindExit, b)
}

// live is an outside connection that remembers when it was last used.
type live struct {
	net.Conn
	e    *exitNode
	last atomic.Int64
}

func (e *exitNode) watch(c net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	l := &live{Conn: c, e: e}
	l.last.Store(time.Now().Unix())
	e.mu.Lock()
	e.live[l] = true
	e.mu.Unlock()
	return l, nil
}
func (l *live) Read(b []byte) (int, error) {
	n, err := l.Conn.Read(b)
	l.last.Store(time.Now().Unix())
	return n, err
}
func (l *live) Write(b []byte) (int, error) {
	l.last.Store(time.Now().Unix())
	return l.Conn.Write(b)
}
func (l *live) CloseWrite() error {
	if w, ok := l.Conn.(closeWriter); ok {
		return w.CloseWrite()
	}
	return nil
}
func (l *live) Close() error {
	l.e.mu.Lock()
	delete(l.e.live, l)
	l.e.mu.Unlock()
	return l.Conn.Close()
}

// patience is how long a silent connection may stay. That is forever, until many
// are open: then somebody may be keeping all places busy with silence.
func patience(open, room int64) time.Duration {
	switch {
	case open*2 < room:
		return 0
	case open*10 < room*9:
		return 10 * time.Minute
	}
	return time.Minute
}

func (e *exitNode) sweep() {
	old := time.Now().Add(-2 * time.Hour).Unix()
	e.mu.Lock()
	defer e.mu.Unlock()
	if d := patience(e.open.Load(), maxExitFlows); d > 0 {
		for l := range e.live {
			if time.Since(time.Unix(l.last.Load(), 0)) > d {
				go l.Close()
			}
		}
	}
	for a, r := range e.back {
		if r.last < old {
			e.forget(a, r)
		}
	}
	for h, g := range e.who {
		if g.addrs <= 0 && g.flows.Load() == 0 {
			delete(e.who, h)
		}
	}
}

// claim counts the open flows of one client, over all addresses that it uses.
func (e *exitNode) claim(a netip.Addr) (release func(), ok bool) {
	e.mu.Lock()
	r := e.back[a]
	if r == nil || e.who[r.key.h] == nil {
		e.mu.Unlock()
		return nil, false
	}
	c := &e.who[r.key.h].flows
	e.mu.Unlock()
	if c.Add(1) > int64(e.n.o.Cfg.Exit.MaxFlows) || e.open.Load() >= maxExitFlows {
		c.Add(-1)
		return nil, false
	}
	e.open.Add(1)
	return func() { c.Add(-1); e.open.Add(-1) }, true
}

func (e *exitNode) tcp(r *tcp.ForwarderRequest) {
	from, to := ends(r.ID())
	release, ok := e.claim(from)
	if !ok || !e.permitted(from, to) {
		if ok {
			release()
		}
		e.Denied.Add(1)
		r.Complete(true)
		return
	}
	go forwardTCP(r, release, func() (net.Conn, error) {
		d := net.Dialer{Timeout: 10 * time.Second, Control: e.n.o.Dialer}
		return e.watch(d.DialContext(e.n.ctx, "tcp", to.String()))
	})
}

func (e *exitNode) udp(r *udp.ForwarderRequest) bool {
	from, to := ends(r.ID())
	if !e.permitted(from, to) {
		e.Denied.Add(1)
		return true
	}
	release, ok := e.claim(from)
	if !ok {
		return true
	}
	in := acceptUDP(r)
	if in == nil {
		release()
		return true
	}
	go forwardUDP(in, release, func() (net.Conn, error) {
		d := net.Dialer{Control: e.n.o.Dialer}
		return e.watch(d.DialContext(e.n.ctx, "udp", to.String()))
	})
	return true
}
