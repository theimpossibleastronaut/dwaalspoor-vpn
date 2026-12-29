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
	flows  map[netip.Addr]*atomic.Int64
	open   atomic.Int64 // of everybody together
	live   map[*live]bool
	Denied atomic.Uint64
}

// maxExitFlows is for all clients together. A new client costs an attacker
// nothing, so a limit per client is not enough: every flow is an open file, and
// without files the whole node stops working.
const maxExitFlows = 8192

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
	e := &exitNode{n: n, st: st, alias: map[aliasKey]netip.Addr{}, back: map[netip.Addr]*aliasRef{}, flows: map[netip.Addr]*atomic.Int64{}, live: map[*live]bool{}}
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
	if i.src.Is6() {
		if !own && i.src != s.Addr {
			return
		}
		e.mu.Lock()
		if r := e.back[i.src]; r != nil && r.key != k && now-r.last < 600 { // somebody else has this address
			e.mu.Unlock()
			return
		}
		e.back[i.src] = &aliasRef{k, s, now}
		e.mu.Unlock()
		e.st.inject(b)
		return
	}
	e.mu.Lock()
	a, ok := e.alias[k]
	if !ok {
		if len(e.alias) > 60000 {
			e.mu.Unlock()
			return
		}
		for { // 100.64.0.0/10
			e.next = (e.next + 1) & 0x3fffff
			a = netip.AddrFrom4([4]byte{100, 64 | byte(e.next>>16), byte(e.next >> 8), byte(e.next)})
			if e.back[a] == nil {
				break
			}
		}
		e.alias[k] = a
	}
	e.back[a] = &aliasRef{k, s, now}
	e.mu.Unlock()
	rewrite4(b, 12, a)
	e.st.inject(b)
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
			delete(e.back, a)
			delete(e.alias, r.key)
			delete(e.flows, a)
		}
	}
}

// claim counts the open flows of one client.
func (e *exitNode) claim(a netip.Addr) (release func(), ok bool) {
	e.mu.Lock()
	c := e.flows[a]
	if c == nil {
		c = &atomic.Int64{}
		e.flows[a] = c
	}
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
