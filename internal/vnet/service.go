package vnet

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
)

type service struct {
	config.Service
	close func()
	room  room // for connections at the same time
}

// room has a limited number of places. As long as half of it is free, anyone can
// take what he wants. After that everybody gets an equal part, so that one visitor
// cannot keep the others out.
type room struct {
	mu  sync.Mutex
	n   int
	who map[netip.Addr]int
}

const roomSize = 1024

func (r *room) enter(a netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n >= roomSize || r.n >= roomSize/2 && r.who[a] >= max(roomSize/(2*(len(r.who)+1)), 8) {
		return false
	}
	if r.who == nil {
		r.who = map[netip.Addr]int{}
	}
	r.n++
	r.who[a]++
	return true
}

func (r *room) leave(a netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n--
	if r.who[a]--; r.who[a] <= 0 {
		delete(r.who, a)
	}
}

// SetServices replaces the set of exposed services, without a restart.
func (n *Net) SetServices(list []config.Service) error {
	n.mu.Lock()
	for k, s := range n.svcs {
		s.close()
		delete(n.svcs, k)
	}
	n.mu.Unlock()
	var errs []error
	for _, c := range list {
		if err := n.addService(c); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (n *Net) addService(c config.Service) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s := &service{Service: c}
	at, at4 := netip.AddrPortFrom(n.svcA, uint16(c.Port)), netip.AddrPortFrom(svc4, uint16(c.Port))
	k := svcKey{protoTCP, uint16(c.Port)}
	if c.Proto == "udp" {
		k.proto = protoUDP
		pc, err := n.ns.listenUDP(at)
		if err != nil {
			return err
		}
		pc4, err := n.ns.listenUDP(at4)
		if err != nil {
			pc.Close()
			return err
		}
		s.close = func() { pc.Close(); pc4.Close() }
		go n.serveUDP(s, pc)
		go n.serveUDP(s, pc4)
	} else {
		l, err := n.ns.listen(at)
		if err != nil {
			return err
		}
		l4, err := n.ns.listen(at4)
		if err != nil {
			l.Close()
			return err
		}
		s.close = func() { l.Close(); l4.Close() }
		go n.serveTCP(s, l)
		go n.serveTCP(s, l4)
	}
	n.mu.Lock()
	n.svcs[k] = s
	n.mu.Unlock()
	n.learnNames(c.Allow...)
	return nil
}

// learnNames looks up the names in a list, in the background. A hash is known at
// once. Every list that known is used for must come by here first.
func (n *Net) learnNames(list ...string) {
	for _, a := range list {
		if h, err := ident.ParseHash(a); err == nil {
			n.mu.Lock()
			n.allow[strings.ToLower(a)] = h
			n.mu.Unlock()
		} else {
			go n.resolveAllowed(a)
		}
	}
}

// reviewNames looks up all names in lists again. Who does not have the name any
// more has no access any more.
func (n *Net) reviewNames() {
	n.mu.RLock()
	defer n.mu.RUnlock()
	for a := range n.allow {
		if _, err := ident.ParseHash(a); err != nil {
			go n.resolveOnce(a)
		}
	}
}

func (n *Net) resolveOnce(name string) bool {
	ctx, cancel := context.WithTimeout(n.ctx, 30*time.Second)
	defer cancel()
	h, err := n.o.Resolve(ctx, name)
	if err != nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	k := strings.ToLower(name)
	if old, ok := n.allow[k]; ok && old != h {
		n.o.Log.Warn("access", "%s has another owner now: in your lists it means the new one. Use the long address to be sure", name)
	}
	n.allow[k] = h
	return true
}

func (n *Net) resolveAllowed(name string) {
	for n.ctx.Err() == nil {
		if n.resolveOnce(name) {
			return
		}
		select {
		case <-n.ctx.Done():
		case <-time.After(30 * time.Second):
		}
	}
}

// serviceAllowed is the gate in front of everything local. No entry, no access.
func (n *Net) serviceAllowed(i *info, from ident.Hash) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	s := n.svcs[svcKey{i.proto, i.dport}]
	if s == nil {
		return false
	}
	return len(s.Allow) == 0 || from == n.o.Client.Keys.Hash || n.listed(s.Allow, from)
}

// allowed tells whether from is in a list of names and hashes. An empty list is
// nobody.
func (n *Net) allowed(list []string, from ident.Hash) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.listed(list, from)
}

func (n *Net) listed(list []string, from ident.Hash) bool {
	for _, a := range list {
		if h := n.known(a); h == from && !h.IsZero() {
			return true
		}
	}
	return false
}

// known is the hash behind a name, or zero as long as it is looked up. It runs
// for every packet, so it does no work of its own.
func (n *Net) known(a string) ident.Hash { return n.allow[strings.ToLower(a)] }

func (n *Net) serveTCP(s *service, l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		a, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		if !s.room.enter(a.Addr()) {
			c.Close()
			continue
		}
		go func() {
			defer s.room.leave(a.Addr())
			defer c.Close()
			t, err := n.dialTarget("tcp", s.Target)
			if err != nil {
				n.ServiceErrs.Add(1)
				n.o.Log.Warn("service", "%s: target %s does not answer", s.Name, s.Target)
				return
			}
			defer t.Close()
			if s.ProxyProtocol {
				if _, err := t.Write(n.proxyV2(c.RemoteAddr(), uint16(s.Port))); err != nil {
					return
				}
			}
			splice(c, t)
		}()
	}
}

// dialTarget connects to a local program. The control port and the proxy of this
// node are refused here, after the name was looked up: "localhost" is not the
// only name for this computer, and a name can change after a service was added.
func (n *Net) dialTarget(network, target string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		if n.own(address) {
			return errOwn
		}
		return nil
	}}
	return d.DialContext(n.ctx, network, target)
}

var errOwn = errors.New("the control port and the proxy of this node cannot be exposed")

func (n *Net) own(address string) bool {
	a, err := netip.ParseAddrPort(address)
	if err != nil {
		return true
	}
	for _, l := range []string{n.o.Cfg.Control.Listen, n.o.Cfg.Socks.Listen} {
		if o, err := netip.ParseAddrPort(l); err == nil && o.Port() == a.Port() && (a.Addr().Unmap().IsLoopback() || a.Addr().IsUnspecified()) {
			return true
		}
	}
	return false
}

// proxyV2 tells the backend who the client is (PROXY protocol version 2). It is
// always the overlay IPv6 address: an IPv4 alias means nothing to anybody else.
func (n *Net) proxyV2(src net.Addr, port uint16) []byte {
	b := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x21, 0x21, 0, 36)
	s, _ := netip.ParseAddrPort(src.String())
	from := s.Addr()
	if h, ok := n.visitors.hash(from); ok {
		from = ident.Addr(h)
	}
	x, y := from.As16(), n.svcA.As16()
	b = append(append(b, x[:]...), y[:]...)
	b = binary.BigEndian.AppendUint16(b, s.Port())
	return binary.BigEndian.AppendUint16(b, port)
}

type closeWriter interface{ CloseWrite() error }

// splice copies both ways and passes on half-closed connections.
func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		buf := make([]byte, 64<<10)
		for {
			k, err := src.Read(buf)
			if k > 0 {
				// Somebody who asks for a lot and then does not take it keeps our
				// memory busy. Five minutes is long enough for a paused video.
				dst.SetWriteDeadline(time.Now().Add(5 * time.Minute))
				if _, err := dst.Write(buf[:k]); err != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if w, ok := dst.(closeWriter); ok {
			w.CloseWrite()
		} else {
			dst.Close()
		}
		// Give the other direction time to finish, but not forever.
		src.SetReadDeadline(time.Now().Add(time.Minute))
		dst.SetReadDeadline(time.Now().Add(10 * time.Minute))
	}
	wg.Go(func() { cp(a, b) })
	wg.Go(func() { cp(b, a) })
	wg.Wait()
}

func (n *Net) serveUDP(s *service, pc net.PacketConn) {
	n.relayUDP(pc, func() (net.Conn, error) { return n.dialTarget("udp", s.Target) })
}

// relayUDP gives every sender its own connection made by dial.
func (n *Net) relayUDP(pc net.PacketConn, dial func() (net.Conn, error)) {
	var mu sync.Mutex
	var places room
	m := map[string]net.Conn{}
	b := make([]byte, 65536)
	for {
		k, from, err := pc.ReadFrom(b)
		if err != nil {
			mu.Lock()
			for _, c := range m {
				c.Close()
			}
			mu.Unlock()
			return
		}
		key := from.String()
		mu.Lock()
		c := m[key]
		if c == nil {
			a, _ := netip.ParseAddrPort(key)
			if !places.enter(a.Addr()) {
				mu.Unlock()
				continue
			}
			if c, err = dial(); err != nil {
				places.leave(a.Addr())
				mu.Unlock()
				n.ServiceErrs.Add(1)
				continue
			}
			m[key] = c
			go func() {
				defer func() {
					mu.Lock()
					delete(m, key)
					mu.Unlock()
					places.leave(a.Addr())
					c.Close()
				}()
				r := make([]byte, 65536)
				for {
					c.SetReadDeadline(time.Now().Add(3 * time.Minute))
					k, err := c.Read(r)
					if err != nil {
						return
					}
					pc.WriteTo(r[:k], from)
				}
			}()
		}
		mu.Unlock()
		c.Write(b[:k])
	}
}
