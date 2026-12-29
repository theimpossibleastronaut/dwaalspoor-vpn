package vnet

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/ident"
)

// Loopback mode makes .dwaalspoor names work without a network interface, so
// without a driver. Every destination gets its own address in 127.19.0.0/16,
// which only exists on this computer. The node listens there on a list of
// ports and passes connections on through the overlay.
//
// What it cannot do: ports that are not on the list, and traffic to the
// ordinary internet. For that the operating system needs a real interface.
var (
	LoopDNS    = netip.MustParseAddr("127.18.0.53")
	loopOwn    = netip.MustParseAddr("127.18.0.3") // our own services
	maxLoops   = 256                               // destinations with open listeners
	loopLinger = 2 * time.Hour
)

type loops struct {
	mu    sync.Mutex
	m     map[netip.Addr]*loop
	ports []int
	bad   map[int]bool // ports we already complained about
}

type loop struct {
	h     ident.Hash
	used  time.Time
	close []func() error
}

// loopAddr is the loopback address of a destination: the same numbers as its
// IPv4 alias, so it is usually stable too.
func (n *Net) loopAddr(h ident.Hash) (netip.Addr, bool) {
	if h == n.o.Svc.Keys.Hash {
		return loopOwn, true
	}
	a, ok := n.alias4(h)
	if !ok {
		return a, false
	}
	b := a.As4()
	return netip.AddrFrom4([4]byte{127, 19, b[2], b[3]}), true
}

// StartLoopback opens the DNS server for this mode. From then on every name
// that is looked up gets listeners.
func (n *Net) StartLoopback(ports []int) error {
	at := net.JoinHostPort(LoopDNS.String(), "53")
	pc, err := net.ListenPacket("udp4", at)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp4", at)
	if err != nil {
		pc.Close()
		return err
	}
	n.loop.Store(&loops{m: map[netip.Addr]*loop{}, ports: ports, bad: map[int]bool{}})
	n.dnsUDP(pc)
	n.dnsTCP(l)
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-n.ctx.Done():
				pc.Close()
				l.Close()
				n.loop.Load().drop(func(*loop) bool { return true })
				return
			case <-t.C:
				n.loop.Load().drop(func(x *loop) bool { return time.Since(x.used) > loopLinger })
			}
		}
	}()
	return nil
}

func (s *loops) drop(f func(*loop) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for a, x := range s.m {
		if f(x) {
			for _, c := range x.close {
				c()
			}
			delete(s.m, a)
		}
	}
}

// openLoop makes sure a destination can be reached on its loopback address.
func (n *Net) openLoop(h ident.Hash) (netip.Addr, bool) {
	a, ok := n.loopAddr(h)
	if !ok {
		return a, false
	}
	s := n.loop.Load()
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.m[a]; x != nil && x.h == h {
		x.used = time.Now()
		return a, true
	} else if x != nil { // this address was of somebody else, long ago
		for _, c := range x.close {
			c()
		}
		delete(s.m, a)
	}
	if len(s.m) >= maxLoops { // make room: the one that was not used for the longest time
		var old netip.Addr
		for k, x := range s.m {
			if !old.IsValid() || x.used.Before(s.m[old].used) {
				old = k
			}
		}
		for _, c := range s.m[old].close {
			c()
		}
		delete(s.m, old)
	}
	x := &loop{h: h, used: time.Now()}
	for _, p := range s.ports {
		at := netip.AddrPortFrom(a, uint16(p))
		if l, err := net.Listen("tcp4", at.String()); err == nil {
			x.close = append(x.close, l.Close)
			go n.loopTCP(l, h, uint16(p))
		} else if !s.bad[p] {
			s.bad[p] = true
			n.o.Log.Warn("loopback", "port %d cannot be used, another program holds it: %v", p, err)
		}
		if pc, err := net.ListenPacket("udp4", at.String()); err == nil {
			x.close = append(x.close, pc.Close)
			go n.relayUDP(pc, func() (net.Conn, error) {
				return n.ns.dialUDP(n.cliA, netip.AddrPortFrom(n.learn(h), uint16(p)))
			})
		}
	}
	s.m[a] = x
	return a, true
}

func (n *Net) loopTCP(l net.Listener, h ident.Hash, port uint16) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			ctx, cancel := context.WithTimeout(n.ctx, 45*time.Second)
			defer cancel()
			out, err := n.dialIP(ctx, netip.AddrPortFrom(n.learn(h), port))
			if err != nil {
				c.(*net.TCPConn).SetLinger(0) // a reset, not a polite goodbye
				return
			}
			defer out.Close()
			splice(c, out)
		}()
	}
}

// dnsUDP and dnsTCP answer DNS questions, on our own stack or on the loopback.
func (n *Net) dnsUDP(pc net.PacketConn) {
	go func() {
		b := make([]byte, 1500)
		for {
			k, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			q := append([]byte(nil), b[:k]...)
			go func() {
				if r := n.answer(q, false); r != nil {
					pc.WriteTo(r, from)
				}
			}()
		}
	}()
}

func (n *Net) dnsTCP(l net.Listener) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go n.dnsStream(c)
		}
	}()
}
