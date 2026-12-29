package vnet

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// gateway lets other devices on the local network use this node: they send
// their traffic to this computer, and the kernel passes it to our interface.
//
// Every connection ends here and starts again from our own address. So the
// overlay and the exit never see that there is a tv or a phone behind it.
type gateway struct {
	n    *Net
	st   *userStack
	nets []netip.Prefix
	mu   sync.Mutex
	seen map[netip.Addr]time.Time
	room chan struct{} // connections at the same time, for all devices together
}

// StartGateway opens the door for devices in nets.
func (n *Net) StartGateway(nets []netip.Prefix) error {
	st, err := newStack(true)
	if err != nil {
		return err
	}
	g := &gateway{n: n, st: st, nets: nets, seen: map[netip.Addr]time.Time{}, room: make(chan struct{}, 8192)}
	st.s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(st.s, 0, 4096, g.tcp).HandlePacket)
	st.s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(st.s, g.udp).HandlePacket)
	go st.pump(n.ctx, n.toTUN)
	n.gw.Store(g)
	return nil
}

// Devices counts the devices that used the gateway in the last ten minutes.
func (n *Net) Devices() (c int) {
	g := n.gw.Load()
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for a, t := range g.seen {
		if time.Since(t) < 10*time.Minute {
			c++
		} else {
			delete(g.seen, a)
		}
	}
	return
}

func (g *gateway) serves(a netip.Addr) bool {
	for _, p := range g.nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (g *gateway) take(i *info, b []byte) {
	g.mu.Lock()
	if len(g.seen) < 4096 || !g.seen[i.src].IsZero() {
		g.seen[i.src] = time.Now()
	}
	g.mu.Unlock()
	if i.proto != protoTCP && i.proto != protoUDP {
		g.n.Blocked.Add(1) // ping does not get through an exit
		return
	}
	g.st.inject(b)
}

func (g *gateway) enter() bool {
	select {
	case g.room <- struct{}{}:
		return true
	default:
		return false
	}
}
func (g *gateway) leave() { <-g.room }

// may: a device at home is not the owner of this node. It can go where everybody
// can go, and not to a service here that is only for some, or to the networks in
// lan.reach. Unless the owner says that these devices are trusted.
func (g *gateway) may(proto uint8, to netip.AddrPort) bool {
	n := g.n
	if n.o.Cfg.Gateway.Trusted {
		return true
	}
	to = n.named(to)
	if to.Addr() == n.svcA {
		n.mu.RLock()
		defer n.mu.RUnlock()
		s := n.svcs[svcKey{proto, to.Port()}]
		return s != nil && len(s.Allow) == 0
	}
	return n.behind(to.Addr()) == nil
}

// Every question for a DNS server is for us, whatever server the device chose.
// Many devices have the address of a big company built in.
const dnsPort = 53

func (g *gateway) tcp(r *tcp.ForwarderRequest) {
	_, to := ends(r.ID())
	if !g.enter() {
		r.Complete(true)
		return
	}
	if to.Port() == dnsPort {
		go func() {
			defer g.leave()
			if c := acceptTCP(r); c != nil {
				g.n.dnsStream(c)
			}
		}()
		return
	}
	if !g.may(protoTCP, to) {
		g.n.Blocked.Add(1)
		g.leave()
		r.Complete(true)
		return
	}
	go forwardTCP(r, g.leave, func() (net.Conn, error) {
		ctx, cancel := context.WithTimeout(g.n.ctx, 30*time.Second)
		defer cancel()
		return g.n.dialIP(ctx, to)
	})
}

func (g *gateway) udp(r *udp.ForwarderRequest) bool {
	_, to := ends(r.ID())
	if to.Port() != dnsPort && !g.may(protoUDP, to) {
		g.n.Blocked.Add(1)
		return true
	}
	if !g.enter() {
		return true
	}
	in := acceptUDP(r)
	if in == nil {
		g.leave()
		return true
	}
	if to.Port() == dnsPort {
		go func() {
			defer g.leave()
			defer in.Close()
			b := make([]byte, 1500)
			for {
				in.SetReadDeadline(time.Now().Add(20 * time.Second))
				k, err := in.Read(b)
				if err != nil {
					return
				}
				if a := g.n.answer(append([]byte(nil), b[:k]...), false); a != nil {
					in.Write(a)
				}
			}
		}()
		return true
	}
	go forwardUDP(in, g.leave, func() (net.Conn, error) {
		from, to := local4, g.n.named(to)
		if to.Addr().Is6() {
			from = g.n.cliA
		}
		return g.n.ns.dialUDP(from, to)
	})
	return true
}

// dnsStream answers questions on one TCP connection.
func (n *Net) dnsStream(c net.Conn) {
	defer c.Close()
	for {
		c.SetDeadline(time.Now().Add(20 * time.Second))
		q, err := readDNS(c)
		if err != nil {
			return
		}
		if r := n.answer(q, true); r != nil {
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
		}
	}
}
