package vnet

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
)

func IsOverlayName(s string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(s, ".")), "."+ident.TLD)
}

// serveDNS answers on the virtual resolver address inside the tunnel.
func (n *Net) serveDNS() {
	for _, a := range []netip.Addr{DNS4, DNS6} {
		at := netip.AddrPortFrom(a, 53)
		if pc, err := n.ns.listenUDP(at); err == nil {
			n.dnsUDP(pc)
		}
		if l, err := n.ns.listen(at); err == nil {
			n.dnsTCP(l)
		}
	}
}

func readDNS(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

// watched is a name that only we know. When a question for it arrives here, the
// DNS of this computer goes through us.
type watched struct {
	name string
	seen atomic.Bool
}

// WatchDNS returns a function that tells whether someone asked for name here.
func (n *Net) WatchDNS(name string) func() bool {
	w := &watched{name: name + "."}
	n.watch.Store(w)
	return w.seen.Load
}

func (n *Net) answer(q []byte, tcp bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil
	}
	qu, err := p.Question()
	if err != nil {
		return nil
	}
	name := qu.Name.String()
	if w := n.watch.Load(); w != nil && strings.EqualFold(name, w.name) {
		w.seen.Store(true)
	}
	reply := func(code dnsmessage.RCode, addr netip.Addr) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: code})
		b.EnableCompression()
		b.StartQuestions()
		b.Question(qu)
		if addr.IsValid() {
			b.StartAnswers()
			rh := dnsmessage.ResourceHeader{Name: qu.Name, Class: dnsmessage.ClassINET, TTL: 60}
			if addr.Is4() {
				b.AResource(rh, dnsmessage.AResource{A: addr.As4()})
			} else {
				b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: addr.As16()})
			}
		}
		out, _ := b.Finish()
		return out
	}
	if !IsOverlayName(name) {
		if n.o.Cfg.VPN.Mode != "full" {
			if up := n.SystemDNS.Load(); up != nil { // we replaced the system resolver: pass it on
				if r := n.systemDNS(q, *up, tcp); r != nil {
					return r
				}
				return reply(dnsmessage.RCodeServerFailure, netip.Addr{})
			}
			return reply(dnsmessage.RCodeRefused, netip.Addr{})
		}
		r, err := n.forwardDNS(n.ctx, q, tcp)
		if err != nil {
			return reply(dnsmessage.RCodeServerFailure, netip.Addr{})
		}
		return r
	}
	ctx, cancel := context.WithTimeout(n.ctx, 12*time.Second)
	defer cancel()
	if n.o.Check() != nil { // "try again later" is the honest answer, not "does not exist"
		return reply(dnsmessage.RCodeServerFailure, netip.Addr{})
	}
	d, err := n.o.Resolve(ctx, name)
	if err != nil {
		if ctx.Err() != nil {
			return reply(dnsmessage.RCodeServerFailure, netip.Addr{})
		}
		return reply(dnsmessage.RCodeNameError, netip.Addr{})
	}
	a := n.learn(d)
	switch loop := n.loop.Load() != nil; qu.Type {
	case dnsmessage.TypeA:
		if loop {
			a = n.openLoop(d)
		} else {
			a = n.alias4(d)
		}
	case dnsmessage.TypeAAAA:
		if loop || n.NoIPv6.Load() {
			return reply(dnsmessage.RCodeSuccess, netip.Addr{})
		}
	default: // the name exists, but has nothing of this type
		return reply(dnsmessage.RCodeSuccess, netip.Addr{})
	}
	if d != n.o.Svc.Keys.Hash { // the program connects in a moment: be ready
		go func() {
			ctx, cancel := context.WithTimeout(n.ctx, 30*time.Second)
			defer cancel()
			n.o.Client.Session(ctx, d)
		}()
	}
	return reply(dnsmessage.RCodeSuccess, a)
}

func (n *Net) systemDNS(q []byte, servers []netip.AddrPort, tcp bool) []byte {
	d := net.Dialer{Timeout: 3 * time.Second, Control: n.o.Dialer}
	for _, s := range servers {
		c, err := d.DialContext(n.ctx, map[bool]string{true: "tcp", false: "udp"}[tcp], s.String())
		if err != nil {
			continue
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var r []byte
		if tcp {
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
			r, err = readDNS(c)
		} else {
			c.Write(q)
			b := make([]byte, 4096)
			var k int
			k, err = c.Read(b)
			r = b[:k]
		}
		c.Close()
		if err == nil && len(r) > 12 {
			return r
		}
	}
	return nil
}

// forwardDNS asks the upstream server through the exit. A question for a
// clearnet name never leaves through the normal connection.
func (n *Net) forwardDNS(ctx context.Context, q []byte, tcp bool) ([]byte, error) {
	up, err := netip.ParseAddrPort(n.o.Cfg.VPN.DNSUp)
	if err != nil {
		return nil, err
	}
	if tcp {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		c, err := n.dialIP(ctx, up)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		return readDNS(c)
	}
	from := local4
	if up.Addr().Is6() {
		from = n.cliA
	}
	c, err := n.ns.dialUDP(from, up)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	b := make([]byte, 4096)
	for range 4 { // UDP over a lossy path: ask again
		c.Write(q)
		c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
		for {
			k, err := c.Read(b)
			if err != nil {
				break
			}
			if k > 12 && b[0] == q[0] && b[1] == q[1] {
				return b[:k], nil
			}
		}
	}
	return nil, errors.New("dns: no answer through the exit")
}

func (n *Net) lookupClearnet(ctx context.Context, host string) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(cryptox.RandomUint64()), RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	r, err := n.forwardDNS(ctx, q, false)
	if err != nil {
		return nil, err
	}
	var m dnsmessage.Message
	if err := m.Unpack(r); err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range m.Answers {
		if x, ok := a.Body.(*dnsmessage.AResource); ok {
			out = append(out, netip.AddrFrom4(x.A))
		}
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}
