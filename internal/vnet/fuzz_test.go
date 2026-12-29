package vnet

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/session"
)

// An IP packet comes from the other side of a session, so from a stranger. It
// goes through our parser, the firewall, the address rewriting and gVisor.
func FuzzPacket(f *testing.F) {
	f.Add(udp4("192.168.1.2", "93.184.215.14", 1000, 53, []byte("hello")))
	f.Add(udp4("198.18.77.1", "198.19.1.1", 1000, 53, nil))
	f.Add(append([]byte{0x60, 0, 0, 0, 0, 16, 0, 64}, make([]byte, 48)...))
	f.Add(append([]byte{0x60, 0, 0, 0, 0, 16, 58, 64}, make([]byte, 48)...))
	cfg, _ := config.Load(f.TempDir())
	n := &Net{o: Options{Cfg: cfg, Self: func(netip.Addr) bool { return false }}, ctx: f.Context()}
	n.ct.m = map[flow]*state{}
	st, err := newStack(true)
	if err != nil {
		f.Fatal(err)
	}
	e := &exitNode{n: n, st: st, alias: map[aliasKey]netip.Addr{}, back: map[netip.Addr]*aliasRef{}, flows: map[netip.Addr]*atomic.Int64{}, live: map[*live]bool{}}
	st.s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(st.s, 0, 4096, e.tcp).HandlePacket)
	st.s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(st.s, e.udp).HandlePacket)
	go st.pump(f.Context(), func([]byte) {}) // there is no session to answer to
	s := &session.Session{Remote: ident.Hash{1}, Addr: ident.Addr(ident.Hash{1})}
	f.Fuzz(func(t *testing.T, b []byte) {
		if i, ok := parse(b); ok {
			n.ct.outgoing(&i, fromLocal)
			n.ct.incoming(&i, append([]byte(nil), b...))
			if i.src.Is4() {
				c := append([]byte(nil), b...)
				rewrite4(c, 12, netip.MustParseAddr("10.1.2.3"))
				rewrite4(c, 16, netip.MustParseAddr("10.1.2.4"))
				if j, ok := parse(c); !ok || j.src.String() != "10.1.2.3" || j.dst.String() != "10.1.2.4" {
					t.Error("damaged by a new address")
				}
			}
		}
		e.take(s, append([]byte(nil), b...), false)
		e.take(s, append([]byte(nil), b...), true)
	})
}

func FuzzDNS(f *testing.F) {
	f.Add([]byte("ab\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05marty\x0adwaalspoor\x00\x00\x01\x00\x01"))
	f.Add([]byte("ab\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x1c\x00\x01"))
	cfg, _ := config.Load(f.TempDir())
	n := &Net{o: Options{Cfg: cfg, Check: func() error { return errors.New("too small") }}, ctx: f.Context()}
	f.Fuzz(func(t *testing.T, b []byte) { n.answer(b, false) })
}
