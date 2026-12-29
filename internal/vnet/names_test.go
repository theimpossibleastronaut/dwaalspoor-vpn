package vnet

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/session"
)

// An alias that a program may still use never goes to somebody else.
func TestAliases(t *testing.T) {
	for _, p := range []netip.Prefix{aliasNet, visitorNet} {
		x := newAliases(p)
		hash := func(i int) ident.Hash { return ident.Hash{1, byte(i >> 16), byte(i >> 8), byte(i), 30: 7, 31: 7} } // all want the same address
		x.to[hash(1<<20)] = &alias{h: hash(1 << 20), used: time.Now().Unix()}
		for i := len(x.to); i < maxAliases; i++ { // filling it the normal way takes long
			x.to[hash(i+1)] = &alias{h: hash(i + 1), used: time.Now().Unix()}
		}
		if _, ok := x.give(hash(0)); ok {
			t.Fatal("a place in a full table")
		}
		for _, y := range x.to {
			y.used = 0
		}
		a, ok := x.give(hash(0))
		b, ok2 := x.give(ident.Hash{2, 30: 7, 31: 7})
		if !ok || !ok2 || a == b || !p.Contains(a) || !p.Contains(b) {
			t.Fatal(a, b)
		}
		if h, ok := x.hash(a); !ok || h != hash(0) {
			t.Fatal("wrong way back")
		}
	}
	if aliasNet.Overlaps(visitorNet) || !reserved4.Contains(visitorNet.Addr()) || visitorNet.Contains(svc4) || visitorNet.Contains(DNS4) || visitorNet.Contains(TUN4) {
		t.Fatal("the networks are in each other's way")
	}
}

// An address with a zone is not a name.
func TestDialName(t *testing.T) {
	asked := ""
	n := &Net{o: Options{Check: func() error { return nil }, Resolve: func(_ context.Context, s string) (ident.Hash, error) {
		asked = s
		return ident.Hash{}, errors.New("no such name")
	}}}
	const s = "::ffff:192.168.1.1%.dwaalspoor"
	if _, err := n.Dial(t.Context(), s, 80); err == nil || asked != s {
		t.Fatal("went to an address", err)
	}
}

func TestOverlayPTR(t *testing.T) {
	for s, want := range map[string]bool{
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.5.d.f.ip6.arpa.": true,
		"0.a.5.D.F.IP6.ARPA.": true, "a.5.d.f.ip6.arpa.": true, "3.2.19.198.in-addr.arpa.": true, "53.77.18.198.in-addr.arpa.": true, "1.2.19.127.in-addr.arpa.": true,
		"b.5.d.f.ip6.arpa.": false, "1.1.20.198.in-addr.arpa.": false, "1.1.1.1.in-addr.arpa.": false, "1.119.198.in-addr.arpa.": false, "example.com.": false,
	} {
		if isOverlayPTR(s) != want {
			t.Error(s)
		}
	}
	// It is answered here, also when everything else is not ready.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("3.2.19.198.in-addr.arpa."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	var m dnsmessage.Message
	if err := m.Unpack((&Net{}).answer(q, false)); err != nil || m.RCode != dnsmessage.RCodeNameError {
		t.Error("PTR:", m.RCode, err)
	}
}

func TestPointsTo(t *testing.T) {
	answer := func(l ...string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
		b.StartQuestions()
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.com."), Class: dnsmessage.ClassINET}
		b.Question(dnsmessage.Question{Name: h.Name, Type: dnsmessage.TypeA, Class: h.Class})
		b.StartAnswers()
		b.CNAMEResource(h, dnsmessage.CNAMEResource{CNAME: h.Name})
		for _, s := range l {
			if a := netip.MustParseAddr(s); a.Is4() {
				b.AResource(h, dnsmessage.AResource{A: a.As4()})
			} else {
				b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a.As16()})
			}
		}
		r, _ := b.Finish()
		return r
	}
	// Browsers also take addresses from this one.
	https := func(v4, v6 []byte) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
		b.StartAnswers()
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.com."), Class: dnsmessage.ClassINET}
		x := dnsmessage.SVCBResource{Priority: 1, Target: h.Name}
		x.SetParam(dnsmessage.SVCParamIPv4Hint, v4)
		x.SetParam(dnsmessage.SVCParamIPv6Hint, v6)
		b.HTTPSResource(h, dnsmessage.HTTPSResource{SVCBResource: x})
		b.SVCBResource(h, x)
		r, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	good6, bad6 := netip.MustParseAddr("2606:4700::1").AsSlice(), netip.MustParseAddr("fd5a::1").AsSlice()
	inside := func(a netip.Addr) bool { return !outside(a) }
	for _, c := range []struct {
		r    []byte
		want bool
	}{
		{answer(), false}, {answer("1.1.1.1", "2606:4700::1"), false}, {answer("192.168.1.1"), false}, // the resolver at home may say that
		{answer("1.1.1.1", "198.19.1.1"), true}, {answer("fd5a::1"), true}, {answer("::ffff:198.19.1.1"), true},
		{answer("1.1.1.1")[:40], true}, {nil, true},
		{https([]byte{1, 1, 1, 1}, good6), false}, {https([]byte{1, 1, 1, 1, 198, 19, 1, 1}, good6), true},
		{https([]byte{1, 1, 1, 1}, append(good6, bad6...)), true}, {https([]byte{1, 1, 1}, good6), true},
	} {
		if pointsTo(c.r, inside) != c.want {
			t.Errorf("%x", c.r)
		}
	}
}

// Devices behind the gateway are guests.
func TestGatewayGuests(t *testing.T) {
	cfg, _ := config.Load(t.TempDir())
	r, err := config.ParseReach("home.dwaalspoor 192.168.1.0/24 10.44.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	keys := &session.Endpoint{Keys: ident.NewDest()}
	n := &Net{o: Options{Cfg: cfg, Svc: keys, Client: keys}, svcA: netip.MustParseAddr("fd5a::3"), dests: newAliases(aliasNet), reach: []config.Reach{r},
		svcs: map[svcKey]*service{{protoTCP, 80}: {}, {protoTCP, 22}: {Service: config.Service{Allow: []string{"friend.dwaalspoor"}}}}}
	g := &gateway{n: n}
	for s, want := range map[string]bool{
		"[fd5a::3]:80": true, "[fd5a::3]:22": false, "[fd5a::3]:23": false, "198.18.77.3:80": true, "198.18.77.3:22": false,
		"10.44.1.20:80": false, "192.168.1.20:80": true, "1.1.1.1:443": true, "[fd5a::4]:22": true,
	} {
		cfg.Gateway.Trusted = false
		if g.may(protoTCP, netip.MustParseAddrPort(s)) != want {
			t.Error(s)
		}
		cfg.Gateway.Trusted = true
		if !g.may(protoTCP, netip.MustParseAddrPort(s)) {
			t.Error("trusted, and still refused:", s)
		}
	}
}
