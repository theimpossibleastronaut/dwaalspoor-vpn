package vnet

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
)

// Who may go where. This is the one function between strangers on the internet
// and someone's home.
func TestExitRules(t *testing.T) {
	laptop, phone, stranger := ident.Hash{1}, ident.Hash{2}, ident.Hash{3}
	cfg, _ := config.Load(t.TempDir())
	cfg.LAN.Allow, cfg.LAN.Share = []string{"laptop.dwaalspoor"}, []string{"192.168.1.0/24"}
	cfg.Exit.Allow, cfg.Exit.BlockNets = []string{"Phone.dwaalspoor"}, []string{"1.2.3.0/24"}
	self := netip.MustParseAddr("93.184.215.15")
	n := &Net{o: Options{Cfg: cfg, Self: func(a netip.Addr) bool { return a == self }}, allow: map[string]ident.Hash{"laptop.dwaalspoor": laptop, "phone.dwaalspoor": phone}}
	e := &exitNode{n: n, share: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, block: []netip.Prefix{netip.MustParsePrefix("1.2.3.0/24")}}
	who := func(h ident.Hash, own bool) netip.Addr {
		a := netip.AddrFrom4([4]byte{198, 18, byte(len(e.back)), 1})
		if e.back == nil {
			e.back = map[netip.Addr]*aliasRef{}
		}
		e.back[a] = &aliasRef{key: aliasKey{h: h, own: own}}
		return a
	}
	for _, c := range []struct {
		name string
		from netip.Addr
		to   string
		want bool
	}{
		{"public exit", who(stranger, false), "93.184.215.14:443", true},
		{"public exit, mail", who(stranger, false), "93.184.215.14:25", false},
		{"public exit, blocked net", who(stranger, false), "1.2.3.4:443", false},
		{"public exit, our home", who(stranger, false), "192.168.1.20:80", false},
		{"public exit, our home, as a friend", who(laptop, false), "192.168.1.20:80", false},
		{"public exit, the router of our home", who(stranger, false), "93.184.215.15:80", false},
		{"public exit, IPv4 in IPv6", who(stranger, false), "[::ffff:192.168.1.20]:80", false},
		{"public exit, this computer", who(stranger, false), "127.0.0.1:7657", false},
		{"public exit, cloud metadata", who(stranger, false), "169.254.169.254:80", false},
		{"public exit, the overlay", who(stranger, false), "[fd5a::1]:80", false},
		{"home, laptop", who(laptop, true), "192.168.1.20:80", true},
		{"home, laptop, other network", who(laptop, true), "192.168.2.20:80", false},
		{"home, laptop, this computer", who(laptop, true), "127.0.0.1:7657", false},
		{"home, laptop, the internet", who(laptop, true), "93.184.215.14:443", false},
		{"home, phone", who(phone, true), "192.168.1.20:80", false},
		{"own exit, phone", who(phone, true), "93.184.215.14:443", true},
		{"own exit, phone, mail", who(phone, true), "93.184.215.14:25", false},
		{"own exit, stranger", who(stranger, true), "93.184.215.14:443", false},
		{"home, stranger", who(stranger, true), "192.168.1.20:80", false},
		{"nobody", netip.MustParseAddr("198.18.200.1"), "93.184.215.14:443", false},
	} {
		if got := e.permitted(c.from, netip.MustParseAddrPort(c.to)); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
	if !e.friend(laptop) || !e.friend(phone) || e.friend(stranger) || e.friend(ident.Hash{}) {
		t.Error("friend")
	}
	// A hash in a list, in any spelling that the settings accept.
	cfg.Exit.Allow = []string{strings.ToUpper(stranger.String()) + ".dwaalspoor"}
	if n.learnNames(cfg.Exit.Allow...); !e.friend(stranger) || e.friend(phone) {
		t.Error("a hash in a list")
	}
	// Empty lists, and names that are not known yet, are nobody.
	cfg.LAN.Allow, cfg.Exit.Allow = nil, []string{"unknown.dwaalspoor"}
	if e.friend(laptop) || e.friend(ident.Hash{}) || e.permitted(who(ident.Hash{}, true), netip.MustParseAddrPort("192.168.1.20:80")) {
		t.Error("an empty list lets someone in")
	}
}

// Silent connections must not keep everybody else out.
func TestExitSilence(t *testing.T) {
	e := &exitNode{live: map[*live]bool{}}
	a, _ := net.Pipe()
	b, _ := net.Pipe()
	old, _ := e.watch(a, nil)
	e.watch(b, nil)
	old.(*live).last.Add(-120)
	e.sweep()
	time.Sleep(20 * time.Millisecond)
	if len(e.live) != 2 {
		t.Fatal("closed without a reason")
	}
	e.open.Store(maxExitFlows - 1)
	e.sweep()
	time.Sleep(20 * time.Millisecond)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.live) != 1 || e.live[old.(*live)] {
		t.Fatal("the silent one is still there")
	}
}

func TestRoom(t *testing.T) {
	var r room
	greedy, guest := netip.MustParseAddr("fd5a::1"), netip.MustParseAddr("fd5a::2")
	n := 0
	for r.enter(greedy) {
		n++
	}
	if n != roomSize/2 || !r.enter(guest) {
		t.Fatal("one visitor takes everything:", n)
	}
	for range n {
		r.leave(greedy)
	}
	if r.leave(guest); r.n != 0 || len(r.who) != 0 {
		t.Fatal("places got lost")
	}
}

// A client that keeps changing its address stays one client.
func TestExitOneGuest(t *testing.T) {
	cfg, _ := config.Load(t.TempDir())
	cfg.Exit.MaxFlows = 10
	e := &exitNode{n: &Net{o: Options{Cfg: cfg}}, alias: map[aliasKey]netip.Addr{}, back: map[netip.Addr]*aliasRef{}, who: map[ident.Hash]*guest{}, live: map[*live]bool{}}
	flows, places, now := 0, 0, time.Now().Unix()
	for i := range 100 {
		a, ok := e.place(aliasKey{ident.Hash{1}, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), false}, nil, now)
		if !ok {
			continue
		}
		places++
		for range 10 {
			if _, ok := e.claim(a); ok {
				flows++
			}
		}
	}
	if places != maxPerGuest || flows != 10 {
		t.Errorf("one client has %d addresses and %d flows", places, flows)
	}
	a, ok := e.place(aliasKey{ident.Hash{2}, TUN4, false}, nil, now)
	release, ok2 := e.claim(a)
	if !ok || !ok2 {
		t.Fatal("no place for somebody else")
	}
	for range 2 {
		for _, r := range e.back {
			r.last = 0
		}
		e.sweep()
		if e.who[ident.Hash{2}] != nil && release == nil || len(e.back) != 0 {
			t.Fatal("not cleaned up", e.who)
		}
		if release != nil {
			release()
			release = nil
		}
	}
	if e.who[ident.Hash{1}] == nil { // its flows are still open
		t.Fatal("forgot a client with open connections")
	}
}
