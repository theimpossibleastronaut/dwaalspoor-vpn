package tunnel

import (
	"io"
	"net/netip"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/netdb"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/wire"
)

type crowd struct {
	t  *testing.T
	db *netdb.DB
	m  *Manager
}

func newCrowd(t *testing.T, family string, hops int) *crowd {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k := ident.NewRouter()
	l, err := link.New(link.Options{Keys: k, Family: family, Info: func() *wire.RouterInfo { return nil }, Log: logx.New(io.Discard, logx.Error, false), MaxPeers: 1})
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { l.Close(); st.Close() })
	db := netdb.New(k.Hash, [8]byte{}, 0, false, st)
	db.Version = "0.2.0"
	return &crowd{t, db, NewManager(Options{Keys: k, Link: l, DB: db, Log: logx.New(io.Discard, logx.Error, false), MaxHops: hops})}
}

func (c *crowd) add(version string, caps uint16, addrs ...string) ident.Hash {
	k := ident.NewRouter()
	i := &wire.RouterInfo{SigPub: k.Sig.Public(), KEMPub: k.KEM.Public(), Published: time.Now(), Caps: caps | wire.CapRelay | wire.CapReachable, Bandwidth: 10000, Version: version}
	for _, a := range addrs {
		i.Addrs = append(i.Addrs, netip.MustParseAddrPort(a))
	}
	i.Sign(k)
	if err := c.db.AddRouter(i, true); err != nil {
		c.t.Fatal(err)
	}
	return k.Hash
}

const v4, v6 = wire.CapIPv4, wire.CapIPv6

// In a mixed network every hop must be able to reach the next one.
func TestPathsCrossProtocols(t *testing.T) {
	c := newCrowd(t, "ipv4", 3)
	c.add("0.2.0", v4, "5.1.0.1:1")
	c.add("0.2.0", v4, "5.2.0.1:1")
	c.add("0.2.0", v6, "[2a01:1::1]:1")
	c.add("0.2.0", v6, "[2a02:1::1]:1")
	c.add("0.2.0", v4|v6, "5.3.0.1:1", "[2a03:1::1]:1")
	c.add("0.2.0", v4|v6, "5.4.0.1:1", "[2a04:1::1]:1")
	saw6 := false
	for i := range 400 {
		p, err := c.m.choosePath(i%2 == 0, 3)
		if err != nil {
			t.Fatal(err)
		}
		if p[0].Addrs[0].Addr().Is6() {
			t.Fatal("we have only IPv4, but the first hop has only IPv6")
		}
		for j := range p[1:] {
			if !p[j].Reaches(p[j+1]) {
				t.Fatalf("%v cannot reach %v", p[j].Addrs, p[j+1].Addrs)
			}
			saw6 = saw6 || p[j+1].Addrs[0].Addr().Is6()
		}
	}
	if !saw6 {
		t.Error("IPv6-only relays are never used")
	}
}

// Everything on one server is one party, however many nodes it runs.
func TestOneServer(t *testing.T) {
	c := newCrowd(t, "ipv4", 2)
	for _, a := range []string{"5.1.0.1:1", "5.1.0.2:1", "5.1.0.3:1", "5.1.0.4:1"} {
		c.add("0.2.0", v4, a)
	}
	e, _ := c.m.Enough().(*TooFewError)
	if e == nil || !e.Networks || e.Have != 1 || e.Need != 2 {
		t.Fatal("four nodes on one server passed as a network:", c.m.Enough())
	}
	if _, err := c.m.choosePath(false, 2); err == nil {
		t.Fatal("tunnel inside one server")
	}
	c.m.o.SameNetwork = true
	if err := c.m.Enough(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.m.choosePath(false, 2); err != nil {
		t.Fatal(err)
	}
}

// Old versions take part. Ours and newer ones are chosen a little more often,
// and a very high number gives nothing extra.
func TestVersionBonus(t *testing.T) {
	c := newCrowd(t, "ipv4", 1)
	name := map[ident.Hash]string{}
	for i, v := range []string{"0.1.0", "0.2.0", "0.3.0", "999.0.0"} {
		name[c.add(v, v4, netip.AddrPortFrom(netip.AddrFrom4([4]byte{5, byte(i + 1), 0, 1}), 1).String())] = v
	}
	n := map[string]float64{}
	for range 40000 {
		n[name[c.db.Pick(func(*netdb.Entry) bool { return true }).Info.Hash()]]++
	}
	for _, v := range []string{"0.2.0", "0.3.0", "999.0.0"} {
		if r := n[v] / n["0.1.0"]; r < 1.17 || r > 1.33 {
			t.Errorf("%s is chosen %.2f times as often as 0.1.0, want 1.25", v, r)
		}
	}
}

// Accepting a small network makes tunnels shorter, never less honest: one owner
// still does not get two places in the same tunnel. Without that choice, and
// again when the network has grown, tunnels have their full length.
func TestSmallNetworkPaths(t *testing.T) {
	c := newCrowd(t, "ipv4", 3)
	c.add("0.2.0", v4, "5.1.0.1:1")
	c.add("0.2.0", v4, "5.1.0.2:1") // same server
	if _, err := c.m.choosePath(false, 3); err == nil {
		t.Fatal("two nodes were enough without permission")
	}
	c.m.SetMinNodes(2)
	length := func(inbound bool) int {
		p, err := c.m.choosePath(inbound, 3)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, r := range p {
			if seen[netdb.RangeOf(r)] {
				t.Fatal("two relays of one owner in a tunnel")
			}
			seen[netdb.RangeOf(r)] = true
		}
		return len(p)
	}
	for i, want := range []int{1, 2, 3, 3} {
		for j := range 40 {
			if got := length(j%2 == 0); got != want {
				t.Fatalf("with %d networks: %d hops, want %d", i+1, got, want)
			}
		}
		c.add("0.2.0", v4, netip.AddrPortFrom(netip.AddrFrom4([4]byte{5, byte(i + 2), 0, 1}), 1).String())
	}
	c.m.SetMinNodes(9)
	if e, _ := c.m.Enough().(*TooFewError); e == nil || e.Need != 9 {
		t.Fatal("a higher minimum is ignored")
	}
}

// A laptop as entrance is a last resort in a small network, and never used
// elsewhere.
func TestLaptopAsEntrance(t *testing.T) {
	c := newCrowd(t, "ipv4", 1)
	c.add("0.2.0", v4|wire.CapIntermittent, "5.1.0.1:1")
	c.m.SetMinNodes(1)
	if _, err := c.m.choosePath(true, 1); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		c.add("0.2.0", v4|wire.CapIntermittent, netip.AddrPortFrom(netip.AddrFrom4([4]byte{5, byte(i + 2), 0, 1}), 1).String())
	}
	c.m.SetMinNodes(4)
	if _, err := c.m.choosePath(true, 1); err == nil {
		t.Fatal("a laptop became entrance in a normal network")
	}
}
