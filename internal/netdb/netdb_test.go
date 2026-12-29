package netdb

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/wire"
)

func TestOlder(t *testing.T) {
	for _, x := range []struct {
		v, than string
		older   bool
	}{{"0.1.0", "0.2.0", true}, {"0.2.0", "0.2.0", false}, {"0.10.0", "0.9.9", false}, {"0.9.9", "0.10.0", true}, {"v1.0.0", "0.2.0", false},
		{"0.3.0-rc1", "0.2.0", false}, {"dev", "dev", false}, {"dev", "0.2.0", true}, {"0.2.0", "dev", true}, {"", "0.2.0", true},
		{"99999999999999999999.0.0", "0.2.0", true}, {"0.2", "0.2.0", true}, {"-1.0.0", "0.2.0", true}} {
		if Older(x.v, x.than) != x.older {
			t.Error(x)
		}
	}
}

// Records that are here for a while cannot be pushed out by a flood of new ones,
// also not when those are closer to us.
func TestShelf(t *testing.T) {
	self, now := ident.Hash{7}, time.Now()
	s := newShelf[int](100, time.Hour)
	key := func(i int) ident.Hash { return sha256.Sum256([]byte(strconv.Itoa(i))) }
	for i := range 60 {
		s.put(key(i), i, self, now.Add(-2*time.Hour))
	}
	for i := range 5000 {
		s.put(key(1000+i), 1000+i, self, now)
	}
	if len(s.m) != 100 {
		t.Fatal("no limit:", len(s.m))
	}
	for i := range 60 {
		if _, ok := s.get(key(i)); !ok {
			t.Fatal("an old record was pushed out")
		}
	}
	// Of the new ones the closest stay: that is what makes a DHT work.
	me, far := wire.RoutingKey(self, now), ident.Hash{}
	for h, x := range s.m {
		if x.v >= 1000 && (far.IsZero() || closer(me, wire.RoutingKey(far, now), x.near)) {
			far = h
		}
	}
	n := 0
	for i := range 5000 {
		if closer(me, wire.RoutingKey(key(1000+i), now), wire.RoutingKey(far, now)) {
			n++
		}
	}
	if n > 40 {
		t.Error("not the closest ones:", n)
	}
	// But old records cannot fill everything: then nobody new gets in.
	s = newShelf[int](100, time.Hour)
	for i := range 100 {
		s.put(key(i), i, self, now.Add(-2*time.Hour))
	}
	if out, full := s.put(key(200), 200, self, now); !full || out == 200 {
		t.Error("a full shelf is closed for new records")
	}
}

func info(v4, v6 string) *Entry {
	i := &wire.RouterInfo{SigPub: cryptox.Random(32), KEMPub: cryptox.Random(32)}
	for _, a := range []string{v4, v6} {
		if a != "" {
			i.Addrs = append(i.Addrs, netip.MustParseAddrPort(a))
		}
	}
	return &Entry{Info: i}
}

// A thousand identities on one server, close to every key, are still one voice.
func TestClosestSpreads(t *testing.T) {
	now := time.Now()
	var l []spot
	add := func(e *Entry) {
		l = append(l, spot{e, wire.RoutingKey(e.Info.Hash(), now), RangesOf(e.Info)})
	}
	for i := range 1000 {
		if i%2 == 0 { // some of them make up a first address in another network
			add(info(fmt.Sprintf("%d.%d.1.1:1", 1+i%200, i%250), "[2a01:4f8::1]:1"))
		} else {
			add(info("198.51.7.7:1", "[2a01:4f8::1]:1"))
		}
	}
	for i := range 20 {
		add(info(fmt.Sprintf("45.%d.1.1:1", i), ""))
	}
	for i := range 50 {
		bad, out := 0, closest(l, ident.Hash{byte(i)}, Replicas)
		for _, e := range out {
			if slices.Contains(RangesOf(e.Info), link.Range(netip.MustParseAddr("2a01:4f8::1"))) {
				bad++
			}
		}
		if len(out) != Replicas || bad > 1 {
			t.Fatal("one server holds", bad, "of", len(out))
		}
	}
	if out := closest(l[:3], ident.Hash{}, 5); len(out) != 3 {
		t.Error("small network:", len(out))
	}
	if out := closest(l[:30], ident.Hash{}, 8); len(out) != 8 {
		t.Error("few networks:", len(out))
	}
}

func BenchmarkClosest(b *testing.B) {
	var l []spot
	for i := range maxRouters {
		e := info(fmt.Sprintf("%d.%d.1.1:1", 1+i%200, i/200), "")
		l = append(l, spot{e, wire.RoutingKey(e.Info.Hash(), time.Now()), RangesOf(e.Info)})
	}
	for b.Loop() {
		closest(l, ident.Hash{1}, 8)
	}
}
