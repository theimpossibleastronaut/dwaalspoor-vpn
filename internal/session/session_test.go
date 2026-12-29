package session

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
)

func TestWindow(t *testing.T) {
	var w window
	for _, c := range []struct {
		n  uint64
		ok bool
	}{{0, false}, {1, true}, {1, false}, {5, true}, {3, true}, {3, false}, {3000, true}, {5, false}, {2000, true}, {2000, false}, {100000, true}, {99999, true}, {97952, false}} {
		if w.accept(c.n) != c.ok {
			t.Fatal("packet", c.n)
		}
	}
	// random order within the window: every number exactly once
	var v window
	seen := map[uint64]bool{}
	for range 50000 {
		n := v.top + 1 + uint64(rand.IntN(4))
		if rand.IntN(2) == 0 && v.top > 2000 {
			n = v.top - uint64(rand.IntN(2000))
		}
		if n == 0 {
			continue
		}
		if v.accept(n) == seen[n] {
			t.Fatal("wrong answer for", n, seen[n])
		}
		seen[n] = true
	}
}

func TestFragments(t *testing.T) {
	m := cryptox.Random(13913)
	fr, err := Fragments(m)
	if err != nil {
		t.Fatal(err)
	}
	rand.Shuffle(len(fr), func(i, j int) { fr[i], fr[j] = fr[j], fr[i] })
	var a Assembler
	for i := range 500 { // junk must not break it
		j, _ := Fragments(cryptox.Random(3000))
		a.Add(j[0])
		if i < len(fr)-1 {
			a.Add(fr[i])
			a.Add(fr[i])
		}
		if i == len(fr)-1 {
			if !bytes.Equal(a.Add(fr[i]), m) {
				t.Fatal("message damaged")
			}
		}
	}
	if len(a.m) > maxPartials {
		t.Fatal("no memory limit")
	}
}

// A service asks for more work when too many want to come in, and for less later.
func TestPrice(t *testing.T) {
	ep := &Endpoint{}
	ep.init()
	for range 100 {
		ep.busy = 10
		ep.price()
	}
	if ep.need != maxPow {
		t.Fatal("price does not go up:", ep.need)
	}
	for range 60 * (maxPow - PowBits) {
		ep.price()
	}
	if ep.need != PowBits {
		t.Fatal("price does not go down:", ep.need)
	}
}

// Too many sessions: the quietest visitors go, what we started ourselves stays.
func TestCrowd(t *testing.T) {
	ep := &Endpoint{}
	ep.init()
	for i := range maxSessions + 10 {
		s := &Session{Remote: ident.Hash{byte(i >> 16), byte(i >> 8), byte(i)}, recvSID: uint64(i), Initiator: i < 5}
		s.lastRecv.Store(int64(i))
		ep.bySID[s.recvSID], ep.peers[s.Remote] = s, s
	}
	ep.crowd()
	if len(ep.bySID) >= maxSessions || len(ep.peers) != len(ep.bySID) || ep.bySID[0] == nil || ep.bySID[5] != nil || ep.bySID[maxSessions] == nil {
		t.Fatal("wrong ones removed", len(ep.bySID))
	}
}
