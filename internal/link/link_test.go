package link

import (
	"net/netip"
	"testing"

	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/wire"
)

// Two routers that call each other at the same moment must keep the same link.
func TestCrossing(t *testing.T) {
	a, b := ident.Hash{1}, ident.Hash{2}
	atA := [2]*Peer{{Hash: b, Client: true}, {Hash: b}} // the link that a made, and the one that b made
	atB := [2]*Peer{{Hash: a}, {Hash: a, Client: true}}
	for i := range 2 {
		if atA[i].first(atA[1-i], a) != atB[i].first(atB[1-i], b) {
			t.Fatal("they disagree about link", i)
		}
	}
	if atA[0].first(atA[1], a) == atA[1].first(atA[0], a) {
		t.Fatal("no choice")
	}
}

// When all links carry tunnels, a newcomer only gets the place of somebody who has many.
func TestSpare(t *testing.T) {
	tr := &Transport{peers: map[ident.Hash]*Peer{}}
	tr.o.Keys = ident.NewRouter()
	add := func(i byte, at string, busy int64) ident.Hash {
		p := &Peer{Hash: ident.Hash{i}, Remote: netip.AddrPortFrom(netip.MustParseAddr(at), 1)}
		p.busy.Store(busy)
		p.info.Store(&wire.RouterInfo{})
		tr.peers[p.Hash] = p
		return p.Hash
	}
	need, far := map[ident.Hash]bool{}, netip.MustParseAddr("9.9.9.9")
	need[add(1, "1.1.1.1", 1)], need[add(2, "2.2.2.2", 2)] = true, true
	if p := tr.spare(need, far); p != nil {
		t.Fatal("a link that tunnels need is gone")
	}
	need[add(3, "3.3.3.3", 3)], need[add(4, "3.3.3.4", 4)], need[add(5, "3.3.3.5", 5)] = true, true, true
	if p := tr.spare(need, far); p == nil || p.Hash != (ident.Hash{3}) {
		t.Fatal("not the quiet one of the crowd")
	}
	add(6, "4.4.4.4", 9)
	if p := tr.spare(need, far); p == nil || p.Hash != (ident.Hash{6}) {
		t.Fatal("not the one that nobody needs")
	}
}
