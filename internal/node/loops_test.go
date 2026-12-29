package node

import (
	"net/netip"
	"testing"
)

// One neighbour cannot make us believe that we are somewhere else.
func TestSightings(t *testing.T) {
	real, false_ := netip.MustParseAddrPort("5.5.5.5:1"), netip.MustParseAddrPort("6.6.6.6:1")
	var s sightings
	s.add(true, "a", false_, true)
	if l := s.agreed(); len(l) != 1 || !s.wants(true, "b") || s.wants(true, "a") {
		t.Fatal("the only neighbour does not count", l)
	}
	s.add(true, "b", real, true)
	if l := s.agreed(); len(l) != 0 {
		t.Fatal("two neighbours that disagree", l)
	}
	s.add(true, "c", real, true)
	if l := s.agreed(); len(l) != 1 || l[0] != real || s.wants(true, "d") || !s.wants(false, "d") {
		t.Fatal("two neighbours that agree", l)
	}
}
