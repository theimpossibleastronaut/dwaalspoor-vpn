package node

import (
	"net/netip"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/netdb"
)

// New entrances go out again soon, and then less and less often.
func TestPlan(t *testing.T) {
	for _, c := range []struct {
		kind   uint8
		stored []int
		want   time.Duration
	}{
		{netdb.KindLease, []int{0}, 3 * time.Second},
		{netdb.KindLease, []int{5}, 5 * time.Second},
		{netdb.KindLease, []int{5, 2, 5}, 20 * time.Second},
		{netdb.KindLease, []int{5, 5, 5, 5, 5, 5, 5, 5}, 4 * time.Minute},
		{netdb.KindLease, []int{5, 5, 5, 0}, 3 * time.Second},
		{netdb.KindName, []int{0, 1}, 30 * time.Minute},
	} {
		p := &publication{kind: c.kind}
		for _, n := range c.stored {
			p.plan(n)
		}
		if p.pause != c.want {
			t.Error(c, p.pause)
		}
	}
}

// A wrong date for a while must not cost us the audit log.
func TestSteady(t *testing.T) {
	var c calendar
	date, up := time.Now(), time.Duration(0)
	run := func(d time.Duration) (ok bool) {
		for range d / (5 * time.Minute) {
			date, up = date.Add(5*time.Minute), up+5*time.Minute
			ok = c.steady(date, up)
		}
		return
	}
	if run(time.Hour) || !run(5*time.Minute) {
		t.Fatal("an hour without a jump")
	}
	for _, jump := range []time.Duration{10 * 365 * 24 * time.Hour, -10 * 365 * 24 * time.Hour} {
		if date = date.Add(jump); run(time.Hour) || !run(5*time.Minute) {
			t.Fatal("after a jump of", jump)
		}
	}
}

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
