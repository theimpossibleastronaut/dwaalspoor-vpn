package netdb

import (
	"time"

	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/wire"
)

// shelf holds records for others, up to a limit. When it is full, something has
// to go, and that choice decides who can push whom out. Making records is cheap,
// so an attacker can always bring more of them, also with keys that are close to
// ours. What he cannot bring is time. So a record that has been here for a while
// only makes room for others when nearly everything is old.
type shelf[V any] struct {
	m      map[ident.Hash]*kept[V]
	max    int
	settle time.Duration // from this age on a record is settled
	day    string        // of the distances
}

type kept[V any] struct {
	v     V
	since time.Time
	near  ident.Hash // place in the key space, today
}

func newShelf[V any](max int, settle time.Duration) shelf[V] {
	return shelf[V]{m: map[ident.Hash]*kept[V]{}, max: max, settle: settle}
}

func (s *shelf[V]) get(k ident.Hash) (v V, ok bool) {
	if x := s.m[k]; x != nil {
		return x.v, true
	}
	return
}

// put stores v. When another record had to go for it, or v itself, it is returned.
func (s *shelf[V]) put(k ident.Hash, v V, self ident.Hash, now time.Time) (out V, full bool) {
	if x := s.m[k]; x != nil {
		x.v = v
		return
	}
	s.m[k] = &kept[V]{v: v, since: now, near: wire.RoutingKey(k, now)}
	if len(s.m) <= s.max {
		return
	}
	if d := now.UTC().Format(time.DateOnly); d != s.day {
		s.day = d
		for h, x := range s.m {
			x.near = wire.RoutingKey(h, now)
		}
	}
	me := wire.RoutingKey(self, now)
	var far [2]ident.Hash // of the new ones and of the settled ones, the one furthest away
	var n [2]int
	for h, x := range s.m {
		i := 0
		if now.Sub(x.since) > s.settle {
			i = 1
		}
		if n[i]++; n[i] == 1 || closer(me, s.m[far[i]].near, x.near) {
			far[i] = h
		}
	}
	i := 0
	if n[0] == 0 || n[1] > s.max*3/4 {
		i = 1
	}
	out = s.m[far[i]].v
	delete(s.m, far[i])
	return out, true
}

func (s *shelf[V]) drop(gone func(V) bool) {
	for k, x := range s.m {
		if gone(x.v) {
			delete(s.m, k)
		}
	}
}
