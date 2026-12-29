package netdb

import (
	"slices"
	"time"

	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/wire"
)

// spot is a router and its place in the key space.
type spot struct {
	e    *Entry
	near ident.Hash
	rngs []string
	old  bool // a veteran, see settled
}

// spots lists the routers that hold the DHT: the ones that everybody can reach
// directly. For questions of others the list may be two seconds old. Making it
// is work, and a stranger decides how many questions he asks.
func (d *DB) spots(old bool) []spot {
	now := time.Now()
	d.smu.Lock()
	defer d.smu.Unlock()
	if old && now.Sub(d.spotsAt) < 2*time.Second {
		return d.spotList
	}
	l := d.usable(func(e *Entry) bool { return e.Info.Has(wire.CapReachable) && len(e.Info.Addrs) > 0 })
	day := now.UTC().Format(time.DateOnly)
	if day != d.nearDay || len(d.nearOf) > 2*maxRouters {
		d.nearDay, d.nearOf = day, map[ident.Hash]ident.Hash{}
	}
	out := make([]spot, 0, len(l))
	for _, e := range l {
		h := e.Info.Hash()
		k, ok := d.nearOf[h]
		if !ok {
			k = wire.RoutingKey(h, now)
			d.nearOf[h] = k
		}
		out = append(out, spot{e, k, e.Ranges(), now.Sub(e.Rep.First) >= settled})
	}
	d.spotList, d.spotsAt = out, now
	return out
}

// Closest returns the n known routers responsible for key, today.
//
// It takes one router of every network first. Someone can make identities until
// a few are close to a key, but then they all are on his own server: with only
// distance, he could decide what the network knows about a name or a service.
func (d *DB) Closest(key ident.Hash, n int) []*Entry {
	return closestAt(d.spots(false), key, n, time.Now(), false)
}

// settled is how long we must know a router before it counts as a veteran. Where a
// router sits in the key space can be computed for every day to come, so an attacker
// can try identities until a few are next to a victim. With this they have to be in
// the network for days before that, and each of them is good for one day.
const settled = 3 * 24 * time.Hour

// holders are the routers that should have a key: the closest veterans, and then the
// closest ones of all. In a quiet network that is the same list twice.
func holders(l []spot, key ident.Hash, n int, at time.Time) []*Entry {
	out := closestAt(l, key, n, at, true)
	for _, e := range closestAt(l, key, n, at, false) {
		if !has(out, e.Info.Hash()) {
			out = append(out, e)
		}
	}
	return out
}

func has(l []*Entry, h ident.Hash) bool {
	return slices.ContainsFunc(l, func(e *Entry) bool { return e.Info.Hash() == h })
}

// handOver is how long before the day turns a record also goes to the routers
// that are responsible tomorrow.
const handOver = time.Hour

func sameDay(a, b time.Time) bool {
	return a.UTC().Format(time.DateOnly) == b.UTC().Format(time.DateOnly)
}

// closestAt is Closest for another day, and with old only for veterans.
func closestAt(l []spot, key ident.Hash, n int, at time.Time, old bool) []*Entry {
	if !sameDay(at, time.Now()) {
		l = slices.Clone(l)
		for i := range l {
			l[i].near = wire.RoutingKey(l[i].e.Info.Hash(), at)
		}
	}
	return closestTo(l, wire.RoutingKey(key, at), n, old)
}

// mine tells whether we are one of the routers that hold a key. Everybody knows a
// slightly different network, so a few more than the real number. Around midnight
// it is about both days. Others may see us as a veteran, see holders.
func (d *DB) mine(key ident.Hash, now time.Time) bool {
	all := d.spots(true)
	if len(all) < Replicas+3 {
		return true
	}
	for i, at := range []time.Time{now, now.Add(handOver), now.Add(-handOver)} {
		if i > 0 && sameDay(at, now) {
			continue
		}
		t, me := wire.RoutingKey(key, at), wire.RoutingKey(d.self, at)
		for _, old := range []bool{false, true} {
			l := closestAt(all, key, Replicas+3, at, old)
			if len(l) == Replicas+3 && slices.ContainsFunc(l, func(e *Entry) bool { return closer(t, me, wire.RoutingKey(e.Info.Hash(), at)) }) {
				return true
			}
		}
	}
	return false
}

func closest(l []spot, key ident.Hash, n int) []*Entry {
	return closestTo(l, wire.RoutingKey(key, time.Now()), n, false)
}

func closestTo(l []spot, t ident.Hash, n int, old bool) (out []*Entry) {
	picked, used := make([]bool, len(l)), map[string]bool{}
	next := func(ok func(s *spot) bool) bool {
		best := -1
		for i := range l {
			if !picked[i] && (!old || l[i].old) && (best < 0 || closer(t, l[i].near, l[best].near)) && ok(&l[i]) {
				best = i
			}
		}
		if best < 0 {
			return false
		}
		picked[best] = true
		for _, r := range l[best].rngs {
			used[r] = true
		}
		out = append(out, l[best].e)
		return true
	}
	for len(out) < n && next(func(s *spot) bool { return !slices.ContainsFunc(s.rngs, func(r string) bool { return used[r] }) }) {
	}
	for len(out) < n && next(func(*spot) bool { return true }) { // not enough networks: then more from the same one
	}
	return
}
