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
		out = append(out, spot{e, k, RangesOf(e.Info)})
	}
	d.spotList, d.spotsAt = out, now
	return out
}

// Closest returns the n known routers responsible for key, today.
//
// It takes one router of every network first. Someone can make identities until
// a few are close to a key, but then they all are on his own server: with only
// distance, he could decide what the network knows about a name or a service.
func (d *DB) Closest(key ident.Hash, n int) []*Entry { return closest(d.spots(false), key, n) }

func closest(l []spot, key ident.Hash, n int) (out []*Entry) {
	t := wire.RoutingKey(key, time.Now())
	picked, used := make([]bool, len(l)), map[string]bool{}
	next := func(ok func(s *spot) bool) bool {
		best := -1
		for i := range l {
			if !picked[i] && (best < 0 || closer(t, l[i].near, l[best].near)) && ok(&l[i]) {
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
