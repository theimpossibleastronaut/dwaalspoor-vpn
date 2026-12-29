package netdb

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/reputation"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/wire"
)

// lab is a network without a network: everybody answers from memory.
type lab struct {
	st    *store.Store
	lock  sync.Mutex
	all   []spot
	evil  map[ident.Hash]bool
	held  map[ident.Hash][]byte // by router: there is one key in a lab
	lie   []byte                // what the attacker says about it
	hush  map[ident.Hash]bool   // routers that never answer
	asked atomic.Int32          // a search that found something can still ask for a moment
}

const day = 24 * time.Hour

func (l *lab) add(salt uint64, n int, age time.Duration) spot {
	now := time.Now()
	e := &Entry{Info: &wire.RouterInfo{SigPub: fmt.Append(nil, n, " ", salt), Published: now, Caps: wire.CapRelay | wire.CapReachable,
		Addrs: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{byte(11 + n%100), byte(n / 100), 1, 1}), 1)}}, Rep: reputation.New(now.Add(-age)), Seen: now}
	return spot{e, wire.RoutingKey(e.Info.Hash(), now), e.Ranges(), age >= settled}
}

// newLab makes good routers, some of them from the last days, and those of an
// attacker who tried identities until they were next to the key today, or yesterday.
func newLab(st *store.Store, good, evil int, young float64, key ident.Hash) *lab {
	l := &lab{st: st, evil: map[ident.Hash]bool{}, held: map[ident.Hash][]byte{}}
	salt, now := rand.Uint64(), time.Now()
	for i := range good {
		age := 4*day + rand.N(60*day)
		if rand.Float64() < young {
			age = rand.N(settled)
		}
		l.all = append(l.all, l.add(salt, i, age))
	}
	for i, at := range []time.Time{now, now.Add(-day)} {
		var try []spot
		for j := range 20 * good * min(evil, 1) {
			try = append(try, l.add(salt, good+(i*20*good+j), time.Hour))
		}
		for _, e := range closestAt(try, key, evil, at, false) {
			l.evil[e.Info.Hash()] = true
			l.all = append(l.all, spot{e, wire.RoutingKey(e.Info.Hash(), now), e.Ranges(), false})
		}
	}
	return l
}

// node is somebody in the lab. He knows most of the good routers, not longer than he
// is there himself, and heard of some later. The attacker makes that all know him.
func (l *lab) node(self ident.Hash, age time.Duration) *DB {
	d := New(self, [8]byte{}, 0, false, l.st)
	now := time.Now()
	for _, s := range l.all {
		if h := s.e.Info.Hash(); h != self && (l.evil[h] || rand.Float64() < .9) {
			c := *s.e
			c.Rep = reputation.New(now.Add(-max(0, min(age, now.Sub(c.Rep.First))-rand.N(6*time.Hour))))
			d.routers[h] = &c
		}
	}
	return d
}

func (l *lab) ask(ctx context.Context, to *wire.RouterInfo, req []byte) ([]byte, error) {
	if l.hush[to.Hash()] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	l.lock.Lock()
	defer l.lock.Unlock()
	l.asked.Add(1)
	h := to.Hash()
	r, w := &wire.Reader{B: req}, &wire.Writer{}
	switch r.U8() {
	case opStore:
		kind, rec := r.U8(), r.Bytes(16<<10)
		if l.evil[h] {
			return w.U8(1).B, nil
		}
		key := wire.NameKey(labName)
		if kind == KindLease {
			key = ident.Hash(rec)
		}
		i := slices.IndexFunc(l.all, func(s spot) bool { return s.e.Info.Hash() == h })
		if kind == KindName && !l.node(h, time.Since(l.all[i].e.Rep.First)).mine(key, time.Now()) {
			return w.U8(0).B, nil
		}
		l.held[h] = rec
		return w.U8(1).B, nil
	case opLookup:
		r.U8()
		key, all := r.Hash(), l.all
		if w.Bytes(l.held[h]); l.evil[h] {
			w.B = nil
			w.Bytes(l.lie)
			all = slices.DeleteFunc(slices.Clone(all), func(s spot) bool { return !l.evil[s.e.Info.Hash()] })
		}
		if i := slices.IndexFunc(all, func(s spot) bool { return s.e.Info.Hash() == h }); i >= 0 && !all[i].old {
			all = slices.Clone(all) // he is new, so he knows nobody for days
			for j := range all {
				all[j].old = false
			}
		}
		c := holders(all, key, Replicas+3, time.Now())
		w.U8(uint8(len(c)))
		for _, e := range c {
			w.Hash(e.Info.Hash())
		}
		return w.B, nil
	}
	return nil, errors.New("no")
}

// tell is ask for d, where the good ones also say who a router is. Real ones have a
// signature, and that is too much work here, so d gets to know him directly.
func (l *lab) tell(d *DB) Asker {
	return func(ctx context.Context, to *wire.RouterInfo, req []byte) ([]byte, error) {
		if h := to.Hash(); req[0] == opRouter && !l.evil[h] && !l.hush[h] {
			h = ident.Hash(req[1:])
			if i := slices.IndexFunc(l.all, func(s spot) bool { return s.e.Info.Hash() == h }); i >= 0 && d.Get(h) == nil {
				c := *l.all[i].e
				c.Rep = reputation.New(time.Now())
				d.mu.Lock()
				d.routers[h] = &c
				d.mu.Unlock()
			}
		}
		return l.ask(ctx, to, req)
	}
}

const labName = "a-rather-long-name"

// Somebody makes routers that are next to a key, all in another network. Everybody
// else must still find what is there, and nobody may believe him.
func TestEclipse(t *testing.T) {
	const rounds = 100
	st := testDB(t).db
	real, r := name(t, labName)
	evil, e := name(t, labName)
	for _, c := range []struct {
		evil       int
		young      float64
		owner, who time.Duration
		lease      int // at least this many percent
		name       int
	}{
		{0, 0, 30 * day, 30 * day, 99, 90},
		{0, .5, 30 * day, 30 * day, 99, 90}, // a network that grows fast
		{0, .5, time.Hour, 30 * day, 99, 90},
		{0, .5, 30 * day, time.Hour, 99, 90},
		{0, 1, time.Hour, time.Hour, 99, 90}, // a new network
		{4, .2, 30 * day, 30 * day, 99, 90},
		{12, .2, 30 * day, 30 * day, 99, 90},
		{24, .2, 30 * day, 30 * day, 99, 90},
		{12, .2, 30 * day, time.Hour, 80, 0}, // not found is bad luck, the wrong one is not
	} {
		t.Run(fmt.Sprintf("%d evil, %.0f%% young, owner %v, visitor %v", c.evil, 100*c.young, c.owner, c.who), func(t *testing.T) {
			t.Parallel()
			lease, right, wrong, robbed, asked := 0, 0, 0, 0, [2]int{}
			for range rounds {
				key := ident.Hash{byte(rand.Uint32()), byte(rand.Uint32()), byte(rand.Uint32())}
				l := newLab(st, 300, c.evil, c.young, key)
				l.node(ident.Hash{1}, c.owner).Store(t.Context(), l.ask, KindLease, key, key[:])
				l.asked.Store(0)
				a := l.node(ident.Hash{2}, c.who).Lookup(t.Context(), l.ask, KindLease, key, func([]byte) bool { return true })
				if slices.ContainsFunc(a, func(a Answer) bool { return len(a.Value) > 0 }) {
					lease++
				}
				asked[0] += int(l.asked.Load())

				key = wire.NameKey(labName)
				l = newLab(st, 300, c.evil, c.young, key)
				l.lie = e
				l.node(ident.Hash{1}, c.owner).Store(t.Context(), l.ask, KindName, key, r)
				l.asked.Store(0)
				v := l.node(ident.Hash{2}, c.who)
				n, err := Consensus(labName, v.Lookup(t.Context(), l.tell(v), KindName, key, nil), time.Now())
				asked[1] += int(l.asked.Load())
				if err == nil && n.Dest() == real.Dest() {
					right++
				} else if err == nil {
					wrong++
				}
				if c.evil > 0 && c.who > settled && !taken(l.node(ident.Hash{3}, c.who).LookupBoth(t.Context(), l.ask, KindName, key), evil, time.Now()) {
					robbed++
				}
			}
			t.Logf("service found %d of %d (%d questions), name found %d (%d questions), wrong owner %d, given away %d", lease, rounds, asked[0]/rounds, right, asked[1]/rounds, wrong, robbed)
			// Chance plays a part: nobody here knows more than nine in ten of the
			// others. Measured over 1000 rounds it is 2 for a visitor who is new, and
			// less for the rest. Without the second path it was all of them.
			const most = rounds / 30
			if 100*lease < c.lease*rounds || 100*right < c.name*rounds || wrong > most || robbed > most {
				t.Error("too few, or the attacker wins")
			}
		})
	}
}

// A new node asks others for the way, and those that stay silent must not leave it
// with only the routers next to the key. Without an attacker silence is no problem.
func TestSilentGuides(t *testing.T) {
	const rounds = 40
	st := testDB(t).db
	for _, c := range []struct {
		evil    int
		unknown bool // nobody tells who the veterans are, only that they exist
	}{{0, false}, {12, false}, {12, true}} {
		right, wrong := 0, 0
		for range rounds {
			synctest.Test(t, func(t *testing.T) { // with its own clock, so silence takes no time
				real, r := name(t, labName)
				_, e := name(t, labName)
				key := wire.NameKey(labName)
				l := newLab(st, 300, c.evil, 0, key)
				l.lie, l.hush = e, map[ident.Hash]bool{}
				l.node(ident.Hash{1}, 30*day).Store(t.Context(), l.ask, KindName, key, r)
				for i := range 100 {
					s := l.add(rand.Uint64(), 20000+i, time.Hour)
					l.all, l.hush[s.e.Info.Hash()] = append(l.all, s), true
				}
				v := l.node(ident.Hash{2}, time.Hour)
				ask := l.tell(v)
				if c.unknown {
					ask = l.ask
					for _, e := range closestAt(l.all, key, 20, time.Now(), true) {
						delete(v.routers, e.Info.Hash())
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second) // see lookupName
				defer cancel()
				n, err := Consensus(labName, v.Lookup(ctx, ask, KindName, key, nil), time.Now())
				if err == nil && n.Dest() == real.Dest() {
					right++
				} else if err == nil {
					wrong++
				}
			})
		}
		t.Logf("%+v: right %d, wrong %d of %d", c, right, wrong, rounds)
		if wrong > 1 || c.evil == 0 && right < rounds/2 {
			t.Error("silence decides about a name")
		}
	}
}

// One answer has one vote for a router, however many times it names it.
func TestFoundOnce(t *testing.T) {
	w := (&wire.Writer{}).Bytes([]byte{7}).U8(3)
	for _, h := range []ident.Hash{{1}, {2}, {1}} {
		w.Hash(h)
	}
	if v, l, err := found(w.B, nil); err != nil || len(v) != 1 || !slices.Equal(l, []ident.Hash{{1}, {2}}) {
		t.Fatal(v, l, err)
	}
}
