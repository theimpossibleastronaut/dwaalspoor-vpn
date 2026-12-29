// Package netdb is what a node knows about the network: routers with their
// reputation, and the slice of the DHT (lease sets, names) it stores for others.
package netdb

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/limit"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/reputation"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/wire"
)

const (
	Replicas   = 5
	maxRouters = 3000
	maxLeases  = 4000
	maxNames   = 10000
	perRange   = 6 // routers we remember per /16 or /32
	MinScore   = 25
)

type Entry struct {
	Info   *wire.RouterInfo
	Rep    *reputation.Record
	Seen   time.Time
	Probed time.Time
	dirty  bool
	met    [2]string // the networks that it had a link with us from, IPv4 and IPv6
}

// Met tells whether we had a link with a router since we started. The others we only
// heard of, and anybody can tell us about a hundred routers in a hundred networks.
func (e *Entry) Met() bool { return e.met != [2]string{} }

type DB struct {
	Version string // ours, set before use

	// Known asks the other routers who has a name. Set before use. Without it, a
	// name belongs to whoever tells us first.
	Known func(name string) []Answer

	mu      sync.RWMutex
	self    ident.Hash
	netID   [8]byte
	powBits int
	private bool
	db      *store.Store
	routers map[ident.Hash]*Entry
	drop    [][]byte
	leases  shelf[*wire.LeaseSet]
	names   shelf[*wire.NameRecord]
	verify  *limit.Bucket // new routers that we hear about
	door    *limit.Bucket // and those that come to us: hearsay must not keep them out
	vouch   *limit.Bucket // names that we look up before we keep them
	asking  map[ident.Hash]*wire.NameRecord
	puts    *limit.Bucket // records for the DHT
	down    map[ident.Hash]*outage

	smu      sync.Mutex // only for the list in near.go
	spotList []spot
	spotsAt  time.Time
	nearOf   map[ident.Hash]ident.Hash
	nearDay  string
}

// outage keeps a router that does not answer out of new tunnels for a while.
// This is about speed, not about trust: the score changes separately.
type outage struct {
	until time.Time
	n     int
}

func New(self ident.Hash, netID [8]byte, powBits int, allowPrivate bool, db *store.Store) *DB {
	d := &DB{self: self, netID: netID, powBits: powBits, private: allowPrivate, db: db,
		routers: map[ident.Hash]*Entry{}, leases: newShelf[*wire.LeaseSet](maxLeases, 30*time.Minute), names: newShelf[*wire.NameRecord](maxNames, 24*time.Hour),
		verify: limit.NewBucket(40, 400), door: limit.NewBucket(20, 200), vouch: limit.NewBucket(1, 60), asking: map[ident.Hash]*wire.NameRecord{},
		puts: limit.NewBucket(500, 1500), down: map[ident.Hash]*outage{}}
	now := time.Now()
	db.Routers(func(r store.RouterRow) {
		// Reputation is kept even when the RouterInfo itself is too old.
		if i, err := wire.DecodeRouterInfo(r.Info); err == nil && now.Sub(r.Seen) < 30*24*time.Hour && i.NetID == netID {
			d.routers[i.Hash()] = &Entry{Info: i, Rep: reputation.Decode(r.Rep, now), Seen: r.Seen}
		} else {
			d.drop = append(d.drop, r.Hash)
		}
	})
	var gone []string
	db.Names(func(b []byte) {
		if n, err := wire.DecodeNameRecord(b, now); err == nil {
			if out, full := d.names.put(wire.NameKey(n.Name), n, self, n.Registered); full {
				gone = append(gone, out.Name)
			}
		}
	})
	for _, x := range gone {
		db.DropName(x)
	}
	return d
}

// Save writes changed routers to disk.
func (d *DB) Save() error {
	d.mu.Lock()
	var rows []store.RouterRow
	for h, e := range d.routers {
		if e.dirty {
			rows = append(rows, store.RouterRow{Hash: append([]byte(nil), h[:]...), Info: e.Info.Encode(), Rep: e.Rep.Encode(), Seen: e.Seen})
			e.dirty = false
		}
	}
	drop := d.drop
	d.drop = nil
	d.mu.Unlock()
	return d.db.SaveRouters(rows, drop)
}

var ErrRejected = errors.New("netdb: record rejected")

func fresh(i *wire.RouterInfo, now time.Time) bool {
	return now.Sub(i.Published) < wire.RouterMaxAge && i.Published.Sub(now) < wire.MaxClockSkew
}

// AddRouter validates a RouterInfo and stores it. The signature was checked by
// the decoder already. met is the address that we have a link with, or nothing
// when others told us about this router.
func (d *DB) AddRouter(i *wire.RouterInfo, met netip.Addr) error {
	now, direct := time.Now(), met.IsValid()
	h := i.Hash()
	if h == d.self {
		return nil
	}
	if i.NetID != d.netID || !i.Has(wire.CapRelay) || !fresh(i, now) {
		return ErrRejected
	}
	d.mu.RLock()
	e := d.routers[h]
	d.mu.RUnlock()
	if e == nil {
		// Memory-hard to create, cheap to check, and checked at a limited rate.
		b := d.verify
		if direct {
			b = d.door
		}
		if !b.Allow(1) || !cryptox.CheckIdentity(h[:], i.PowNonce, d.powBits) {
			return ErrRejected
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if e = d.routers[h]; e != nil {
		if i.Published.After(e.Info.Published) {
			e.Info, e.dirty = i, true
		}
		if direct {
			e.Seen, e.dirty = now, true
			e.meet(met)
		}
		return nil
	}
	e = &Entry{Info: i, Rep: reputation.New(now), Seen: now, dirty: true}
	if direct {
		e.meet(met)
	}
	if !d.private {
		// Also for those that come to us themselves. They keep the link, but one
		// server full of nodes must not become most of what we know.
		most := perRange
		if e.Range() == behindNAT {
			most = maxRouters / 4
		}
		if n := d.rangeCount(e); !direct && n >= most {
			return ErrRejected
		} else if n >= 2*most {
			return nil
		}
	}
	if len(d.routers) >= maxRouters && !d.evict(now) {
		return nil
	}
	d.routers[h] = e
	return nil
}

func (d *DB) rangeCount(of *Entry) int {
	l, n := of.Ranges(), 0
	for _, e := range d.routers {
		if slices.ContainsFunc(e.Ranges(), func(r string) bool { return slices.Contains(l, r) }) {
			n++
		}
	}
	return n
}

// evict drops the router with the lowest score that was not heard of recently, to
// make room for a new one. There is no room when all others are better than that:
// new identities are cheap, and must not push out the ones we know.
func (d *DB) evict(now time.Time) bool {
	var worst ident.Hash
	low := reputation.New(now).Score()
	for h, e := range d.routers {
		heard := e.Seen
		if e.Info.Published.After(heard) {
			heard = e.Info.Published // others tell us that it is still there
		}
		if s := e.Rep.Score() - max(0, now.Sub(heard).Hours()-2); s < low { // it renews its record every hour
			worst, low = h, s
		}
	}
	if worst.IsZero() {
		return false
	}
	d.drop = append(d.drop, append([]byte(nil), worst[:]...))
	delete(d.routers, worst)
	return true
}

// behindNAT is the network of all routers without an address that we never met.
// They could all be on one computer, so together they count for one.
const behindNAT = "behind-nat"

func (e *Entry) meet(a netip.Addr) {
	i := 0
	if a.Unmap().Is6() {
		i = 1
	}
	e.met[i] = link.Range(a)
}

// Range names the network neighbourhood of a router. That is where we met it, or
// else what it says itself.
func (e *Entry) Range() string {
	for _, r := range e.met {
		if r != "" {
			return r
		}
	}
	if len(e.Info.Addrs) > 0 {
		return link.Range(e.Info.Addrs[0].Addr())
	}
	return behindNAT
}

// Ranges names all of them. Two routers that share any network are neighbours: a
// router can make up an address, but not that it is nowhere else.
func (e *Entry) Ranges() (out []string) {
	for _, r := range e.met {
		if r != "" {
			out = append(out, r)
		}
	}
	for _, a := range e.Info.Addrs {
		if r := link.Range(a.Addr()); !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		out = append(out, behindNAT)
	}
	return
}

// Range is Entry.Range for a router that may have left the list.
func (d *DB) Range(i *wire.RouterInfo) string {
	if e := d.Get(i.Hash()); e != nil {
		return e.Range()
	}
	return (&Entry{Info: i}).Range()
}

// Strange tells that a router with a link from this address says it is somewhere
// else. With two internet connections that can be true, so it is a reason to go
// and look there, and not to believe it.
func Strange(i *wire.RouterInfo, from netip.Addr) bool {
	same := false
	for _, a := range i.Addrs {
		if a.Addr().Unmap().Is4() == from.Unmap().Is4() {
			if link.Range(a.Addr()) == link.Range(from) {
				return false
			}
			same = true
		}
	}
	return same
}

// Get returns a copy of what we know about a router, or nil.
func (d *DB) Get(h ident.Hash) *Entry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if e := d.routers[h]; e != nil {
		c := *e
		return &c
	}
	return nil
}

// Rep returns the reputation of a known router, or a throw-away record.
func (d *DB) Rep(h ident.Hash) *reputation.Record {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := d.routers[h]; e != nil {
		e.dirty = true
		return e.Rep
	}
	return reputation.New(time.Now())
}

// Avoid keeps h out of new tunnels: 20 seconds at first, at most 10 minutes.
func (d *DB) Avoid(h ident.Hash) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.avoid(h)
}

func (d *DB) avoid(h ident.Hash) {
	o := d.down[h]
	if o == nil {
		o = &outage{}
		d.down[h] = o
	}
	now := time.Now()
	if now.Before(o.until) {
		return
	}
	o.until = now.Add(min(20*time.Second<<min(o.n, 5), 10*time.Minute))
	o.n++
}

// Back forgets the outage of h: it came to us itself.
func (d *DB) Back(h ident.Hash) {
	d.mu.Lock()
	delete(d.down, h)
	d.mu.Unlock()
}

func (d *DB) Down(h ident.Hash) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	o := d.down[h]
	return o != nil && time.Now().Before(o.until)
}

// Online forgets all outages: after a change of network they say nothing.
func (d *DB) Online() {
	d.mu.Lock()
	clear(d.down)
	d.mu.Unlock()
}

// Touch records whether we could connect to a router.
func (d *DB) Touch(h ident.Hash, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ok {
		delete(d.down, h)
	} else {
		d.avoid(h)
	}
	if e := d.routers[h]; e != nil {
		now := time.Now()
		if ok {
			e.Seen = now
		}
		e.Probed, e.dirty = now, true
		e.Rep.Probe(ok)
	}
}

func (d *DB) Len() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.routers)
}

// Entries returns a copy of the list, for the GUI and for maintenance.
func (d *DB) Entries() []Entry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Entry, 0, len(d.routers))
	for _, e := range d.routers {
		out = append(out, *e)
	}
	return out
}

// usable lists routers that may be used for f right now.
func (d *DB) usable(f func(e *Entry) bool) []*Entry {
	now := time.Now()
	var good, spare, down []*Entry
	d.mu.RLock()
	defer d.mu.RUnlock()
	for h, e := range d.routers {
		if !fresh(e.Info, now) || e.Rep.Banned() || f != nil && !f(e) {
			continue
		}
		c := *e // a copy: the entry itself may change while the caller works with it
		if o := d.down[h]; o != nil && now.Before(o.until) {
			down = append(down, &c)
			continue
		}
		if e.Rep.Score() >= MinScore {
			good = append(good, &c)
		} else {
			spare = append(spare, &c)
		}
	}
	if len(good) < 6 { // young network: better a newcomer than no connection
		good = append(good, spare...)
	}
	if len(good) == 0 { // everybody gone at once? Then it was us
		return down
	}
	return good
}

// Available counts the other routers that seem to be there: a fresh record, not
// banned, and connected to us or not known to be gone. One failure is not enough
// to be gone: when our own network changes, everything fails once.
func (d *DB) Available(connected func(ident.Hash) bool) (nodes, networks int) {
	c := d.Census(connected)
	return c.Nodes, c.Networks
}

// Census describes the other nodes that can be used right now.
type Census struct {
	Nodes    int `json:"nodes"`
	Met      int `json:"met"`             // those that we had a link with, the others we only heard of
	Networks int `json:"networks"`        // where we met them
	Largest  int `json:"largest_network"` // nodes in the biggest of these networks
	Trusted  int `json:"trusted"`         // score of 60 and up
	New      int `json:"building_trust"`  // 25 to 60: a new node starts at 33
	Low      int `json:"low_trust"`
	Banned   int `json:"banned"` // proven to break the rules, not in Nodes
}

func (d *DB) Census(connected func(ident.Hash) bool) (c Census) {
	now := time.Now()
	ranges := map[string]int{}
	d.mu.RLock()
	defer d.mu.RUnlock()
	for h, e := range d.routers {
		p := e.Rep.Parts(now)
		if p.Banned {
			c.Banned++
			continue
		}
		if o := d.down[h]; !fresh(e.Info, now) || o != nil && o.n >= 2 && !connected(h) {
			continue
		}
		c.Nodes++
		if e.Met() {
			r := e.Range()
			c.Met++
			ranges[r]++
			c.Largest = max(c.Largest, ranges[r])
		}
		switch {
		case p.Score >= 60:
			c.Trusted++
		case p.Score >= 25:
			c.New++
		default:
			c.Low++
		}
	}
	c.Networks = len(ranges)
	return
}

// Pick chooses one router at random, weighted by score and offered bandwidth.
// Promising a lot must not attract all traffic: the weight is capped, and a promise
// counts as far as our own experience with this router is good.
func (d *DB) Pick(f func(e *Entry) bool) *Entry {
	return d.PickBy(f, func(*Entry) float64 { return 1 })
}

// versionBonus is for routers with our version or a newer one: they have the
// same protections. It is small on purpose. Everyone can claim to be new, and
// what a node says about itself must not weigh more than how it behaves.
const versionBonus = 1.25

// PickBy is Pick with an extra weight.
func (d *DB) PickBy(f func(e *Entry) bool, extra func(e *Entry) float64) *Entry {
	l := d.usable(f)
	w := make([]float64, len(l))
	now, sum := time.Now(), 0.0
	for i, e := range l {
		p := e.Rep.Parts(now)
		s := p.Score / 100
		w[i] = (0.05 + s*s) * (0.5 + p.Direct*min(float64(e.Info.Bandwidth)/20000, 2)) * extra(e)
		if !Older(e.Info.Version, d.Version) {
			w[i] *= versionBonus
		}
		// A router that is there renews its record every hour. News takes a while to
		// reach us, but after many hours it is probably gone.
		if age := now.Sub(e.Info.Published); age > 8*time.Hour {
			w[i] *= 0.2
		} else if age > 3*time.Hour {
			w[i] *= 0.5
		}
		sum += w[i]
	}
	x := rand.Float64() * sum
	for i := range l {
		if x -= w[i]; x <= 0 {
			return l[i]
		}
	}
	return nil
}

// Older compares versions like 0.10.2. What we cannot read counts as older,
// unless it is exactly the same.
func Older(v, than string) bool {
	if v == than {
		return false
	}
	a, okA := parseVersion(v)
	b, okB := parseVersion(than)
	return !okA || !okB || slices.Compare(a[:], b[:]) < 0
}

func parseVersion(s string) (v [3]int, ok bool) {
	s, _, _ = strings.Cut(strings.TrimPrefix(s, "v"), "-")
	p := strings.Split(s, ".")
	if len(p) != 3 {
		return v, false
	}
	for i := range p {
		n, err := strconv.ParseUint(p[i], 10, 20)
		if err != nil {
			return v, false
		}
		v[i] = int(n)
	}
	return v, true
}

// Random returns up to n shuffled usable routers.
func (d *DB) Random(n int, f func(e *Entry) bool) []*Entry {
	l := d.usable(f)
	rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	return l[:min(n, len(l))]
}

func closer(target, a, b ident.Hash) bool {
	for i := range target {
		if x, y := a[i]^target[i], b[i]^target[i]; x != y {
			return x < y
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// DHT server side. Requests arrive sealed, through a tunnel: we do not know who asks.
// ---------------------------------------------------------------------------

const (
	opLookup = 1
	opStore  = 2
	opRouter = 3

	KindLease = 1
	KindName  = 2
)

// Handle answers one DHT request.
func (d *DB) Handle(b []byte) []byte {
	r := &wire.Reader{B: b}
	w := &wire.Writer{}
	now := time.Now()
	switch r.U8() {
	case opLookup:
		kind, key := r.U8(), r.Hash()
		if r.Done() != nil {
			return nil
		}
		w.Bytes(d.local(kind, key, now))
		c := holders(d.spots(true), key, Replicas+3, now) // at most 16, nobody reads more
		w.U8(uint8(len(c)))
		for _, e := range c {
			w.Hash(e.Info.Hash())
		}
	case opStore:
		kind, rec := r.U8(), r.Bytes(16<<10)
		if r.Done() != nil {
			return nil
		}
		ok := uint8(0)
		if d.put(kind, rec, now) == nil {
			ok = 1
		}
		w.U8(ok)
	case opRouter:
		h := r.Hash()
		if r.Done() != nil {
			return nil
		}
		var raw []byte
		if e := d.Get(h); e != nil {
			raw = e.Info.Encode()
		}
		w.Bytes(raw)
	}
	return w.B
}

func (d *DB) local(kind uint8, key ident.Hash, now time.Time) []byte {
	d.mu.RLock()
	defer d.mu.RUnlock()
	switch kind {
	case KindLease:
		if l, ok := d.leases.get(key); ok && l.Expires().After(now) {
			return l.Encode()
		}
	case KindName:
		if n, ok := d.names.get(key); ok && n.Expires().After(now) {
			return n.Encode()
		}
	}
	return nil
}

func (d *DB) put(kind uint8, rec []byte, now time.Time) error {
	if !d.puts.Allow(1) {
		return ErrRejected
	}
	switch kind {
	case KindLease:
		l, err := wire.DecodeLeaseSet(rec, now)
		if err != nil {
			return err
		}
		k := wire.LeaseKey(ident.Addr(l.Hash()))
		d.mu.Lock()
		defer d.mu.Unlock()
		if o, ok := d.leases.get(k); ok && !l.Published.After(o.Published) {
			if string(o.Encode()) != string(rec) {
				return ErrRejected // say so, then the owner can date it later
			}
			return nil
		}
		d.leases.put(k, l, d.self, now)
		return nil
	case KindName:
		n, err := wire.DecodeNameRecord(rec, now)
		if err != nil {
			return err
		}
		k := wire.NameKey(n.Name)
		near := d.mine(k, now)
		d.mu.Lock()
		defer d.mu.Unlock()
		o, ok := d.names.get(k)
		if ok = ok && o.Expires().After(now); ok {
			// First come, first served. The claimed date is not trusted: what
			// counts is that WE already know another owner.
			if o.Dest() != n.Dest() || !n.Renewed.After(o.Renewed) {
				if o.Dest() == n.Dest() {
					return nil
				}
				return ErrRejected
			}
		} else if d.Known != nil {
			// New for us. But the key space turns every day, so that can be because
			// others had this name until now. Somebody who comes by first tomorrow
			// must not get it.
			if x := d.asking[k]; x != nil {
				if x.Dest() != n.Dest() {
					return ErrRejected
				}
				return nil
			}
			if !near || !d.vouch.Allow(1) {
				return ErrRejected
			}
			d.asking[k] = n
			go func() {
				l := d.Known(n.Name)
				// Silence does not mean that the name is free. Our tunnels can be down,
				// and somebody can wait for that. The owner tries again.
				heard := len(l) >= min(3, len(d.spots(true)))
				d.mu.Lock()
				defer d.mu.Unlock()
				delete(d.asking, k)
				if o, ok := d.names.get(k); heard && !taken(l, n, now) && (!ok || !o.Expires().After(now)) {
					d.keepName(k, n, rec, now)
				}
			}()
			return nil
		}
		return d.keepName(k, n, rec, now)
	}
	return ErrRejected
}

// keepName stores a name that we agree with. d.mu is held.
func (d *DB) keepName(k ident.Hash, n *wire.NameRecord, rec []byte, now time.Time) error {
	if out, full := d.names.put(k, n, d.self, now); full {
		if out == n {
			return ErrRejected
		}
		if err := d.db.DropName(out.Name); err != nil {
			return err
		}
	}
	return d.db.SaveName(n.Name, rec, n.Expires())
}

// taken tells whether others know this name with another owner. The routers that we
// know for days decide, when at least two of them know the name.
func taken(answers []Answer, n *wire.NameRecord, now time.Time) bool {
	his, other := 0, 0
	for _, l := range [][]Answer{ofVeterans(answers), answers} {
		his, other = 0, 0
		for _, a := range onePerRange(l) {
			if x, err := wire.DecodeNameRecord(a.Value, now); err != nil || x.Name != n.Name {
				continue
			} else if x.Dest() == n.Dest() {
				his++
			} else {
				other++
			}
		}
		if his+other > 1 {
			return other > his
		}
	}
	return other > his && len(answers) < 4
}

// Sweep removes expired records.
func (d *DB) Sweep() {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.leases.drop(func(l *wire.LeaseSet) bool { return !l.Expires().After(now) })
	d.names.drop(func(n *wire.NameRecord) bool { return !n.Expires().After(now) })
	for h, o := range d.down {
		if now.Sub(o.until) > time.Hour {
			delete(d.down, h)
		}
	}
	for h, e := range d.routers {
		if now.Sub(e.Seen) > 30*24*time.Hour {
			d.drop = append(d.drop, append([]byte(nil), h[:]...))
			delete(d.routers, h)
		}
	}
}

func (d *DB) Stored() (leases, names int) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.leases.m), len(d.names.m)
}

// ---------------------------------------------------------------------------
// DHT client side
// ---------------------------------------------------------------------------

// Asker sends a sealed request to a router through a tunnel.
type Asker func(ctx context.Context, to *wire.RouterInfo, msg []byte) ([]byte, error)

type Answer struct {
	From  ident.Hash
	Range string // the network it came from
	Score float64
	Value []byte
	Old   bool // we know this router for days
}

// Lookup walks towards the key. It returns all answers it got, so the caller
// can compare them. enough stops early (for records that prove themselves). Without
// it, there are only answers when enough different routers had their say.
func (d *DB) Lookup(ctx context.Context, ask Asker, kind uint8, key ident.Hash, enough func(v []byte) bool) []Answer {
	l, whole := d.lookup(ctx, ask, kind, key, time.Now(), enough)
	if enough == nil && !whole {
		return nil
	}
	return l
}

// LookupBoth also asks the routers that had this key yesterday. That is for taken,
// which looks for a reason to say no. It is not for Consensus: anybody can still make
// a router today that was close to the key yesterday.
func (d *DB) LookupBoth(ctx context.Context, ask Asker, kind uint8, key ident.Hash) (out []Answer) {
	var before []Answer
	var a, b bool
	var wg sync.WaitGroup
	now := time.Now()
	wg.Go(func() { out, a = d.lookup(ctx, ask, kind, key, now, nil) })
	wg.Go(func() { before, b = d.lookup(ctx, ask, kind, key, now.Add(-24*time.Hour), nil) })
	wg.Wait()
	if !a || !b {
		return nil
	}
	for _, a := range before {
		if !slices.ContainsFunc(out, func(b Answer) bool { return a.From == b.From }) {
			out = append(out, a)
		}
	}
	return
}

// path is one way to a key: the routers on it, and those that had their turn.
type path struct {
	l     []*wire.RouterInfo
	done  map[ident.Hash]bool
	busy  int // questions without an answer yet
	asked int
}

func (p *path) add(l ...*wire.RouterInfo) {
	for _, i := range l {
		if !slices.ContainsFunc(p.l, func(x *wire.RouterInfo) bool { return x.Hash() == i.Hash() }) {
			p.l = append(p.l, i)
		}
	}
}

// lookup is Lookup with the key space of another day.
//
// It follows two paths at the same time, so that nobody can block both with new
// routers close to the key. One goes to the closest routers, also those that others
// name. The other goes to the closest ones that we know for days, see trusted.
//
// whole is false when the second path did not get far enough. Routers that stay
// silent can cause that, and then most answers can be from one owner.
func (d *DB) lookup(ctx context.Context, ask Asker, kind uint8, key ident.Hash, now time.Time, enough func(v []byte) bool) (out []Answer, whole bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	target := wire.RoutingKey(key, now)
	req := (&wire.Writer{}).U8(opLookup).U8(kind).Hash(key).B
	type res struct {
		a     Answer
		way   int
		more  []*wire.RouterInfo
		err   error
		news  bool // only routers that we did not know yet
		guide bool // from trusted
		want  int
	}
	ch := make(chan res, 32)
	send := func(r res) {
		select {
		case ch <- r:
		case <-ctx.Done():
		}
	}
	if v := d.local(kind, key, time.Now()); v != nil { // we may be responsible ourselves
		out = append(out, Answer{From: d.self, Score: 60, Value: v, Old: true})
		if enough != nil && enough(v) {
			return out, true
		}
	}
	const near, sure = 0, 1
	all := d.spots(false)
	old := closestAt(all, key, Replicas+3, now, true)
	ways := [2]path{{done: map[ident.Hash]bool{}}, {done: map[ident.Hash]bool{}}}
	first := closestAt(all, key, Replicas+3, now, false)
	for _, e := range first {
		ways[near].add(e.Info)
	}
	for _, e := range old {
		ways[sure].add(e.Info)
	}
	asked := map[ident.Hash]bool{d.self: true}
	busy := 0
	question := func(to *wire.RouterInfo, way int) {
		busy++
		ways[way].busy++
		ways[way].asked++
		go func() {
			r := res{a: Answer{From: to.Hash(), Range: d.Range(to), Score: d.Rep(to.Hash()).Score(), Old: has(old, to.Hash())}, way: way}
			var hs, unknown []ident.Hash
			r.a.Value, hs, r.err = found(ask(ctx, to, req))
			for _, h := range hs {
				if e := d.Get(h); e != nil {
					r.more = append(r.more, e.Info)
				} else if h != d.self && len(unknown) < 2 {
					unknown = append(unknown, h)
				}
			}
			// Asking for routers we do not know takes time, and the one who
			// names them can make that as long as he likes. So it runs beside
			// the search, and the search does not wait for it.
			for _, h := range unknown {
				go func() {
					if i := d.fetch(ctx, ask, to, h); i != nil {
						send(res{more: []*wire.RouterInfo{i}, way: near, news: true})
					}
				}()
			}
			send(r)
		}()
	}
	from := map[string]bool{} // networks on the way near
	next := func(way int) *wire.RouterInfo {
		p := &ways[way]
		for enough != nil || len(p.done) < Replicas+2 { // for a name, both paths have as many votes
			var best *wire.RouterInfo
			var again bool
			for _, i := range p.l {
				if p.done[i.Hash()] {
					continue
				}
				if way == sure { // in the order of closest already
					best = i
					break
				}
				// Like closest: somebody new first, and then by distance.
				if x := from[d.Range(i)]; best == nil || again && !x || x == again && closer(target, wire.RoutingKey(i.Hash(), now), wire.RoutingKey(best.Hash(), now)) {
					best, again = i, x
				}
			}
			if best == nil {
				return nil
			}
			h := best.Hash()
			p.done[h] = true
			if way == near {
				from[d.Range(best)] = true
			}
			if !asked[h] {
				asked[h] = true
				return best
			}
		}
		return nil
	}
	start := func() {
		for way := range ways { // each has its own places: silence on one does not hold up the other
			for p := &ways[way]; p.busy < 3 && p.asked < 2*Replicas; {
				to := next(way)
				if to == nil {
					break
				}
				question(to, way)
			}
		}
	}
	// want is how many of those on the way sure must have answered in the end. We may
	// have asked them on the other way.
	want := 0
	heard := func() bool {
		n := 0
		for _, a := range out {
			if slices.ContainsFunc(ways[sure].l, func(i *wire.RouterInfo) bool { return i.Hash() == a.From }) {
				n++
			}
		}
		return n >= want
	}
	if len(all) > Replicas+3 { // in a smaller network we ask everybody anyway
		want = min(len(old), Replicas)
		if len(old) < Replicas && sameDay(now, time.Now()) { // others only know the way of today
			want = Replicas // until we know better
			busy++
			go func() {
				r := res{way: sure, guide: true}
				var l []*Entry
				l, r.want = d.trusted(ctx, ask, all, kind, key, first)
				for _, e := range l {
					r.more = append(r.more, e.Info)
				}
				send(r)
			}()
		}
	}
	start()
	good := false
	for busy > 0 {
		select {
		case <-ctx.Done():
			return out, heard()
		case r := <-ch:
			if r.guide {
				busy--
				want = r.want
			}
			if r.news || r.guide {
				ways[r.way].add(r.more...)
				start()
				continue
			}
			busy--
			ways[r.way].busy--
			// "I do not have it" is easy to say, so nobody gets better from that. For
			// what proves itself it is no answer either: somebody else may have it.
			// For a name it is, because there the routers vote.
			if r.err != nil || len(r.a.Value) > 0 {
				d.Rep(r.a.From).Observe(r.err == nil, 0.5)
			}
			if r.err != nil {
				if good { // others do answer, so it is not our tunnel
					d.Avoid(r.a.From)
				}
				for i := range ways { // the next one gets this turn
					delete(ways[i].done, r.a.From)
					ways[i].l = slices.DeleteFunc(ways[i].l, func(x *wire.RouterInfo) bool { return x.Hash() == r.a.From })
				}
				start()
				continue
			}
			good = true
			ways[near].add(r.more...)
			out = append(out, r.a)
			if len(r.a.Value) > 0 && enough != nil && enough(r.a.Value) {
				return out, true
			}
			start()
		}
	}
	return out, heard()
}

// found reads the answer to a lookup: the record, and routers that are closer, each
// of them once.
func found(b []byte, err error) (v []byte, closer []ident.Hash, _ error) {
	if err != nil {
		return nil, nil, err
	}
	r := &wire.Reader{B: b}
	v = r.Bytes(16 << 10)
	for range min(int(r.U8()), 16) {
		if h := r.Hash(); !slices.Contains(closer, h) {
			closer = append(closer, h)
		}
	}
	if err := r.Done(); err != nil {
		return nil, nil, err
	}
	return v, closer, nil
}

// patience is how long trusted waits for each of its two steps. Together that must
// leave time to ask the routers it finds, before a search for a name ends.
const patience = 3 * time.Second

// trusted finds the closest veterans for a node that is new itself, so that it knows
// nobody for days. Five random routers, in different networks when there are that
// many, say who theirs are, see holders. The ones that most of them name come first:
// a single liar does not decide. And not the ones that we have already. A router that
// is new as well can only name those.
//
// want is how many of them must answer. Two are enough to raise doubt, see Consensus.
// That is also when we cannot find who they are: one that names good routers, and is
// silent when we ask for their addresses, must not make it seem that there are none.
func (d *DB) trusted(ctx context.Context, ask Asker, all []spot, kind uint8, key ident.Hash, have []*Entry) (out []*Entry, want int) {
	req := (&wire.Writer{}).U8(opLookup).U8(kind).Hash(key).B
	var wg sync.WaitGroup
	var mu sync.Mutex
	by, order, heard := map[ident.Hash][]*wire.RouterInfo{}, []ident.Hash{}, 0 // who named it
	soon, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	// By lot, and not the closest to a random place: routers that somebody put next to
	// each other would be picked together.
	lot := slices.Clone(all)
	for i := range lot {
		lot[i].near = ident.Hash(cryptox.Random(32))
	}
	for _, e := range closestTo(lot, ident.Hash{}, 5, false) {
		wg.Go(func() {
			_, l, err := found(ask(soon, e.Info, req))
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			heard++
			for _, h := range l[:min(len(l), Replicas+3)] {
				if h == d.self || has(have, h) {
					continue
				}
				if by[h] = append(by[h], e.Info); len(by[h]) == 1 {
					order = append(order, h)
				}
			}
		})
	}
	wg.Wait()
	slices.SortStableFunc(order, func(a, b ident.Hash) int { return len(by[b]) - len(by[a]) })
	order = order[:min(len(order), Replicas+2)]
	later, cancel2 := context.WithTimeout(ctx, patience)
	defer cancel2()
	for _, h := range order {
		if d.Get(h) != nil {
			continue
		}
		for _, guide := range by[h] {
			wg.Go(func() { d.fetch(later, ask, guide, h) })
		}
	}
	wg.Wait()
	for _, h := range order {
		if e := d.Get(h); e != nil {
			out = append(out, e)
		}
	}
	if heard < 3 { // most of the five stay silent
		return out, Replicas
	}
	return out, min(len(order), 2)
}

// fetch gets a RouterInfo we do not have yet.
func (d *DB) fetch(ctx context.Context, ask Asker, from *wire.RouterInfo, h ident.Hash) *wire.RouterInfo {
	b, err := ask(ctx, from, (&wire.Writer{}).U8(opRouter).Hash(h).B)
	if err != nil {
		return nil
	}
	r := &wire.Reader{B: b}
	raw := r.Bytes(16 << 10)
	if r.Done() != nil || len(raw) == 0 {
		return nil
	}
	i, err := wire.DecodeRouterInfo(raw)
	if err != nil || i.Hash() != h || d.AddRouter(i, netip.Addr{}) != nil {
		return nil
	}
	return i
}

// Store publishes a record on the responsible routers and counts successes.
func (d *DB) Store(ctx context.Context, ask Asker, kind uint8, key ident.Hash, rec []byte) int {
	req := (&wire.Writer{}).U8(opStore).U8(kind).Bytes(rec).B
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	now := time.Now()
	all := d.spots(false)
	to := holders(all, key, Replicas, now)
	if len(all) > Replicas+3 && len(closestAt(all, key, Replicas, now, true)) < Replicas {
		l, _ := d.trusted(ctx, ask, all, kind, key, to)
		to = append(to, l...)
	}
	if soon := now.Add(handOver); !sameDay(now, soon) { // whoever gets this key next must have it in time
		for _, e := range holders(all, key, Replicas, soon) {
			if !has(to, e.Info.Hash()) {
				to = append(to, e)
			}
		}
	}
	for _, e := range to {
		wg.Go(func() {
			for range 2 {
				b, err := ask(ctx, e.Info, req)
				if err == nil {
					if len(b) == 1 && b[0] == 1 {
						e.Rep.Observe(true, 0.5)
						mu.Lock()
						n++
						mu.Unlock()
					}
					return
				}
				if ctx.Err() != nil {
					return
				}
				e.Rep.Observe(false, 0.5)
			}
		})
	}
	wg.Wait()
	return n
}

// onePerRange gives every network one vote, when there are enough networks for
// it. Someone who runs ten nodes on one server has one opinion.
func onePerRange(l []Answer) []Answer {
	best := map[string]Answer{}
	for _, a := range l {
		if b, ok := best[a.Range]; !ok || a.Score > b.Score {
			best[a.Range] = a
		}
	}
	if len(best) < 3 {
		return l
	}
	out := make([]Answer, 0, len(best))
	for _, a := range best {
		out = append(out, a)
	}
	return out
}

// ErrDisagree means that no answer has a majority behind it.
var ErrDisagree = errors.New("routers disagree about the owner of this name")

func ofVeterans(l []Answer) []Answer {
	return slices.DeleteFunc(slices.Clone(l), func(a Answer) bool { return !a.Old })
}

// Consensus picks the destination that most (reputation-weighted) routers agree
// on. Those that we know for days decide, because nobody can make them today. Only
// when they hardly know the name, for instance because its owner is new, or when we
// are new ourselves, everybody counts. Then there may be no doubt: a visitor keeps
// the first owner that he gets.
func Consensus(name string, answers []Answer, now time.Time) (*wire.NameRecord, error) {
	if old := ofVeterans(answers); len(onePerRange(old)) >= Replicas {
		if n, err := majority(name, old, now); err == nil || errors.Is(err, ErrDisagree) {
			return n, err
		}
	}
	n, err := majority(name, answers, now)
	if err != nil {
		return nil, err
	}
	doubt := 0
	for _, a := range onePerRange(answers) {
		if x, err := wire.DecodeNameRecord(a.Value, now); err == nil && x.Name == name && x.Dest() != n.Dest() {
			if doubt++; doubt > 1 || a.Old {
				return nil, ErrDisagree
			}
		}
	}
	return n, nil
}

// majority is one vote. A single router, however good, never decides alone in a
// grown network. Those that do not know the name count as well: when the owner
// registered it, most of the routers we asked have it. Better no answer than a wrong
// one, so half and a bit is not enough.
func majority(name string, answers []Answer, now time.Time) (*wire.NameRecord, error) {
	weight := map[ident.Hash]float64{}
	votes := map[ident.Hash]int{}
	rec := map[ident.Hash]*wire.NameRecord{}
	total, all := 0.0, 0.0
	for _, a := range onePerRange(answers) {
		all += 10 + a.Score
		n, err := wire.DecodeNameRecord(a.Value, now)
		if err != nil || n.Name != name {
			continue
		}
		h := n.Dest()
		weight[h] += 10 + a.Score
		votes[h]++
		total += 10 + a.Score
		rec[h] = n
	}
	for h, w := range weight {
		if w < 0.6*total {
			continue
		}
		if votes[h] < 2 && len(answers) > 3 {
			return nil, errors.New("only one router knows this name")
		}
		if w < 0.4*all { // not half: the others may know a slightly different network
			return nil, errors.New("too few routers know this name")
		}
		return rec[h], nil
	}
	if total > 0 {
		return nil, ErrDisagree
	}
	return nil, errors.New("name not found")
}

// Addrs is a helper for host routes and diagnostics.
func Addrs(i *wire.RouterInfo) (out []netip.Addr) {
	for _, a := range i.Addrs {
		out = append(out, a.Addr())
	}
	return
}
