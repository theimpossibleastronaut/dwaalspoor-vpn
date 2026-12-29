package tunnel

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/limit"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/netdb"
	"dwaalspoor-vpn/internal/wire"
)

// A build message always has 8 slots, whatever the real number of hops. Every
// hop opens the first slot with its own key, peels one layer off the others,
// moves them up and appends a random slot. So no hop learns how long the
// tunnel is or where it sits.
const (
	slots       = 8
	MaxHops     = 6
	recordPlain = 256
	recordSize  = cryptox.KEMCipherSize + recordPlain + cryptox.TagSize
	buildSize   = slots * recordSize
	replySlot   = 16 + cryptox.TagSize
	replySize   = slots * replySlot

	flagInbound = 1
	flagLast    = 2

	stOK       = 0
	stRefused  = 1
	stNoExtend = 2
)

type record struct {
	flags          uint8
	recvID, sendID uint32
	outward        link.Target
	seed           []byte
	expires        time.Time
	timeout        time.Duration
	nonce          uint64 // work for this place, since 0.4. Older relays do not read it
}

func (r *record) encode() []byte {
	w := &wire.Writer{}
	w.U8(r.flags).U32(r.recvID).U32(r.sendID).Hash(r.outward.Hash)
	var a [2]netip.AddrPort
	copy(a[:], r.outward.Addrs)
	w.Addr18(a[0]).Addr18(a[1])
	var i wire.Introducer
	if len(r.outward.Introducers) > 0 {
		i = r.outward.Introducers[rand.IntN(len(r.outward.Introducers))]
	}
	w.Hash(i.Router).Addr18(i.Addr)
	w.Raw(r.seed).U32(uint32(r.expires.Unix())).U16(uint16(r.timeout / time.Millisecond)).U64(r.nonce)
	return append(w.B, make([]byte, recordPlain-len(w.B))...)
}

func decodeRecord(b []byte) (*record, error) {
	rd := &wire.Reader{B: b}
	r := &record{flags: rd.U8(), recvID: rd.U32(), sendID: rd.U32()}
	r.outward.Hash = rd.Hash()
	for range 2 {
		if a := rd.Addr18(); a.Port() != 0 {
			r.outward.Addrs = append(r.outward.Addrs, a)
		}
	}
	if h, a := rd.Hash(), rd.Addr18(); !h.IsZero() {
		r.outward.Introducers = []wire.Introducer{{Router: h, Addr: a}}
	}
	r.seed = rd.Raw(32)
	r.expires = time.Unix(int64(rd.U32()), 0)
	r.timeout = time.Duration(rd.U16()) * time.Millisecond
	r.nonce = rd.U64()
	return r, rd.Err
}

type hopKeys struct {
	cell, build   *cryptox.LayerKey
	stream, reply []byte
}

func deriveHop(seed []byte) *hopKeys {
	return &hopKeys{cryptox.NewLayerKey(seed, "cell"), cryptox.NewLayerKey(seed, "build"),
		cryptox.Derive(seed, "reply-stream", nil, 32), cryptox.Derive(seed, "reply-seal", nil, 32)}
}

// newID avoids 0, which means "none".
func newID() uint32 { return uint32(cryptox.RandomUint64()) | 1 }

// Every relay reads its own record, so nothing in there may tell which place it
// has: all relays of a tunnel get the same time to answer, and each another moment
// at which the tunnel ends, a little after the real one.
const (
	hopTimeout = 12 * time.Second
	blurEnd    = time.Minute
)

// Build creates a tunnel along path. path[0] is our neighbour, the last one is
// the far end: the endpoint of an outbound or the gateway of an inbound tunnel.
// Without a pool nothing that comes out of it is used.
func (m *Manager) Build(ctx context.Context, pool *Pool, inbound bool, path []*wire.RouterInfo, life time.Duration) (*Tunnel, error) {
	now := time.Now()
	t := &Tunnel{m: m, In: inbound, Created: now, Expires: now.Add(life), recvID: newID(), pool: pool, loopID: cryptox.RandomUint64()}
	if inbound && pool != nil {
		t.onPacket = pool.packet
	}
	n := len(path)
	if n == 0 {
		if inbound {
			t.leaseID = t.recvID
			if !m.registerOwn(t) {
				return nil, errors.New("tunnel id collision")
			}
		}
		return t, nil
	}
	if n > MaxHops {
		return nil, errors.New("too many hops")
	}
	ids := make([]uint32, n)
	for i := range ids {
		ids[i] = newID()
		t.Hops = append(t.Hops, &Hop{Info: path[i], keys: nil})
	}
	content := make([][]byte, slots)
	for i := range content {
		content[i] = cryptox.Random(recordSize)
	}
	seeds, nonces := make([][]byte, n), make([]uint64, n)
	for i, r := range path { // before the clock starts to run
		seeds[i] = cryptox.Random(32)
		if want := m.priceOf(r.Hash()); want.bits > 0 {
			var err error
			if nonces[i], err = cryptox.Hashcash(ctx, workFor(r.Hash(), seeds[i], want.dare), want.bits); err != nil {
				return nil, err
			}
		}
	}
	total := time.Duration(2500+1700*n) * time.Millisecond
	for i := n - 1; i >= 0; i-- {
		r := &record{recvID: ids[i], seed: seeds[i], nonce: nonces[i], expires: t.Expires.Add(rand.N(blurEnd)), timeout: hopTimeout}
		if inbound {
			r.flags |= flagInbound
			r.sendID = t.recvID
			if i > 0 {
				r.sendID = ids[i-1]
			}
		}
		if i == n-1 {
			r.flags |= flagLast
		} else {
			r.outward = link.TargetOf(path[i+1])
			if !inbound {
				r.sendID = ids[i+1]
			}
		}
		k := deriveHop(r.seed)
		t.Hops[i].keys = k
		box, err := cryptox.SealTo(path[i].KEMPub, "tunnel-build", r.encode())
		if err != nil {
			return nil, err
		}
		next := make([][]byte, slots)
		next[0] = box
		for j := 1; j < slots; j++ {
			next[j] = content[j-1]
			k.build.Encrypt(next[j])
		}
		content = next
	}
	msg := make([]byte, 0, buildSize)
	for _, s := range content {
		msg = append(msg, s...)
	}
	if inbound {
		t.leaseID = ids[n-1]
		if !m.registerOwn(t) {
			return nil, errors.New("tunnel id collision")
		}
	}
	t.sendID = ids[0]
	fail := func(err error) (*Tunnel, error) {
		t.Kill()
		m.unregister(t)
		m.tearDown(t) // some relays may have said yes
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	p, err := m.knock(ctx, link.TargetOf(path[0]))
	if err != nil {
		if !m.online() { // it says something about us, not about that router
		} else if errors.Is(err, context.DeadlineExceeded) {
			m.o.DB.Avoid(path[0].Hash()) // the attempt itself still runs, and may bring it back
		} else {
			m.o.DB.Touch(path[0].Hash(), false)
		}
		return fail(fmt.Errorf("first hop: %w", err))
	}
	rep, err := p.Request(ctx, RPCBuild, msg)
	if err != nil || len(rep) != replySize {
		if m.online() { // any of them can be the one that keeps silent
			for _, r := range path {
				m.o.DB.Rep(r.Hash()).Observe(false, 0.3/float64(n))
			}
		}
		return fail(fmt.Errorf("no answer: %w", errors.Join(err, wire.ErrFormat)))
	}
	for i, h := range t.Hops {
		cryptox.XORStream(h.keys.stream, rep)
		var nonce [12]byte
		st, err := cryptox.NewAEAD(h.keys.reply).Open(nil, nonce[:], rep[:replySlot], nil)
		if err != nil { // it came through the hands of the one before it
			m.o.DB.Rep(h.Info.Hash()).Observe(false, 0.25)
			if i > 0 {
				m.o.DB.Rep(t.Hops[i-1].Info.Hash()).Observe(false, 0.25)
			}
			return fail(errors.New("damaged answer"))
		}
		switch st[0] {
		case stOK:
		case stNoExtend: // either side can be the cause: both get half the blame
			m.o.DB.Rep(h.Info.Hash()).Observe(false, 0.2)
			if i+1 < n {
				m.o.DB.Rep(t.Hops[i+1].Info.Hash()).Observe(false, 0.3)
				m.o.DB.Avoid(t.Hops[i+1].Info.Hash())
			}
			return fail(fmt.Errorf("hop %d could not reach the next one", i+1))
		default:
			want := price{bits: int(st[1]), dare: [8]byte(st[2:10])}
			if had := m.priceOf(h.Info.Hash()); want.bits > 0 && want.bits <= maxPrice && (want.bits > had.bits || want.dare != had.dare && time.Since(had.at) > time.Minute) { // busy, not broken
				m.setPrice(h.Info.Hash(), want)
				return fail(errPrice)
			}
			m.o.DB.Rep(h.Info.Hash()).Observe(false, 0.2)
			return fail(fmt.Errorf("hop %d is full", i+1))
		}
		copy(rep, rep[replySlot:])
	}
	for _, h := range t.Hops { // only for a tunnel that works: a good answer of one proves nothing about the rest
		m.o.DB.Rep(h.Info.Hash()).Observe(true, 0.3)
	}
	return t, nil
}

// patience is how long a tunnel waits for a router that we have no link with. Most
// need a fraction of it. Whoever needs more is found again when it does answer.
const patience = 3500 * time.Millisecond

func (m *Manager) knock(ctx context.Context, to link.Target) (*link.Peer, error) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	return m.o.Link.Connect(ctx, to)
}

// online: is there any router that we have contact with? Without one, a failure
// says nothing about the other side.
func (m *Manager) online() bool { return m.o.Link.Links() > 0 }

// gone tells whether we know for sure that a router does not answer.
func (m *Manager) gone(h ident.Hash) bool { return m.o.Link.Peer(h) == nil && m.o.DB.Down(h) }

// missed remembers that a router did not answer. The builder of the tunnel gave us
// its addresses. When those are not the ones that we know, it says nothing about
// that router: otherwise anyone could make relays believe that others are down.
func (m *Manager) missed(to link.Target) {
	if e := m.o.DB.Get(to.Hash); e != nil && !slices.ContainsFunc(to.Addrs, func(a netip.AddrPort) bool { return !slices.Contains(e.Info.Addrs, a) }) {
		m.o.DB.Avoid(to.Hash)
	}
}

// HandleBuild is the relay side of Build.
func (m *Manager) HandleBuild(ctx context.Context, p *link.Peer, msg []byte) ([]byte, error) {
	if len(msg) != buildSize || !m.builds.Allow(p.Hash, 1) {
		return nil, link.ErrRefused
	}
	// A replayed build message would let an attacker link two tunnels.
	if m.replay.Seen(be64(msg[64:]), be64(msg[72:])) {
		return nil, link.ErrRefused
	}
	plain, err := m.o.Keys.KEM.OpenFrom("tunnel-build", msg[:recordSize])
	if err != nil {
		return nil, err
	}
	r, err := decodeRecord(plain)
	if err != nil {
		return nil, err
	}
	k := deriveHop(r.seed)
	inner := cryptox.Random(replySize)
	status, want := byte(stOK), 0
	now := time.Now()
	e := &part{prev: p.Hash, next: r.outward, nextID: r.sendID, key: k.cell, inbound: r.flags&flagInbound != 0, last: r.flags&flagLast != 0, expires: r.expires,
		work: min(m.dare.work(m.o.Keys.Hash, r.seed, r.nonce), maxPrice)}
	if e.inbound {
		e.prev, e.next = r.outward.Hash, link.Target{Hash: p.Hash}
	} else {
		e.dials = limit.NewBucket(2, 20)
	}
	ok := r.expires.After(now) && !r.expires.After(now.Add(15*time.Minute))
	if ok {
		ok, want = m.addPart(r.recvID, e)
	}
	switch {
	case !ok:
		status = stRefused
	case !e.last && m.gone(r.outward.Hash): // say it now, not after a timeout
		status = stNoExtend
		m.dropPart(r.recvID)
	case !e.last:
		next := make([]byte, 0, buildSize)
		for i := 1; i < slots; i++ {
			s := msg[i*recordSize : (i+1)*recordSize]
			k.build.Decrypt(s)
			next = append(next, s...)
		}
		next = append(next, cryptox.Random(recordSize)...)
		c, cancel := context.WithTimeout(ctx, min(r.timeout, 15*time.Second))
		defer cancel()
		q, err := m.knock(c, r.outward)
		var out []byte
		if err == nil {
			out, err = q.Request(c, RPCBuild, next)
		} else if ctx.Err() == nil && m.online() {
			m.missed(r.outward)
		}
		if err != nil || len(out) != replySize {
			status = stNoExtend
			m.dropPart(r.recvID)
		} else {
			inner = out
		}
	}
	var nonce [12]byte
	say := make([]byte, 16)
	if say[0] = status; want > 0 {
		say[1] = byte(want)
		copy(say[2:], m.dare.now())
	}
	own := cryptox.NewAEAD(k.reply).Seal(nil, nonce[:], say, nil)
	out := append(own, inner[:replySize-replySlot]...)
	cryptox.XORStream(k.stream, out)
	return out, nil
}

// choosePath selects relays. Two hops of one tunnel are never in the same
// network neighbourhood, and the first one comes from a small fixed set.
func (m *Manager) choosePath(inbound bool, n int) ([]*wire.RouterInfo, error) {
	if err := m.Enough(); err != nil { // also for tunnels without hops
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	for {
		for range 8 { // a mix of IPv4 and IPv6 nodes can lead to a dead end
			if p := m.tryPath(inbound, n, false); p != nil {
				return p, nil
			}
		}
		if !m.small() {
			return nil, ErrNoRouters
		}
		// The owner accepts a small network. A laptop as entrance is better than
		// a shorter tunnel, and a shorter tunnel is better than none. But never
		// two relays of the same owner: that only looks safer.
		if p := m.tryPath(inbound, n, true); p != nil {
			return p, nil
		}
		if n--; n == 0 {
			return nil, ErrNoRouters
		}
	}
}

func (m *Manager) tryPath(inbound bool, n int, laptops bool) []*wire.RouterInfo {
	used := map[ident.Hash]bool{m.o.Keys.Hash: true}
	ranges := map[string]bool{}
	ok := func(e *netdb.Entry) bool {
		return !used[e.Info.Hash()] && (m.o.SameNetwork || !slices.ContainsFunc(e.Ranges(), func(r string) bool { return ranges[r] }))
	}
	take := func(e *netdb.Entry) *wire.RouterInfo {
		used[e.Info.Hash()] = true
		for _, r := range e.Ranges() {
			ranges[r] = true
		}
		return e.Info
	}
	gateway := func(e *netdb.Entry) bool {
		return ok(e) && e.Info.Has(wire.CapReachable) && len(e.Info.Addrs) > 0 && (laptops || !e.Info.Has(wire.CapIntermittent))
	}
	// The far end meets routers of strangers. One that has both IPv4 and IPv6
	// can always do that. A small bonus: anyone can say it, and here the far end is
	// the place that an attacker wants.
	both := func(e *netdb.Entry) float64 {
		if v4, v6 := e.Info.Talks(); v4 && v6 {
			return 1.5
		}
		return 1
	}
	path := make([]*wire.RouterInfo, n)
	// fits: can the one before it reach e, and can e reach the one after it?
	fits := func(i int) func(e *netdb.Entry) bool {
		return func(e *netdb.Entry) bool {
			if !ok(e) || i == 0 && !m.reach(e.Info) || i > 0 && path[i-1] != nil && !path[i-1].Reaches(e.Info) {
				return false
			}
			return i == n-1 || path[i+1] == nil || e.Info.Reaches(path[i+1])
		}
	}
	if inbound { // the gateway has the strictest needs, choose it first
		e := m.o.DB.PickBy(func(e *netdb.Entry) bool { return gateway(e) && fits(n-1)(e) }, both)
		if e == nil {
			return nil
		}
		path[n-1] = take(e)
	}
	for i := range path {
		if path[i] != nil {
			continue
		}
		var e *netdb.Entry
		switch i {
		case 0:
			e = m.guard(fits(0))
		case n - 1:
			e = m.o.DB.PickBy(fits(i), both)
		default:
			e = m.o.DB.Pick(fits(i))
		}
		if e == nil {
			return nil
		}
		path[i] = take(e)
	}
	return path
}

// reach tells whether we can connect to a router ourselves, or already are.
func (m *Manager) reach(r *wire.RouterInfo) bool {
	if m.o.Link.Peer(r.Hash()) != nil {
		return true
	}
	for _, a := range r.Addrs {
		if m.o.Link.Dialable(a) {
			return true
		}
	}
	for _, i := range r.Introducers {
		if m.o.Link.Dialable(i.Addr) {
			return len(r.Addrs) == 0
		}
	}
	return false
}

// Guards lists the entry relays that we chose before.
func (m *Manager) Guards() (out []ident.Hash) {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	for _, g := range m.guards {
		out = append(out, g.Hash)
	}
	return
}

// guard returns an entry relay from a small set that stays the same for weeks.
// Choosing a new one every ten minutes would, over a year, almost certainly
// put every client next to a hostile relay at some point.
func (m *Manager) guard(ok func(*netdb.Entry) bool) *netdb.Entry {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	const (
		first = 3  // these are used as long as one of them works
		most  = 8  // also when others can make them fail one by one
		tiny  = 12 // nodes
	)
	now := time.Now()
	keep := m.guards[:0]
	for _, g := range m.guards {
		e := m.o.DB.Get(g.Hash)
		if e != nil && now.Before(g.Until) && !e.Rep.Banned() && e.Rep.Parts(now).Reach > 0.15 {
			keep = append(keep, g)
		}
	}
	changed := len(keep) != len(m.guards)
	m.guards = keep
	in := func(h ident.Hash) bool {
		for _, g := range m.guards {
			if g.Hash == h {
				return true
			}
		}
		return false
	}
	// When none of them answers, the next one is for weeks as well. A random one
	// for every tunnel would be what an attacker wants who can stop a few relays.
	want := first
	for want < most && len(m.guards) >= want && !slices.ContainsFunc(m.guards, func(g Guard) bool { return !m.o.DB.Down(g.Hash) }) {
		want = min(len(m.guards)+1, most)
	}
	for len(m.guards) < want {
		e := m.o.DB.Pick(func(e *netdb.Entry) bool {
			return !in(e.Info.Hash()) && len(e.Info.Addrs) > 0 && e.Info.Has(wire.CapReachable) && m.reach(e.Info)
		})
		if e == nil {
			break
		}
		m.guards = append(m.guards, Guard{e.Info.Hash(), now.Add(time.Duration(30+rand.IntN(30)) * 24 * time.Hour)})
		changed = true
	}
	if changed && m.o.SaveGuards != nil {
		m.o.SaveGuards(append([]Guard(nil), m.guards...))
	}
	l := append([]Guard(nil), m.guards...)
	main := l[:min(len(l), first)]
	rand.Shuffle(len(main), func(i, j int) { main[i], main[j] = main[j], main[i] })
	linked := func(h ident.Hash) bool { return m.o.Link.Peer(h) != nil }
	for _, some := range [][]Guard{main, l[len(main):]} {
		up := false
		for _, must := range []bool{true, false} { // one that we have a link with is there for sure
			for _, g := range some {
				if e := m.o.DB.Get(g.Hash); e != nil && !m.o.DB.Down(g.Hash) && (!must || linked(g.Hash)) {
					if up = true; ok(e) {
						return e
					}
				}
			}
		}
		if up {
			break
		}
	}
	// They are all there, but do not fit with the rest of this path. In a tiny
	// network that happens all the time, and then there is no crowd to hide in anyway.
	if n, _ := m.Available(); n > tiny {
		return nil
	}
	if e := m.o.DB.Pick(func(e *netdb.Entry) bool { return linked(e.Info.Hash()) && ok(e) }); e != nil {
		return e
	}
	return m.o.DB.Pick(ok)
}
