package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/wire"
)

// PacketData is the first byte of a packet in a session, followed by the session
// and a counter. We also send packets to ourselves, to test a pair of tunnels and
// as dummy traffic. Those look exactly like a quiet session: the relays at the
// ends can read them, and would otherwise know which tunnels belong together.
const PacketData = 1

// loopKey is the session and the counter of such a packet.
type loopKey struct{ sid, n uint64 }

const testTimeout = 6 * time.Second

// Pool keeps a number of tunnels alive for one identity. Pools never share
// tunnels, because a shared tunnel would link two identities.
type Pool struct {
	m               *Manager
	Name            string
	InHops, OutHops int
	Count           int
	OnPacket        func([]byte)
	OnLeases        func([]wire.Lease)

	mu        sync.Mutex
	in, out   []*Tunnel
	building  [2]int
	started   [2]time.Time // when the last build began
	backoff   [2]time.Duration
	retry     [2]time.Time
	tests     map[loopKey]*loopTest
	wake      chan struct{}
	lastErr   error
	changed   chan struct{} // closed and replaced whenever the set of tunnels changes
	announced string
}

type loopTest struct {
	in, out *Tunnel
	at      time.Time
	body    []byte // random, so a relay cannot answer for a packet that it dropped before
	done    chan time.Duration
}

func (m *Manager) NewPool(ctx context.Context, name string, inHops, outHops, count int, onPacket func([]byte), onLeases func([]wire.Lease)) *Pool {
	p := &Pool{m: m, Name: name, InHops: inHops, OutHops: outHops, Count: count, OnPacket: onPacket, OnLeases: onLeases,
		tests: map[loopKey]*loopTest{}, wake: make(chan struct{}, 1), changed: make(chan struct{})}
	m.mu.Lock()
	m.pools = append(append([]*Pool(nil), m.pools...), p)
	m.mu.Unlock()
	go p.run(ctx)
	return p
}

func (p *Pool) Wake() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func alive(l []*Tunnel) []*Tunnel {
	out := make([]*Tunnel, 0, len(l))
	for _, t := range l {
		if t.Alive() {
			out = append(out, t)
		}
	}
	return out
}

func (p *Pool) Tunnels() (in, out []*Tunnel) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return alive(p.in), alive(p.out)
}

func (p *Pool) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastErr
}

// Leases lists the usable entrances, longest life first.
func (p *Pool) Leases() []wire.Lease {
	in, _ := p.Tunnels()
	var l []wire.Lease
	for i := len(in) - 1; i >= 0 && len(l) < wire.MaxLeases; i-- {
		if time.Until(in[i].Expires) > 20*time.Second && in[i].fails.Load() == 0 {
			l = append(l, in[i].Lease())
		}
	}
	return l
}

// Ready waits until both directions work.
func (p *Pool) Ready(ctx context.Context) error {
	for {
		p.mu.Lock()
		ok := len(alive(p.in)) > 0 && len(alive(p.out)) > 0
		ch, err := p.changed, p.lastErr
		p.mu.Unlock()
		if ok {
			return nil
		}
		if e := p.m.Enough(); e != nil && !p.m.Searching() { // waiting does not help
			return e
		}
		select {
		case <-ch:
		case <-time.After(time.Second):
		case <-ctx.Done():
			return errors.Join(errors.New("no tunnels yet"), err)
		}
	}
}

// Outbound picks a tunnel, preferring healthy ones; not skips a suspect. When
// the destination addresses are given, a tunnel whose end can reach one of them
// goes first.
func (p *Pool) Outbound(not *Tunnel, to ...netip.AddrPort) *Tunnel {
	_, out := p.Tunnels()
	if len(to) > 0 {
		var fit []*Tunnel
		for _, t := range out {
			if e := t.End(); t != not && t.fails.Load() == 0 && (e == nil || e.Address(to).IsValid()) {
				fit = append(fit, t)
			}
		}
		if len(fit) > 0 {
			out = fit
		}
	}
	var best []*Tunnel
	for _, t := range out {
		if t != not && t.fails.Load() == 0 {
			best = append(best, t)
		}
	}
	if len(best) == 0 {
		best = out
	}
	if len(best) == 0 {
		return nil
	}
	return best[rand.IntN(len(best))]
}

func (p *Pool) run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	nextCover := time.Now().Add(5 * time.Second)
	for {
		p.maintain(ctx)
		if now := time.Now(); now.After(nextCover) {
			mean := 20.0
			if p.m.o.Cover {
				mean = 5
			}
			// Exponential gaps: an observer cannot tell a test from a click.
			nextCover = now.Add(time.Duration(min(rand.ExpFloat64()*mean, mean*4) * float64(time.Second)))
			p.test()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-p.wake:
		}
	}
}

func (p *Pool) maintain(ctx context.Context) {
	now := time.Now()
	p.mu.Lock()
	old := append(append([]*Tunnel(nil), p.in...), p.out...)
	p.in, p.out = alive(p.in), alive(p.out)
	if len(p.in)+len(p.out) != len(old) {
		p.signal()
		for _, t := range old {
			if !t.Alive() && now.Before(t.Expires) {
				p.m.tearDown(t)
			}
		}
	}
	for d, l := range [][]*Tunnel{p.in, p.out} {
		healthy := 0
		for _, t := range l {
			// Replace before the end: new tunnels overlap with the old ones.
			if t.Expires.Sub(now) > p.m.o.Life/4 && t.fails.Load() < 2 {
				healthy++
			}
		}
		for i := healthy + p.building[d]; i < p.Count && now.After(p.retry[d]); i++ {
			p.building[d]++
			p.started[d] = now
			go p.build(ctx, d)
		}
		// A build that hits a relay that just died takes seconds to fail. Do not
		// wait for it when we have nothing left: try another route next to it.
		if healthy == 0 && p.building[d] > 0 && p.building[d] < p.Count+4 && now.Sub(p.started[d]) > 700*time.Millisecond {
			p.building[d]++
			p.started[d] = now
			go p.build(ctx, d)
		}
	}
	p.mu.Unlock()
	p.announce()
}

func (p *Pool) signal() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// announce tells the owner about new entrances.
func (p *Pool) announce() {
	if p.OnLeases == nil {
		return
	}
	l := p.Leases()
	k := string(wire.EncodeLeases(l))
	p.mu.Lock()
	same := k == p.announced
	p.announced = k
	p.mu.Unlock()
	if !same && len(l) > 0 {
		p.OnLeases(l)
	}
}

func (p *Pool) build(ctx context.Context, d int) {
	inbound := d == 0
	hops := p.OutHops
	if inbound {
		hops = p.InHops
	}
	// Different lifetimes, so an observer does not see everything change at once.
	life := p.m.o.Life - time.Duration(rand.Int64N(int64(p.m.o.Life/6)+1))
	path, err := p.m.choosePath(inbound, hops)
	var t *Tunnel
	for err == nil && t == nil {
		if t, err = p.m.Build(ctx, p, inbound, path, life); errors.Is(err, errPrice) {
			err = nil // every relay asks a price at most once, or a higher one
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.building[d]--
	p.lastErr = err
	if err != nil {
		p.m.Failed.Add(1)
		p.backoff[d] = min(max(p.backoff[d]*2, 300*time.Millisecond), 15*time.Second)
		var few *TooFewError
		if errors.Is(err, ErrNoRouters) || errors.As(err, &few) { // nobody was bothered: just look again soon
			p.backoff[d] = time.Second
		}
		p.retry[d] = time.Now().Add(p.backoff[d]/2 + rand.N(p.backoff[d]))
		if few != nil { // the node reports this itself, once
			return
		}
		p.m.o.Log.Debug("tunnel", "%s: %v", p.Name, err)
		return
	}
	p.m.Built.Add(1)
	p.backoff[d] = 0
	if inbound {
		p.in = append(p.in, t)
	} else {
		p.out = append(p.out, t)
	}
	p.signal()
	p.Wake()
}

func (p *Pool) packet(b []byte) {
	var t *loopTest
	if b[0] == PacketData {
		id := loopKey{binary.BigEndian.Uint64(b[1:]), binary.BigEndian.Uint64(b[9:])}
		p.mu.Lock()
		if t = p.tests[id]; t != nil {
			if !bytes.Equal(t.body, b[17:]) {
				p.mu.Unlock()
				return
			}
			delete(p.tests, id)
		}
		p.mu.Unlock()
	}
	if t == nil {
		p.OnPacket(b)
		return
	}
	d := time.Since(t.at)
	if t.done == nil {
		p.m.Health.add(time.Now(), true)
	}
	for _, x := range []*Tunnel{t.in, t.out} {
		if x != nil {
			x.fails.Store(0)
			x.rtt.Store(int64(d))
			for _, h := range x.Hops {
				p.m.o.DB.Rep(h.Info.Hash()).Observe(true, 0.1)
			}
		}
	}
	if t.done != nil {
		t.done <- d
	}
}

func (p *Pool) loop(in, out *Tunnel, via int, done chan time.Duration) {
	id := loopKey{in.loopID ^ out.loopID, out.loops.Add(1)}
	b := cryptox.Random(PacketSize)
	b[0] = PacketData
	binary.BigEndian.PutUint64(b[1:], id.sid)
	binary.BigEndian.PutUint64(b[9:], id.n)
	p.mu.Lock()
	p.tests[id] = &loopTest{in: in, out: out, at: time.Now(), body: b[17:], done: done}
	p.mu.Unlock()
	l := in.Lease()
	out.sendVia(via, l.Gateway, l.Addr, l.Tunnel, b)
}

// test sends a packet to ourselves through the pair that waited longest.
func (p *Pool) test() {
	now := time.Now()
	p.mu.Lock()
	for id, t := range p.tests { // which tests never came back?
		if now.Sub(t.at) > testTimeout {
			delete(p.tests, id)
			if t.done != nil {
				continue // a trace, not a health check
			}
			if t.in.Alive() && t.out.Alive() { // not when one just reached its normal end
				p.m.Health.add(now, false)
			}
			for _, x := range []*Tunnel{t.in, t.out} {
				if x.fails.Add(1) >= 2 {
					x.Kill()
					for _, h := range x.Hops {
						p.m.o.DB.Rep(h.Info.Hash()).Observe(false, 0.5/float64(len(x.Hops)))
					}
				}
			}
		}
	}
	oldest := func(l []*Tunnel) (o *Tunnel) {
		for _, t := range alive(l) {
			if o == nil || t.lastTest.Before(o.lastTest) {
				o = t
			}
		}
		return
	}
	in, out := oldest(p.in), oldest(p.out)
	if in != nil && out != nil {
		in.lastTest, out.lastTest = now, now
	}
	p.mu.Unlock()
	if in != nil && out != nil {
		p.loop(in, out, len(out.Hops), nil)
	}
}

// Suspect is for a session that hears nothing back. That can be our tunnel, but
// also the other side, and the other side can do it on purpose. So we do not
// believe it: we test the tunnel ourselves. Otherwise a few silent visitors could
// break all tunnels of a service, again and again.
func (t *Tunnel) Suspect() {
	now, p := time.Now(), t.pool
	if last := t.checked.Load(); p == nil || !t.Alive() || now.UnixNano()-last < int64(3*time.Second) || !t.checked.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	go func() {
		var backs []*Tunnel // the way back, healthy ones first
		in, _ := p.Tunnels()
		for _, x := range in {
			if x.fails.Load() == 0 {
				backs = append(backs, x)
			}
		}
		if len(backs) == 0 {
			backs = in
		}
		if len(backs) == 0 {
			return
		}
		done := make(chan time.Duration, 2)
		for i := range 2 { // over two ways when we have them: one can be the broken part
			p.loop(backs[i%len(backs)], t, len(t.Hops), done)
		}
		select {
		case <-done: // it works, so the silence is on the other side
		case <-time.After(max(1500*time.Millisecond, min(4*t.RTT(), 4*time.Second))):
			if t.fails.Add(2); len(backs) > 1 {
				t.Kill()
				p.Wake()
			}
		}
	}()
}

type TraceHop struct {
	Router ident.Hash
	Range  string
	Score  float64
	RTT    []time.Duration // -1 means no answer; zero is an answer within one tick of the clock, half a millisecond on Windows
}

// Trace builds a fresh outbound tunnel and measures every hop. The tunnel is
// thrown away afterwards, so the measurement tells nothing about real traffic.
func (p *Pool) Trace(ctx context.Context, probes int) ([]TraceHop, error) {
	in, _ := p.Tunnels()
	if len(in) == 0 {
		return nil, errors.New("no inbound tunnel")
	}
	path, err := p.m.choosePath(false, p.OutHops)
	if err != nil {
		return nil, err
	}
	t, err := p.m.Build(ctx, nil, false, path, 2*time.Minute)
	if err != nil {
		return nil, err
	}
	defer p.m.tearDown(t)
	var out []TraceHop
	for i, h := range t.Hops {
		r := TraceHop{Router: h.Info.Hash(), Range: p.m.o.DB.Range(h.Info), Score: p.m.o.DB.Rep(h.Info.Hash()).Score()}
		for range probes {
			done := make(chan time.Duration, 1)
			p.loop(in[len(in)-1], t, i+1, done)
			select {
			case d := <-done:
				r.RTT = append(r.RTT, d)
			case <-time.After(3 * time.Second):
				r.RTT = append(r.RTT, -1)
			case <-ctx.Done():
				return out, ctx.Err()
			}
		}
		out = append(out, r)
	}
	return out, nil
}
