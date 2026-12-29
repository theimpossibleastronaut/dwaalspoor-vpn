// Package session gives two destinations an end-to-end encrypted channel.
//
// The handshake is hybrid post-quantum with forward secrecy:
//
//	initiator -> responder   ephemeral KEM key, KEM to the static key of the responder,
//	                         encrypted: own identity and signature
//	responder -> initiator   KEM to the ephemeral key
//
// Session keys need both KEM results. Recording traffic today and stealing the
// identity keys (or building a quantum computer) later does not open it.
// The identity of the initiator is only visible to the responder.
package session

import (
	"cmp"
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/limit"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/tunnel"
	"dwaalspoor-vpn/internal/wire"
)

const (
	KindIP     = 1 // IP packet between two .dwaalspoor addresses
	KindExit   = 2 // IP packet to or from the clearnet, through an exit
	kindPing   = 3
	kindPong   = 4
	kindLeases = 5
	kindClose  = 6

	MTU = 1280

	msgInit = 1
	msgResp = 2

	dataHeader = 17
	plainSize  = tunnel.PacketSize - dataHeader - cryptox.TagSize // kind + length + MTU

	PowBits     = 15 // about 5 ms for the caller, a microsecond for us
	maxPow      = 22 // under attack: less than a second
	maxSessions = 8192
	bucketSize  = 300
	rekeyAfter  = 45 * time.Minute
	idleTimeout = 10 * time.Minute
)

var _ [plainSize - 3 - MTU]struct{} // an IP packet must fit exactly

var ErrTimeout = errors.New("destination does not answer")

// Resolver finds a lease set. fresh skips caches, because the old answer failed.
type Resolver func(ctx context.Context, h ident.Hash, fresh bool) (*wire.LeaseSet, error)

// Endpoint is one local destination with its sessions.
type Endpoint struct {
	Keys    *ident.Keys
	Pool    *tunnel.Pool
	Log     *logx.Logger
	Resolve Resolver
	OnIP    func(s *Session, kind byte, pkt []byte)
	Ping    func() bool                // answer pings?
	Accept  func(h ident.Hash) bool    // may this destination open a session?
	OnLease func(ls *wire.LeaseSet)    // publish
	OnOther func(typ byte, msg []byte) // messages that are not ours (DHT answers)
	OnFail  func(h ident.Hash)         // a handshake got no answer
	OnLeft  func(h ident.Hash)         // the other side said goodbye
	Gone    func(h ident.Hash) bool    // is this router known to be away?

	mu     sync.Mutex
	bySID  map[uint64]*Session
	peers  map[ident.Hash]*Session
	open   map[ident.Hash]*opening
	seen   map[[32]byte]*answered   // by the part of a message that the work is for
	left   map[ident.Hash]time.Time // goodbyes of the last minute
	asm    Assembler
	accept *limit.Bucket // new sessions
	cheap  *limit.Bucket // and those with less work than we want to see now
	need   int           // that work in bits, normally PowBits
	busy   int           // handshakes that we refused since the last tick
	calm   int           // seconds without that
	pubAt  time.Time

	ctx     context.Context
	Refused atomic.Uint64
	closed  atomic.Bool
}

type opening struct {
	queue   []queued
	done    chan struct{}
	err     error
	resp    chan []byte
	sid     uint64
	started time.Time
}
type queued struct {
	kind byte
	data []byte
}

// answered is one header of a handshake that we saw.
type answered struct {
	at   time.Time
	open sync.Once
	ss1  []byte // what opens the part behind the header
	used bool   // the real one came
	resp []byte
	to   *Session
}

type Session struct {
	ep         *Endpoint
	Remote     ident.Hash
	Addr       netip.Addr
	Initiator  bool
	recvSID    uint64
	sendSID    uint64
	send, recv cipher.AEAD
	ctr        atomic.Uint64
	created    time.Time
	lastSend   atomic.Int64
	lastRecv   atomic.Int64
	lastData   atomic.Int64
	waiting    atomic.Int64 // first unanswered packet since the last answer
	rounds     atomic.Int32 // how often we went through the whole recovery
	stage      atomic.Int32 // how far the recovery below has come
	Up, Down   atomic.Uint64
	Tag        atomic.Value // used by the exit for its address mapping

	mu     sync.Mutex
	leases []wire.Lease
	out    *tunnel.Tunnel
	lease  wire.Lease
	since  time.Time
	win    window
	pings  map[uint64]chan time.Duration
	sentAt map[uint64]time.Time
	trials map[uint64]route
	fresh  time.Time   // last lease refresh
	held   []queued    // sent during silence, repeated when the path works again
	heard  atomic.Bool // did anything arrive in this session?
}

// route is a way to the other side: one of our tunnels and one of its entrances.
type route struct {
	out   *tunnel.Tunnel
	lease wire.Lease
}

func (ep *Endpoint) init() {
	ep.bySID, ep.peers = map[uint64]*Session{}, map[ident.Hash]*Session{}
	ep.open, ep.seen = map[ident.Hash]*opening{}, map[[32]byte]*answered{}
	ep.accept, ep.cheap, ep.need = limit.NewBucket(60, 200), limit.NewBucket(3, 20), PowBits
}

// Run starts the housekeeping. OnPacket and OnLeases must be wired to the pool.
func (ep *Endpoint) Run(ctx context.Context) {
	ep.mu.Lock()
	if ep.bySID == nil {
		ep.init()
	}
	ep.ctx = ctx
	ep.mu.Unlock()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				ep.tick()
			}
		}
	}()
}

func (ep *Endpoint) Sessions() []*Session {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	out := make([]*Session, 0, len(ep.peers))
	for _, s := range ep.peers {
		out = append(out, s)
	}
	return out
}

// OnPacket receives every packet from our inbound tunnels.
func (ep *Endpoint) OnPacket(b []byte) {
	if len(b) != tunnel.PacketSize {
		return
	}
	switch b[0] {
	case packetData:
		ep.mu.Lock()
		s := ep.bySID[binary.BigEndian.Uint64(b[1:])]
		ep.mu.Unlock()
		if s != nil {
			s.receive(b)
		}
	case packetFragment:
		if m := ep.asm.Add(b); len(m) > 0 {
			switch m[0] {
			case msgInit:
				if ep.OnIP != nil && !ep.closed.Load() {
					go func() {
						defer ep.Log.Survive("session")
						ep.handleInit(m)
					}()
				}
			case msgResp:
				ep.handleResp(m)
			default:
				if ep.OnOther != nil {
					ep.OnOther(m[0], m[1:])
				}
			}
		}
	}
}

// OnLeases is called when our inbound tunnels changed.
func (ep *Endpoint) OnLeases(l []wire.Lease) {
	b := wire.EncodeLeases(l)
	for _, s := range ep.Sessions() {
		if time.Since(time.Unix(0, s.lastData.Load())) < 3*time.Minute {
			s.write(kindLeases, b)
			time.AfterFunc(1500*time.Millisecond, func() { s.write(kindLeases, b) }) // one may get lost
		}
	}
	ep.Publish(l)
}

// PublishAfter makes sure that the next lease set is newer than t. The network
// keeps the newest one, by the second. After a quick restart the new entrances
// would otherwise look as old as the ones from before, and nobody would see them.
func (ep *Endpoint) PublishAfter(t time.Time) {
	ep.mu.Lock()
	if t.After(ep.pubAt) {
		ep.pubAt = t
	}
	ep.mu.Unlock()
}

// Publish signs a new lease set and hands it to the owner for the DHT.
func (ep *Endpoint) Publish(l []wire.Lease) {
	if ep.OnLease == nil || len(l) == 0 {
		return
	}
	now := time.Now().Truncate(time.Second)
	ep.mu.Lock()
	if !now.After(ep.pubAt) {
		now = ep.pubAt.Add(time.Second)
	}
	ep.pubAt = now
	need := max(ep.need, PowBits)
	ep.mu.Unlock()
	ls := &wire.LeaseSet{SigPub: ep.Keys.Sig.Public(), KEMPub: ep.Keys.KEM.Public(), Published: now, PowBits: uint8(need), Leases: l}
	ls.Sign(ep.Keys)
	ep.OnLease(ls)
}

// Send delivers data to a destination, opening a session when needed. It never
// blocks: like IP itself, it may drop, and the layers above recover.
func (ep *Endpoint) Send(to ident.Hash, kind byte, data []byte) error {
	if len(data) > MTU {
		return errors.New("session: packet too large")
	}
	ep.mu.Lock()
	s := ep.peers[to]
	if s == nil {
		o := ep.dial(to)
		if len(o.queue) < 128 {
			o.queue = append(o.queue, queued{kind, append([]byte(nil), data...)})
		}
		ep.mu.Unlock()
		return nil
	}
	ep.mu.Unlock()
	return s.Send(kind, data)
}

// dial starts or joins a handshake. ep.mu is held.
func (ep *Endpoint) dial(to ident.Hash) *opening {
	o := ep.open[to]
	if o == nil {
		o = &opening{done: make(chan struct{}), resp: make(chan []byte, 4), started: time.Now()}
		ep.open[to] = o
		go ep.handshake(to, o)
	}
	return o
}

// Session waits for a working session.
func (ep *Endpoint) Session(ctx context.Context, to ident.Hash) (*Session, error) {
	ep.mu.Lock()
	if s := ep.peers[to]; s != nil {
		ep.mu.Unlock()
		return s, nil
	}
	o := ep.dial(to)
	ep.mu.Unlock()
	select {
	case <-o.done:
	case <-ctx.Done():
		return nil, errors.Join(ErrTimeout, ctx.Err())
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if s := ep.peers[to]; s != nil {
		return s, nil
	}
	return nil, o.err
}

func puzzle(to ident.Hash, header []byte) []byte {
	return append(append([]byte("dwaalspoor handshake "), to[:]...), header...)
}

func (ep *Endpoint) handshake(to ident.Hash, o *opening) {
	ctx, cancel := context.WithTimeout(ep.ctx, 40*time.Second)
	defer cancel()
	s, err := ep.connect(ctx, to, o)
	ep.mu.Lock()
	o.err = err
	delete(ep.open, to)
	q := o.queue
	if err == nil {
		ep.install(s)
	}
	ep.mu.Unlock()
	close(o.done)
	if err != nil {
		ep.Log.Info("session", "no session with %s: %v", to.Short(), err)
		if ep.OnFail != nil {
			ep.OnFail(to)
		}
		return
	}
	// The other side may hold packets for us until it knows that we are here.
	s.write(kindPing, append(binary.BigEndian.AppendUint64(nil, rand.Uint64()), 1))
	for _, x := range q {
		s.Send(x.kind, x.data)
	}
}

// install adds a session, and makes it the current one for its destination. But
// when they called us, it first has to prove itself: a recording of an old handshake
// looks the same as a new one, and nobody is at the other end of it. See receive.
// ep.mu is held.
func (ep *Endpoint) install(s *Session) {
	if ep.bySID[s.recvSID] = s; s.Initiator {
		ep.current(s)
	}
}

// current makes s the session that we send in. ep.mu is held.
func (ep *Endpoint) current(s *Session) {
	old := ep.peers[s.Remote]
	ep.peers[s.Remote] = s
	if old == nil || old == s {
		return
	}
	old.mu.Lock()
	held := old.held
	old.held = nil
	old.mu.Unlock()
	s.mu.Lock()
	s.held = append(held, s.held...) // goes out when the other side uses this session
	s.mu.Unlock()
}

func (ep *Endpoint) connect(ctx context.Context, to ident.Hash, o *opening) (*Session, error) {
	if err := ep.Pool.Ready(ctx); err != nil {
		return nil, err
	}
	ep.mu.Lock()
	restarted := time.Since(ep.left[to]) < time.Minute
	ep.mu.Unlock()
	ls, err := ep.Resolve(ctx, to, restarted)
	if err != nil {
		return nil, err
	}
	if ls.Hash() != to {
		return nil, errors.New("wrong destination")
	}
	eph := cryptox.GenerateKEM()
	ct, ss1, err := cryptox.Encapsulate(ls.KEMPub)
	if err != nil {
		return nil, err
	}
	sid := cryptox.RandomUint64()
	hdr := (&wire.Writer{}).U32(uint32(time.Now().Unix() / bucketSize)).U64(sid).Raw(eph.Public()).Raw(ct).B
	id := (&wire.Writer{}).Raw(ep.Keys.Sig.Public()).Raw(ep.Keys.KEM.Public()).Bytes(wire.EncodeLeases(ep.Pool.Leases())).B
	th := sha256.Sum256(append(append(append([]byte{}, hdr...), to[:]...), id...))
	id = append(id, ep.Keys.Sig.Sign("session-init", th[:])...)
	var zero [12]byte
	box := cryptox.NewAEAD(cryptox.Derive(ss1, "session-init", to[:], 32)).Seal(nil, zero[:], id, hdr)
	var frags [][]byte
	var sent [][32]byte // the answer can still be to an earlier one
	bits := 0
	work := func(want int) error { // the message, with at least this much work in it
		if want = min(want, 24); want <= bits {
			return nil
		}
		nonce, err := cryptox.Hashcash(ctx, puzzle(to, hdr), want)
		if err != nil {
			return err
		}
		msg := (&wire.Writer{}).U8(msgInit).U64(nonce).Raw(hdr).Raw(box).B
		bits, sent = want, append(sent, sha256.Sum256(msg))
		frags, err = Fragments(msg)
		return err
	}
	if err := work(max(int(ls.PowBits), 1)); err != nil {
		return nil, err
	}

	ep.mu.Lock()
	o.sid = sid
	ep.mu.Unlock()
	var last *tunnel.Tunnel
	var door wire.Lease
	tries := 5
	if restarted { // many short attempts: the new entrances can be there any moment
		tries = 12
	}
	for try := range tries {
		if restarted && try > 0 || try%2 == 1 { // maybe the entrances moved
			if l, err := ep.Resolve(ctx, to, true); err == nil {
				ls = l
			}
		}
		// No answer can also mean that many others knock on this door at the same
		// time. Then the ones with the most work go first.
		want := int(ls.PowBits)
		if try > 1 && !restarted {
			want = max(want, min(PowBits+2*try-2, 20))
		}
		if err := work(want); err != nil {
			return nil, err
		}
		// The second attempt uses two different paths at once.
		for range min(try+1, 2) {
			l, ok := ep.pickLease(ls.Leases, door)
			out := ep.Pool.Outbound(last, l.Addr)
			if out == nil || !ok {
				continue
			}
			last, door = out, l
			for _, f := range frags {
				out.Send(l.Gateway, l.Addr, l.Tunnel, f)
			}
		}
		wait := time.After(time.Duration(3+2*try) * time.Second)
		if restarted {
			wait = time.After(1500 * time.Millisecond)
		}
	waiting:
		for {
			select {
			case <-ctx.Done():
				return nil, ErrTimeout
			case <-wait:
				break waiting
			case b := <-o.resp:
				for _, h := range sent {
					if s, err := ep.finish(b, to, sid, ss1, eph, h, ls.Leases); err == nil {
						return s, nil
					}
				}
			}
		}
	}
	return nil, ErrTimeout
}

func (ep *Endpoint) handleResp(m []byte) {
	if len(m) < 17 {
		return
	}
	sid := binary.BigEndian.Uint64(m[1:])
	ep.mu.Lock()
	defer ep.mu.Unlock()
	for _, o := range ep.open {
		if o.sid == sid && sid != 0 {
			select {
			case o.resp <- m:
			default:
			}
		}
	}
}

func (ep *Endpoint) finish(b []byte, to ident.Hash, sid uint64, ss1 []byte, eph *cryptox.KEMPrivate, initHash [32]byte, leases []wire.Lease) (*Session, error) {
	r := &wire.Reader{B: b[1:]}
	if r.U64() != sid {
		return nil, wire.ErrFormat
	}
	remote, ct := r.U64(), r.Raw(cryptox.KEMCipherSize)
	if r.Err != nil {
		return nil, r.Err
	}
	ss2, err := eph.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	k := deriveSession(ss1, ss2, initHash, b[1:17+cryptox.KEMCipherSize])
	var zero [12]byte
	plain, err := cryptox.NewAEAD(k.confirm).Open(nil, zero[:], r.B, nil)
	if err != nil {
		return nil, cryptox.ErrDecrypt
	}
	if l, err := wire.DecodeLeases(plain); err == nil && len(l) > 0 {
		leases = l
	}
	return ep.newSession(to, true, sid, remote, k.i2r, k.r2i, leases), nil
}

type sessionKeys struct{ i2r, r2i, confirm []byte }

func deriveSession(ss1, ss2 []byte, initHash [32]byte, resp []byte) sessionKeys {
	th := sha256.Sum256(append(initHash[:], resp...))
	b := cryptox.Derive(append(append([]byte{}, ss1...), ss2...), "session-keys", th[:], 96)
	return sessionKeys{b[:32], b[32:64], b[64:]}
}

func (ep *Endpoint) newSession(remote ident.Hash, initiator bool, recvSID, sendSID uint64, send, recv []byte, leases []wire.Lease) *Session {
	s := &Session{ep: ep, Remote: remote, Addr: ident.Addr(remote), Initiator: initiator, recvSID: recvSID, sendSID: sendSID,
		send: cryptox.NewAEAD(send), recv: cryptox.NewAEAD(recv), created: time.Now(), leases: leases,
		pings: map[uint64]chan time.Duration{}, sentAt: map[uint64]time.Time{}}
	now := time.Now().UnixNano()
	s.lastRecv.Store(now)
	s.lastSend.Store(now)
	s.lastData.Store(now)
	return s
}

// handleInit is the responder side. Cheap checks come first.
func (ep *Endpoint) handleInit(m []byte) {
	const hl = 4 + 8 + cryptox.KEMPublicSize + cryptox.KEMCipherSize
	if len(m) < 9+hl+cryptox.TagSize {
		return
	}
	nonce, hdr, box := binary.BigEndian.Uint64(m[1:]), m[9:9+hl], m[9+hl:]
	now := time.Now()
	if d := int64(binary.BigEndian.Uint32(hdr)) - now.Unix()/bucketSize; d < -1 || d > 1 {
		return
	}
	bits := cryptox.Work(puzzle(ep.Keys.Hash, hdr), nonce)
	if bits < PowBits {
		ep.Refused.Add(1)
		return
	}
	// The work is for the header only, and whoever passes the message on can put
	// something else behind it. So one solution buys the expensive part once, but it is
	// only used up by the message that opens: only the sender can make that one. He can
	// also solve the puzzle again for the same message. That is another handshake, paid
	// for with its own work, and does not get in the way of the real one.
	th, once := sha256.Sum256(m), sha256.Sum256(m[1:9+hl])
	ep.mu.Lock()
	a := ep.seen[once]
	if a != nil && a.used { // a retry: our answer got lost, send the same one again
		to, resp, at := a.to, a.resp, a.at
		ep.mu.Unlock()
		if to != nil && !to.heard.Load() && now.Sub(at) < 3*time.Minute {
			to.sendAgain(resp)
		}
		return
	}
	if a == nil {
		if ok := bits >= ep.need || ep.cheap.Allow(1); !ok || len(ep.seen) > 100000 || !ep.accept.Allow(1) {
			if ok { // those with little work are not a reason to ask for even more
				ep.busy++
			}
			ep.mu.Unlock()
			ep.Refused.Add(1)
			return
		}
		a = &answered{at: now}
		ep.seen[once] = a
	}
	ep.mu.Unlock()

	r := &wire.Reader{B: hdr[4:]}
	remoteSID, eph, ct := r.U64(), r.Raw(cryptox.KEMPublicSize), r.Raw(cryptox.KEMCipherSize)
	a.open.Do(func() { a.ss1, _ = ep.Keys.KEM.Decapsulate(ct) })
	ss1 := a.ss1
	if ss1 == nil {
		return
	}
	var zero [12]byte
	id, err := cryptox.NewAEAD(cryptox.Derive(ss1, "session-init", ep.Keys.Hash[:], 32)).Open(nil, zero[:], box, hdr)
	if err != nil {
		return
	}
	ep.mu.Lock()
	again := a.used // the same message came over two paths
	a.used = true
	ep.mu.Unlock()
	if again {
		return
	}
	r = &wire.Reader{B: id}
	sig, kem, lb := r.Raw(cryptox.SigPublicSize), r.Raw(cryptox.KEMPublicSize), r.Bytes(1024)
	body := id[:len(id)-len(r.B)]
	proof := r.Raw(cryptox.SigSize)
	leases, lerr := wire.DecodeLeases(lb)
	if r.Done() != nil || lerr != nil || len(leases) == 0 {
		return
	}
	remote := ident.DestHash(sig, kem)
	sh := sha256.Sum256(append(append(append([]byte{}, hdr...), ep.Keys.Hash[:]...), body...))
	if cryptox.Verify(sig, "session-init", sh[:], proof) != nil {
		return
	}
	if ep.Accept != nil && !ep.Accept(remote) {
		ep.Refused.Add(1)
		return
	}
	ct2, ss2, err := cryptox.Encapsulate(eph)
	if err != nil {
		return
	}
	sid := cryptox.RandomUint64()
	w := (&wire.Writer{}).U8(msgResp).U64(remoteSID).U64(sid).Raw(ct2)
	k := deriveSession(ss1, ss2, th, w.B[1:])
	w.Raw(cryptox.NewAEAD(k.confirm).Seal(nil, zero[:], wire.EncodeLeases(ep.Pool.Leases()), nil))
	s := ep.newSession(remote, false, sid, remoteSID, k.r2i, k.i2r, leases)
	ep.mu.Lock()
	a.resp, a.to = w.B, s
	ep.install(s)
	ep.mu.Unlock()
	s.sendMessage(w.B)
}

func (ep *Endpoint) pickLease(ls []wire.Lease, not wire.Lease) (wire.Lease, bool) {
	ok := ep.usable(ls)
	if len(ok) == 0 {
		return wire.Lease{}, false
	}
	i := rand.IntN(len(ok))
	if len(ok) > 1 && ok[i].Tunnel == not.Tunnel {
		i = (i + 1) % len(ok)
	}
	return ok[i], true
}

// usable lists the entrances that are still open. Those behind a router that we
// know to be away only count when there is nothing else.
func (ep *Endpoint) usable(ls []wire.Lease) []wire.Lease {
	now := time.Now().Add(4 * time.Second)
	var ok, gone []wire.Lease
	for _, l := range ls {
		if !l.Expires.After(now) {
			continue
		} else if ep.Gone != nil && ep.Gone(l.Gateway) {
			gone = append(gone, l)
		} else {
			ok = append(ok, l)
		}
	}
	if len(ok) == 0 {
		return gone
	}
	return ok
}

// tryAll knocks on every entrance of the other side at once, over different
// tunnels of ours, and tells our own entrances with it. The first one that brings
// an answer becomes the route: see settle.
func (s *Session) tryAll() {
	mine := wire.EncodeLeases(s.ep.Pool.Leases())
	s.mu.Lock()
	ls, last := s.ep.usable(s.leases), s.out
	s.mu.Unlock()
	rand.Shuffle(len(ls), func(i, j int) { ls[i], ls[j] = ls[j], ls[i] })
	for _, l := range ls[:min(len(ls), 3)] { // the other side made this list: it must not make us send a lot
		out := s.ep.Pool.Outbound(last, l.Addr)
		if out == nil {
			return
		}
		last = out
		id := rand.Uint64()
		s.mu.Lock()
		if len(s.trials) > 32 {
			clear(s.trials)
		}
		if s.trials == nil {
			s.trials = map[uint64]route{}
		}
		s.trials[id] = route{out, l}
		s.mu.Unlock()
		s.writeVia(out, l, kindPing, append(binary.BigEndian.AppendUint64(nil, id), 1))
		s.writeVia(out, l, kindLeases, mine)
	}
}

// settle takes the route that a ping was sent over, now that it brought a pong.
func (s *Session) settle(id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.trials[id]; ok {
		if r.out.Alive() {
			s.out, s.lease, s.since = r.out, r.lease, time.Now()
		}
		clear(s.trials)
	}
}

// path returns the current route. It stays the same for a while, so packets
// arrive in order, and moves on when it is old, dead or silent.
func (s *Session) path() (*tunnel.Tunnel, wire.Lease, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.out == nil || !s.out.Alive() || now.Sub(s.since) > 90*time.Second || s.lease.Expires.Before(now.Add(4*time.Second)) {
		return s.move(now)
	}
	return s.out, s.lease, true
}

func (s *Session) move(now time.Time) (*tunnel.Tunnel, wire.Lease, bool) {
	l, ok := s.ep.pickLease(s.leases, s.lease)
	out := s.ep.Pool.Outbound(s.out, l.Addr)
	if out == nil || !ok {
		return nil, l, false
	}
	s.out, s.lease, s.since = out, l, now
	return out, l, true
}

// sendAgain takes another path: the one before can be broken without us knowing, and
// then the message would never arrive.
func (s *Session) sendAgain(m []byte) {
	s.mu.Lock()
	s.move(time.Now())
	s.mu.Unlock()
	s.sendMessage(m)
}

func (s *Session) sendMessage(m []byte) {
	frags, err := Fragments(m)
	if err != nil {
		return
	}
	for _, f := range frags {
		if out, l, ok := s.path(); ok {
			out.Send(l.Gateway, l.Addr, l.Tunnel, f)
		}
	}
}

func (s *Session) Send(kind byte, data []byte) error {
	now := time.Now().UnixNano()
	s.lastData.Store(now)
	s.waiting.CompareAndSwap(0, now)
	s.Up.Add(uint64(len(data)))
	if s.stage.Load() > 0 && (kind == KindIP || kind == KindExit) {
		// The path is probably dead. TCP now waits longer and longer between
		// attempts. Repeating its last attempt at the moment the path is back
		// saves many seconds.
		s.mu.Lock()
		if len(s.held) >= 24 {
			s.held = append(s.held[:0], s.held[1:]...)
		}
		s.held = append(s.held, queued{kind, append([]byte(nil), data...)})
		s.mu.Unlock()
	}
	return s.write(kind, data)
}

var bufs = sync.Pool{New: func() any { b := make([]byte, tunnel.PacketSize); return &b }}

func (s *Session) write(kind byte, data []byte) error {
	out, l, ok := s.path()
	if !ok {
		if s.Initiator {
			s.refresh()
		}
		return errors.New("no path")
	}
	return s.writeVia(out, l, kind, data)
}

func (s *Session) writeVia(out *tunnel.Tunnel, l wire.Lease, kind byte, data []byte) error {
	bp := bufs.Get().(*[]byte)
	defer bufs.Put(bp)
	b := *bp
	b[0] = packetData
	n := s.ctr.Add(1)
	binary.BigEndian.PutUint64(b[1:], s.sendSID)
	binary.BigEndian.PutUint64(b[9:], n)
	p := b[dataHeader : dataHeader+plainSize]
	p[0] = kind
	binary.BigEndian.PutUint16(p[1:], uint16(len(data)))
	clear(p[3+copy(p[3:], data):]) // constant size: the length stays hidden
	nonce := cryptox.CounterNonce(n)
	s.send.Seal(p[:0], nonce[:], p, b[:dataHeader])
	s.lastSend.Store(time.Now().UnixNano())
	return out.Send(l.Gateway, l.Addr, l.Tunnel, b)
}

func (s *Session) receive(b []byte) {
	n := binary.BigEndian.Uint64(b[9:])
	nonce := cryptox.CounterNonce(n)
	p, err := s.recv.Open(b[dataHeader:dataHeader], nonce[:], b[dataHeader:], b[:dataHeader])
	if err != nil {
		return
	}
	s.mu.Lock()
	ok := s.win.accept(n)
	s.mu.Unlock()
	l := int(binary.BigEndian.Uint16(p[1:]))
	if !ok || l > MTU {
		return
	}
	now := time.Now().UnixNano()
	s.lastRecv.Store(now)
	s.rounds.Store(0)
	if p[0] == kindPong && l == 9 {
		s.settle(binary.BigEndian.Uint64(p[3:]))
	}
	if s.stage.Load() == 0 {
		s.waiting.Store(0)
	} else if p[0] == kindPong {
		// Only an answer proves that our own packets arrive too. Hearing the other
		// side proves half: then what we repeat could still get lost, and TCP
		// would wait up to a minute before it tries again.
		s.waiting.Store(0)
		s.stage.Store(0)
		s.repeat("is back")
	}
	if !s.Initiator && s.heard.CompareAndSwap(false, true) { // the other side has this session now
		s.ep.mu.Lock()
		if cur := s.ep.peers[s.Remote]; s.ep.bySID[s.recvSID] == s && (cur == nil || cur.created.Before(s.created)) {
			s.ep.current(s)
		}
		s.ep.mu.Unlock()
		s.repeat("has a new session")
	}
	d := p[3 : 3+l]
	switch p[0] {
	case KindIP, KindExit:
		s.lastData.Store(now)
		s.Down.Add(uint64(l))
		s.ep.OnIP(s, p[0], d)
	case kindPing:
		if l == 9 && (d[8] == 1 || s.ep.Ping == nil || s.ep.Ping()) { // 1: keep-alive inside a session
			s.write(kindPong, append([]byte{}, d...))
		}
	case kindPong:
		if l == 9 {
			id := binary.BigEndian.Uint64(d)
			s.mu.Lock()
			ch, at := s.pings[id], s.sentAt[id]
			delete(s.pings, id)
			delete(s.sentAt, id)
			s.mu.Unlock()
			if ch != nil {
				ch <- time.Since(at)
			}
		}
	case kindLeases:
		if ls, err := wire.DecodeLeases(append([]byte{}, d...)); err == nil && len(ls) > 0 {
			s.setLeases(ls)
		}
	case kindClose:
		s.ep.goodbye(s)
	}
}

// goodbye: the other side stops. Most of the time that is a restart, and then
// new entrances appear within seconds. All sessions with it are over, also the
// ones it does not know as the current one.
func (ep *Endpoint) goodbye(s *Session) {
	ep.Log.Debug("session", "%s said goodbye", s.Remote.Short())
	if s.Initiator && ep.OnLeft != nil {
		ep.OnLeft(s.Remote)
	}
	now := time.Now()
	ep.mu.Lock()
	defer ep.mu.Unlock()
	cur := ep.peers[s.Remote]
	if cur == nil {
		cur = s
	}
	for id, x := range ep.bySID {
		if x.Remote == s.Remote {
			delete(ep.bySID, id)
		}
	}
	delete(ep.peers, s.Remote)
	if !cur.Initiator {
		return
	}
	if ep.left == nil {
		ep.left = map[ident.Hash]time.Time{}
	}
	for h, t := range ep.left {
		if now.Sub(t) > time.Minute {
			delete(ep.left, h)
		}
	}
	ep.left[s.Remote] = now
	// Is something waiting for an answer? Then call back without being asked. But
	// not when it says goodbye again and again: that is a game, not a restart.
	if now.Sub(cur.created) > 3*time.Second && now.Sub(time.Unix(0, cur.lastData.Load())) < 20*time.Second {
		o := ep.dial(s.Remote)
		cur.mu.Lock()
		o.queue, cur.held = append(o.queue, cur.held...), nil
		cur.mu.Unlock()
	}
}

// repeat sends what was sent during the silence once more.
func (s *Session) repeat(why string) {
	s.mu.Lock()
	held := s.held
	s.held = nil
	s.mu.Unlock()
	s.ep.Log.Debug("session", "%s %s, repeating %d packets", s.Remote.Short(), why, len(held))
	for _, q := range held {
		s.write(q.kind, q.data)
	}
}

// setLeases takes over new entrances. When the one we use is no longer among
// them, it is gone: move at once instead of waiting for silence.
func (s *Session) setLeases(l []wire.Lease) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leases = l
	for _, x := range l {
		if x.Tunnel == s.lease.Tunnel && x.Gateway == s.lease.Gateway {
			return
		}
	}
	s.move(time.Now())
}

func (ep *Endpoint) remove(s *Session) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	delete(ep.bySID, s.recvSID)
	if ep.peers[s.Remote] == s {
		delete(ep.peers, s.Remote)
	}
}

// PingOnce measures the round trip to the other side and back.
func (s *Session) PingOnce(ctx context.Context) (time.Duration, error) {
	id := rand.Uint64()
	ch := make(chan time.Duration, 1)
	s.mu.Lock()
	s.pings[id], s.sentAt[id] = ch, time.Now()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pings, id)
		delete(s.sentAt, id)
		s.mu.Unlock()
	}()
	s.Send(kindPing, append(binary.BigEndian.AppendUint64(nil, id), 0)) // an error means loss: wait for the timeout
	select {
	case d := <-ch:
		return d, nil
	case <-ctx.Done():
		return 0, ErrTimeout
	}
}

// refresh fetches the lease set again when all known entrances are gone, for
// example after a laptop woke up.
func (s *Session) refresh() {
	s.mu.Lock()
	if time.Since(s.fresh) < 2500*time.Millisecond {
		s.mu.Unlock()
		return
	}
	s.fresh = time.Now()
	s.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if ls, err := s.ep.Resolve(ctx, s.Remote, true); err == nil {
			s.setLeases(ls.Leases)
			if s.stage.Load() > 0 { // do not wait for the next step
				s.tryAll()
			}
		}
	}()
}

// tick is the error recovery. A session that hears nothing back first changes
// its path, then looks for new entrances, and finally starts over. TCP
// connections on top of it survive all three steps.
func (ep *Endpoint) tick() {
	now := time.Now()
	ep.mu.Lock()
	for k, a := range ep.seen {
		if d := now.Sub(a.at); d > 3*bucketSize*time.Second {
			delete(ep.seen, k)
		} else if d > 3*time.Minute { // only the fingerprint matters from here on
			a.resp, a.to = nil, nil
		}
	}
	republish := ep.price()
	ep.crowd()
	list := make([]*Session, 0, len(ep.bySID))
	for _, s := range ep.bySID {
		list = append(list, s)
	}
	ep.mu.Unlock()
	if republish {
		ep.Publish(ep.Pool.Leases())
	}
	for _, s := range list {
		ep.mu.Lock()
		current := ep.peers[s.Remote] == s
		ep.mu.Unlock()
		idle := now.Sub(time.Unix(0, s.lastData.Load()))
		// Whoever calls us says something within a second.
		quiet := !s.Initiator && !s.heard.Load() && now.Sub(s.created) > 45*time.Second
		if idle > idleTimeout || !current && idle > 2*time.Minute || quiet {
			ep.remove(s)
			continue
		}
		if !current {
			continue
		}
		if s.Initiator && now.Sub(s.created) > rekeyAfter {
			ep.reopen(s)
			continue
		}
		probe := append(binary.BigEndian.AppendUint64(nil, rand.Uint64()), 1)
		w := s.waiting.Load()
		if w == 0 {
			// Someone who only receives (a download) must notice silence too.
			if idle < 2*time.Minute && now.Sub(time.Unix(0, s.lastRecv.Load())) > 3*time.Second {
				s.waiting.Store(now.UnixNano())
				s.write(kindPing, probe)
			}
			continue
		}
		silent := now.Sub(time.Unix(0, w))
		stage := s.stage.Load()
		if s.Initiator && stage > 1 { // the other side may have new entrances any moment
			s.refresh()
		}
		if !s.Initiator && s.rounds.Load() > 2 {
			continue // until we hear something
		}
		if int(stage) >= len(recovery) || silent < recovery[stage]<<min(s.rounds.Load(), 4) {
			continue
		}
		s.stage.Add(1)
		s.mu.Lock()
		s.ep.Log.Debug("session", "%s silent for %.1fs, step %d, initiator %v, %d entrances", s.Remote.Short(), silent.Seconds(), stage, s.Initiator, len(s.leases))
		s.mu.Unlock()
		switch {
		case stage == 0:
			s.write(kindPing, probe)
		case int(stage) < len(recovery)-1:
			s.mu.Lock()
			if s.out != nil {
				s.out.Suspect()
			}
			s.move(now)
			s.mu.Unlock()
			// Did both sides lose all their entrances at the same moment? Then each
			// only knows dead ones. The one who called can look up the other, and
			// tells its own new entrances with it.
			// A visitor who called us and then stays silent gets less effort: he can
			// call again, and otherwise silence would be a way to make us work.
			if s.Initiator || stage != 2 && s.rounds.Load() == 0 {
				s.tryAll()
			} else {
				s.write(kindPing, probe)
			}
			if s.Initiator {
				s.refresh()
			}
		case s.Initiator:
			ep.reopen(s)
		default:
			// The other side called us and may not be findable: keep the session
			// and start over. It will call again when it can.
			s.stage.Store(1)
			s.rounds.Add(1) // and take twice as long every time
			s.waiting.Store(now.UnixNano())
		}
	}
}

// recovery holds the moments of silence at which we try something stronger:
// ask, take another path (three times), start over.
var recovery = []time.Duration{1500 * time.Millisecond, 3 * time.Second, 6 * time.Second, 10 * time.Second, 16 * time.Second}

// Need is the work that a new visitor has to do now, in bits.
func (ep *Endpoint) Need() int {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	return ep.need
}

// Limit sets how many new visitors a second we serve.
func (ep *Endpoint) Limit(rate, burst float64) { ep.accept.SetRate(rate, burst) }

// price adjusts how much work a new visitor has to do. Normally that is next to
// nothing. When more visitors come than we can serve, the ones that did more work
// go first, and it goes up until it fits. Somebody who really wants to visit pays
// that once, an attacker pays it for every attempt. ep.mu is held. It tells when
// the new number is worth telling everybody.
func (ep *Endpoint) price() bool {
	old := ep.need
	if ep.busy > 0 {
		ep.need, ep.calm = min(ep.need+1, maxPow), 0
	} else if ep.calm++; ep.calm >= 60 && ep.need > PowBits {
		ep.need, ep.calm = ep.need-1, 0
	}
	ep.busy = 0
	return ep.need != old && ep.OnLease != nil && ep.Pool != nil
}

// crowd removes the visitors that were quiet for the longest time when there are
// too many. ep.mu is held.
func (ep *Endpoint) crowd() {
	n := len(ep.bySID) - maxSessions
	if n <= 0 {
		return
	}
	var l []*Session
	for _, s := range ep.bySID {
		if !s.Initiator {
			l = append(l, s)
		}
	}
	real := func(s *Session) int { // first those that only knocked: filling the table with them must not push out a real one
		if s.heard.Load() {
			return 1
		}
		return 0
	}
	slices.SortFunc(l, func(a, b *Session) int {
		return cmp.Or(cmp.Compare(real(a), real(b)), cmp.Compare(a.lastRecv.Load(), b.lastRecv.Load()))
	})
	for _, s := range l[:min(n+maxSessions/8, len(l))] {
		delete(ep.bySID, s.recvSID)
		if ep.peers[s.Remote] == s {
			delete(ep.peers, s.Remote)
		}
	}
}

// reopen replaces a session with a fresh handshake. The old one can still
// receive until the new one is there.
func (ep *Endpoint) reopen(s *Session) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.peers[s.Remote] == s {
		s.waiting.Store(0)
		s.lastData.Store(time.Now().UnixNano())
		delete(ep.peers, s.Remote)
		o := ep.dial(s.Remote)
		s.mu.Lock()
		o.queue, s.held = append(s.held, o.queue...), nil
		s.mu.Unlock()
	}
}

// Close says goodbye, so the other side does not keep state.
func (ep *Endpoint) Close() {
	ep.closed.Store(true) // whoever calls back at once must get the next one, not us
	for _, s := range ep.Sessions() {
		s.write(kindClose, nil)
	}
}

// window is a sliding replay window of 2048 packets.
type window struct {
	top  uint64
	bits [32]uint64
}

func (w *window) accept(n uint64) bool {
	const size = 2048
	if n == 0 {
		return false
	}
	if n > w.top {
		if d := n - w.top; d >= size {
			clear(w.bits[:])
		} else {
			for i := w.top + 1; i <= n; i++ {
				w.bits[i%size/64] &^= 1 << (i % 64)
			}
		}
		w.top = n
	} else if w.top-n >= size {
		return false
	}
	i, m := n%size/64, uint64(1)<<(n%64)
	if w.bits[i]&m != 0 {
		return false
	}
	w.bits[i] |= m
	return true
}
