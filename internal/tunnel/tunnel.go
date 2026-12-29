// Package tunnel builds and relays onion tunnels.
//
// Like I2P, every tunnel goes one way. A message travels through an outbound
// tunnel of the sender to a gateway, and from there through an inbound tunnel
// of the receiver. Neither side ever learns where the other one is, and
// request and answer take different paths.
package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/limit"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/netdb"
	"dwaalspoor-vpn/internal/wire"
)

const (
	RPCBuild = 20

	// PacketSize is the constant payload of a cell. It fits one encrypted IP
	// packet of 1280 bytes, the minimum every IPv6 network must support.
	PacketSize = 1316

	offKind = 24
	offHash = 25
	offAddr = 57
	offTun  = 75
	offOut  = 79 // packet in an outbound cell
	offIn   = 24 // packet in an inbound cell
)

// SafeNodes is the smallest network we work in by ourselves: four other nodes.
// With fewer, a relay can guess who talks to whom by elimination, so "anonymous"
// would be a lie. The owner can accept that with network.min_nodes, for a first
// network at home. Then tunnels also become shorter when there are not enough
// nodes, or not enough different networks, for the wanted number of hops.
const SafeNodes = 4

// TooFewError means that the network is too small to hide in.
//
// Networks is set when there are enough nodes, but they are in too few different
// networks: somebody with one server can run a hundred nodes, and must not
// become every hop of a tunnel.
type TooFewError struct {
	Have, Need int
	Networks   bool
}

func (e *TooFewError) Error() string {
	if e.Networks {
		return fmt.Sprintf("the other nodes are in only %d different networks, %d are needed for this number of hops", e.Have, e.Need)
	}
	return fmt.Sprintf("only %d other nodes available, at least %d are needed", e.Have, e.Need)
}

// Enough is nil when the network is large enough to build tunnels.
func (m *Manager) Enough() error {
	n, nets := m.Available()
	if need := m.MinNodes(); n < need {
		return &TooFewError{n, need, false}
	}
	if !m.small() && !m.o.SameNetwork && nets < m.o.MaxHops {
		return &TooFewError{nets, m.o.MaxHops, true}
	}
	return nil
}

// SetMinNodes changes the smallest network we accept.
func (m *Manager) SetMinNodes(n int) { m.minNodes.Store(int32(n)) }

func (m *Manager) MinNodes() int {
	if n := int(m.minNodes.Load()); n > 0 {
		return n
	}
	return SafeNodes
}

// small tells whether the owner accepts less than a safe network.
func (m *Manager) small() bool { return m.MinNodes() < SafeNodes }

// Available counts the other nodes we could use, and the networks they are in.
func (m *Manager) Available() (nodes, networks int) {
	return m.o.DB.Available(func(h ident.Hash) bool { return m.o.Link.Peer(h) != nil })
}

// Census says more about them.
func (m *Manager) Census() netdb.Census {
	return m.o.DB.Census(func(h ident.Hash) bool { return m.o.Link.Peer(h) != nil })
}

// SearchTime is how long a new node may look for others before being alone
// counts as an error.
const SearchTime = 15 * time.Second

func (m *Manager) Searching() bool { return time.Since(m.started) < SearchTime }

var ErrNoRouters = errors.New("tunnel: not enough suitable relays known yet")

// Compile-time check that both layouts fit the cell.
var _ [link.BodySize - offOut - PacketSize]struct{}

func be64(b []byte) uint64 { return binary.BigEndian.Uint64(b) }

func isZero16(b []byte) bool { return be64(b)|be64(b[8:]) == 0 }

type Guard struct {
	Hash  ident.Hash
	Until time.Time
}

type Options struct {
	Keys         *ident.Keys
	Link         *link.Transport
	DB           *netdb.DB
	Log          *logx.Logger
	SameNetwork  bool    // allow relays from one network in the same tunnel
	MaxHops      int     // the longest tunnel we want to build
	Mbit         float64 // what we relay at most, to size the memory for replays
	RouterPacket func(packet []byte)
	SaveGuards   func([]Guard)
	Guards       []Guard
	Life         time.Duration
	Cover        bool
}

// part is our role in a tunnel of somebody else.
type part struct {
	prev          ident.Hash // only this neighbour may send us cells
	next          link.Target
	nextID        uint32
	key           *cryptox.LayerKey
	inbound, last bool
	expires       time.Time
	work          int           // what the owner paid for it, see price
	share         limit.Share   // of the bandwidth we give away
	dials         *limit.Bucket // links made for it, outbound only
}

// outKey finds a part by what the next relay knows of it.
type outKey struct {
	next ident.Hash
	id   uint32
}

type Hop struct {
	Info *wire.RouterInfo
	keys *hopKeys
}

// Tunnel is one of our own.
type Tunnel struct {
	m               *Manager
	In              bool
	Hops            []*Hop
	Created         time.Time
	Expires         time.Time
	recvID          uint32 // inbound: where the last relay sends to us
	sendID          uint32 // outbound: id at the first relay
	leaseID         uint32 // inbound: id at the gateway
	dead            atomic.Bool
	gone            atomic.Bool // the relays know that it is over
	fails           atomic.Int32
	rtt             atomic.Int64
	onPacket        func([]byte)
	pool            *Pool
	loopID          uint64 // for the packets that test it, see PacketData
	loops           atomic.Uint64
	checked         atomic.Int64
	lastTest        time.Time
	SentB, ReceiveB atomic.Uint64
}

func (t *Tunnel) Kill()              { t.dead.Store(true) }
func (t *Tunnel) Alive() bool        { return !t.dead.Load() && time.Now().Before(t.Expires) }
func (t *Tunnel) RTT() time.Duration { return time.Duration(t.rtt.Load()) }
func (t *Tunnel) FirstHop() (h ident.Hash) {
	if len(t.Hops) > 0 {
		h = t.Hops[0].Info.Hash()
	}
	return
}

// End is the last relay: the one that connects to others for us, or that others
// connect to. It is nil for a tunnel without hops.
func (t *Tunnel) End() *wire.RouterInfo {
	if len(t.Hops) == 0 {
		return nil
	}
	return t.Hops[len(t.Hops)-1].Info
}

// Lease describes the entrance of an inbound tunnel.
func (t *Tunnel) Lease() wire.Lease {
	l := wire.Lease{Gateway: t.m.o.Keys.Hash, Tunnel: t.leaseID, Expires: t.Expires}
	i := t.m.o.Link
	if n := len(t.Hops); n > 0 {
		g := t.Hops[n-1].Info
		l.Gateway = g.Hash()
		for _, a := range g.Addrs {
			if i.Valid(a) { // not for us, but for whoever sends to us
				l.Addr = a
				break
			}
		}
	} else {
		l.Addr = t.m.SelfAddr()
	}
	return l
}

type Manager struct {
	o        Options
	started  time.Time
	minNodes atomic.Int32
	mu       sync.RWMutex
	parts    map[uint32]*part
	byNext   map[outKey]uint32 // the same, by their next hop
	own      map[uint32]*Tunnel
	pend     map[ident.Hash][][]byte
	pools    []*Pool
	gmu      sync.Mutex
	guards   []Guard

	replay *limit.Replay
	builds *limit.Keyed[ident.Hash]
	asks   *limit.Keyed[ident.Hash]
	prices map[ident.Hash]price // what other relays want for a place
	dare   challenge

	relay    limit.Fair
	enabled  atomic.Bool
	maxParts atomic.Int64
	self     atomic.Pointer[netip.AddrPort]

	Relayed, OwnOut, OwnIn, Corrupt, Replayed, Throttled atomic.Uint64
	Built, Failed                                        atomic.Uint64
	Health                                               Health
}

func NewManager(o Options) *Manager {
	return &Manager{o: o, started: time.Now(), parts: map[uint32]*part{}, byNext: map[outKey]uint32{}, prices: map[ident.Hash]price{}, own: map[uint32]*Tunnel{}, pend: map[ident.Hash][][]byte{},
		guards: o.Guards, replay: limit.NewReplay(replayBits(o.Mbit), 12*time.Minute),
		builds: limit.NewKeyed[ident.Hash](4, 60, 20000), asks: limit.NewKeyed[ident.Hash](100, 400, 20000)}
}

// replayBits makes the filter large enough to remember all cells of a tunnel's
// life. A busier relay needs more: 16 MB up to 25 Mbit/s, 64 MB from 50 on. A very
// fast relay remembers less than a full life, but still minutes.
func replayBits(mbit float64) int {
	switch {
	case mbit <= 25:
		return 26
	case mbit <= 50:
		return 27
	}
	return 28
}

// SetParticipation applies the bandwidth we give away, without a restart.
func (m *Manager) SetParticipation(on bool, mbit float64, maxTunnels int) {
	m.enabled.Store(on)
	m.maxParts.Store(int64(maxTunnels))
	rate := mbit * 1e6 / 8
	if on && mbit > 0 {
		m.relay.SetRate(rate, max(rate/2, 40*link.FrameSize))
	} else {
		m.relay.SetRate(0, 1) // closed
	}
}
func (m *Manager) SetSelfAddr(a netip.AddrPort) { m.self.Store(&a) }
func (m *Manager) SelfAddr() netip.AddrPort {
	if a := m.self.Load(); a != nil {
		return *a
	}
	return netip.AddrPort{}
}

// addPart takes a role in the tunnel of somebody else. When it refuses because of
// the price, it returns what we want to see.
func (m *Manager) addPart(id uint32, e *part) (ok bool, want int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled.Load() || m.maxParts.Load() < 1 || id == 0 || m.parts[id] != nil || m.own[id] != nil {
		return false, 0
	}
	if want = m.priceNow(); e.work < want {
		return false, want
	}
	if int64(len(m.parts)) >= m.maxParts.Load() && !m.replaceCheapest(e.work) {
		return false, 0
	}
	m.parts[id] = e
	if e.nextID != 0 {
		m.byNext[outKey{e.next.Hash, e.nextID}] = id
	}
	return true, 0
}

// forget removes a part. m.mu is held.
func (m *Manager) forget(id uint32) {
	if e := m.parts[id]; e != nil {
		delete(m.parts, id)
		if k := (outKey{e.next.Hash, e.nextID}); m.byNext[k] == id {
			delete(m.byNext, k)
		}
	}
}

func (m *Manager) dropPart(id uint32) {
	m.mu.Lock()
	m.forget(id)
	m.mu.Unlock()
}
func (m *Manager) registerOwn(t *Tunnel) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.parts[t.recvID] != nil || m.own[t.recvID] != nil {
		return false
	}
	m.own[t.recvID] = t
	return true
}
func (m *Manager) unregister(t *Tunnel) {
	m.mu.Lock()
	if m.own[t.recvID] == t {
		delete(m.own, t.recvID)
	}
	m.mu.Unlock()
}

// Counts returns the number of tunnels we relay for others, and own ones.
func (m *Manager) Counts() (relayed, own int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.pools {
		in, out := p.Tunnels()
		own += len(in) + len(out)
	}
	return len(m.parts), own
}

// InUse lists the neighbours whose link must stay open.
func (m *Manager) InUse() map[ident.Hash]bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u := map[ident.Hash]bool{}
	for _, e := range m.parts {
		u[e.prev], u[e.next.Hash] = true, true
	}
	for _, p := range m.pools {
		in, out := p.Tunnels()
		for _, t := range append(in, out...) {
			u[t.FirstHop()] = true
		}
	}
	return u
}

// Sweep removes expired relay state. Called every few seconds.
func (m *Manager) Sweep() {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, e := range m.parts {
		if now.After(e.expires) {
			m.forget(id)
		}
	}
	for id, t := range m.own {
		if now.After(t.Expires.Add(10 * time.Second)) {
			delete(m.own, id)
		}
	}
	for h, p := range m.prices {
		if now.Sub(p.at) > priceAge {
			delete(m.prices, h)
		}
	}
}

// PeerDown reacts immediately when a neighbour disappears: tunnels over it are
// replaced now, not after a timeout.
func (m *Manager) PeerDown(h ident.Hash) {
	m.mu.RLock()
	pools := m.pools
	m.mu.RUnlock()
	for _, p := range pools {
		hit := false
		in, out := p.Tunnels()
		for _, t := range append(in, out...) {
			if t.FirstHop() == h {
				t.Kill()
				hit = true
			}
		}
		if hit {
			p.Wake()
		}
	}
}

// PeerLeft is for a neighbour that said goodbye: it stops, or it restarts and
// has forgotten all its tunnels. The owner of a tunnel through it would find out
// by testing, which takes ten to twenty seconds. We know it now, so we tell. The
// message goes from neighbour to neighbour, and says nothing that the owner's
// own test would not show: this tunnel is broken.
func (m *Manager) PeerLeft(h ident.Hash) {
	var tell []outKey
	m.mu.Lock()
	for id, e := range m.parts {
		switch h {
		case e.prev:
			tell = append(tell, outKey{e.next.Hash, e.nextID})
		case e.next.Hash:
			tell = append(tell, outKey{e.prev, id})
		default:
			continue
		}
		m.forget(id)
	}
	m.mu.Unlock()
	for _, x := range tell {
		m.sayBroken(x.next, x.id)
	}
}

func (m *Manager) sayBroken(to ident.Hash, id uint32) {
	if p := m.o.Link.Peer(to); p != nil {
		f := make([]byte, link.FrameSize)
		link.SetHeader(f, link.KindBroken, id)
		p.Send(f)
	}
}

// broken handles that message, which travels along the tunnel in both directions:
// to the owner when a relay disappears, and from the owner when he does not need
// the tunnel any more. Only a neighbour in the tunnel itself is believed, and
// that one could break it anyway.
func (m *Manager) broken(p *link.Peer, id uint32) {
	m.mu.Lock()
	if t := m.own[id]; t != nil && t.FirstHop() == p.Hash { // inbound
		m.mu.Unlock()
		m.lose(t)
		return
	}
	var tell outKey
	if e := m.parts[id]; e != nil && e.prev == p.Hash {
		tell = outKey{e.next.Hash, e.nextID}
		m.forget(id)
	} else if k, ok := m.byNext[outKey{p.Hash, id}]; ok {
		tell = outKey{m.parts[k].prev, k}
		m.forget(k)
	}
	pools := m.pools
	m.mu.Unlock()
	if tell.id != 0 {
		m.sayBroken(tell.next, tell.id)
		return
	}
	for _, q := range pools {
		_, out := q.Tunnels()
		for _, t := range out {
			if t.sendID == id && t.FirstHop() == p.Hash {
				t.gone.Store(true)
				t.Kill()
				q.Wake()
				return
			}
		}
	}
}

// tearDown gives the places in the relays back.
func (m *Manager) tearDown(t *Tunnel) {
	if len(t.Hops) == 0 || t.gone.Swap(true) {
		return
	}
	if t.In {
		m.sayBroken(t.FirstHop(), t.recvID)
	} else {
		m.sayBroken(t.FirstHop(), t.sendID)
	}
}

// lose drops one of our own tunnels and starts looking for a new one.
func (m *Manager) lose(t *Tunnel) {
	t.gone.Store(true)
	t.Kill()
	m.mu.RLock()
	pools := m.pools
	m.mu.RUnlock()
	for _, q := range pools {
		q.Wake()
	}
}

// Reset kills all own tunnels, after a change of network.
func (m *Manager) Reset() {
	m.mu.Lock()
	clear(m.parts)
	clear(m.byNext)
	pools := m.pools
	m.mu.Unlock()
	for _, p := range pools {
		in, out := p.Tunnels()
		for _, t := range append(in, out...) {
			t.Kill()
		}
		p.Wake()
	}
}

// Send pushes one packet of PacketSize bytes through an outbound tunnel. The
// far end delivers it to a gateway (tun != 0) or to a router (tun == 0).
func (t *Tunnel) Send(to ident.Hash, addr netip.AddrPort, tun uint32, packet []byte) error {
	return t.sendVia(len(t.Hops), to, addr, tun, packet)
}

// sendVia lets hop number n act as the end of the tunnel. Only trace uses n
// smaller than the length: every hop recognises a cell addressed to itself.
func (t *Tunnel) sendVia(n int, to ident.Hash, addr netip.AddrPort, tun uint32, packet []byte) error {
	if len(packet) != PacketSize {
		return errors.New("tunnel: wrong packet size")
	}
	if !t.Alive() {
		return errors.New("tunnel: closed")
	}
	m := t.m
	m.OwnOut.Add(PacketSize)
	t.SentB.Add(PacketSize)
	kind := byte(link.KindGateway)
	if tun == 0 {
		kind = link.KindRouter
	}
	if n == 0 {
		f := link.NewFrame(kind, tun)
		copy(f[link.FrameHeader:], packet)
		m.deliver(link.Target{Hash: to, Addrs: []netip.AddrPort{addr}}, f)
		return nil
	}
	f := t.wrap(n, kind, to, addr, tun, packet)
	p := m.o.Link.Peer(t.Hops[0].Info.Hash())
	if p == nil {
		t.Kill()
		return errors.New("tunnel: first hop is gone")
	}
	p.Send(f)
	return nil
}

// wrap makes a cell and adds one layer for every hop, the last hop first.
func (t *Tunnel) wrap(n int, kind byte, to ident.Hash, addr netip.AddrPort, tun uint32, packet []byte) []byte {
	f := link.NewFrame(link.KindCell, t.sendID)
	b := f[link.FrameHeader:]
	binary.BigEndian.PutUint64(b[16:], rand.Uint64())
	b[offKind] = kind
	copy(b[offHash:], to[:])
	if addr.IsValid() {
		a := addr.Addr().As16()
		copy(b[offAddr:], a[:])
		binary.BigEndian.PutUint16(b[offAddr+16:], addr.Port())
	}
	binary.BigEndian.PutUint32(b[offTun:], tun)
	copy(b[offOut:], packet)
	for i := n - 1; i >= 0; i-- {
		t.Hops[i].keys.cell.Encrypt(b)
	}
	return f
}

// TestCell returns a valid cell with junk inside, to test relays with.
func (t *Tunnel) TestCell() []byte {
	return t.wrap(len(t.Hops), link.KindGateway, t.m.o.Keys.Hash, netip.AddrPort{}, 1, make([]byte, PacketSize))
}

// waiting is the number of routers that we connect to at the same time. Half of it
// is for the tunnels we are in, and never for what strangers ask at their end.
const waiting = 512

// deliver sends a frame to a router, connecting first when needed.
func (m *Manager) deliver(to link.Target, f []byte) { m.deliverFor(nil, to, f, waiting) }

func (m *Manager) deliverFor(e *part, to link.Target, f []byte, room int) {
	if to.Hash == m.o.Keys.Hash {
		m.local(f)
		return
	}
	if p := m.o.Link.Peer(to.Hash); p != nil {
		p.Send(f)
		return
	}
	m.mu.Lock()
	q, busy := m.pend[to.Hash]
	// A new link costs us and the other side much more than one cell. So one
	// tunnel cannot let us knock on many doors.
	if !busy && (len(m.pend) >= room || e != nil && !e.dials.Allow(1)) {
		m.mu.Unlock()
		m.Throttled.Add(1)
		return
	}
	if len(q) < 64 {
		m.pend[to.Hash] = append(q, f)
	}
	m.mu.Unlock()
	if busy {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		p, err := m.o.Link.Connect(ctx, to)
		m.mu.Lock()
		q := m.pend[to.Hash]
		delete(m.pend, to.Hash)
		m.mu.Unlock()
		if err != nil {
			return
		}
		for _, f := range q {
			p.Send(f)
		}
	}()
}

func (m *Manager) local(f []byte) {
	id := binary.BigEndian.Uint32(f[1:])
	switch f[0] {
	case link.KindGateway:
		m.gateway(nil, id, f)
	case link.KindRouter:
		m.o.RouterPacket(f[link.FrameHeader : link.FrameHeader+PacketSize])
	}
}

// Frame handles everything that comes in over a link. It owns f.
func (m *Manager) Frame(p *link.Peer, kind byte, id uint32, f []byte) {
	switch kind {
	case link.KindCell:
		m.cell(p, id, f)
	case link.KindGateway:
		m.gateway(p, id, f)
	case link.KindBroken:
		m.broken(p, id)
	case link.KindRouter:
		if m.enabled.Load() && m.asks.Allow(p.Hash, 1) {
			m.o.RouterPacket(f[link.FrameHeader : link.FrameHeader+PacketSize])
		}
	}
}

func (m *Manager) cell(p *link.Peer, id uint32, f []byte) {
	b := f[link.FrameHeader:]
	m.mu.RLock()
	e, t := m.parts[id], m.own[id]
	m.mu.RUnlock()
	switch {
	case t != nil: // the end of one of our inbound tunnels
		if t.FirstHop() != p.Hash || m.replay.Seen(be64(b), be64(b[8:])) {
			m.Replayed.Add(1)
			return
		}
		for _, h := range t.Hops {
			h.keys.cell.Decrypt(b)
		}
		if !isZero16(b) {
			m.Corrupt.Add(1)
			return
		}
		m.OwnIn.Add(PacketSize)
		t.ReceiveB.Add(PacketSize)
		if t.onPacket != nil {
			t.onPacket(b[offIn : offIn+PacketSize])
		}
	case e != nil:
		if e.prev != p.Hash {
			m.Corrupt.Add(1)
			return
		}
		if !m.relay.Allow(&e.share, link.FrameSize) { // first this: what we drop must not fill the memory for replays
			m.Throttled.Add(1)
			return
		}
		if m.replay.Seen(be64(b), be64(b[8:])) {
			m.Replayed.Add(1)
			return
		}
		m.Relayed.Add(link.FrameSize)
		if e.inbound {
			if e.last {
				return // a gateway takes packets, not cells
			}
			e.key.Encrypt(b)
			link.SetHeader(f, link.KindCell, e.nextID)
			m.deliver(e.next, f)
			return
		}
		e.key.Decrypt(b)
		if isZero16(b) { // addressed to us: we are the end of this tunnel
			m.exitCell(e, b)
			return
		}
		if e.last {
			m.Corrupt.Add(1)
			return
		}
		link.SetHeader(f, link.KindCell, e.nextID)
		m.deliver(e.next, f)
	}
}

// exitCell performs the delivery instruction inside a fully peeled cell.
func (m *Manager) exitCell(e *part, b []byte) {
	kind := b[offKind]
	if kind != link.KindGateway && kind != link.KindRouter {
		return
	}
	var h ident.Hash
	copy(h[:], b[offHash:])
	if h.IsZero() {
		return
	}
	var a [16]byte
	copy(a[:], b[offAddr:])
	addr := netip.AddrPortFrom(netip.AddrFrom16(a).Unmap(), binary.BigEndian.Uint16(b[offAddr+16:]))
	f := link.NewFrame(kind, binary.BigEndian.Uint32(b[offTun:]))
	copy(f[link.FrameHeader:], b[offOut:offOut+PacketSize])
	to := link.Target{Hash: h, Addrs: []netip.AddrPort{addr}}
	if e := m.o.DB.Get(h); e != nil { // the sender knows one address, we may need the other one
		to.Addrs = append(to.Addrs, e.Info.Addrs...)
	}
	m.deliverFor(e, to, f, waiting/2)
}

// gateway puts a packet into an inbound tunnel. p is nil for our own packets.
func (m *Manager) gateway(p *link.Peer, id uint32, f []byte) {
	b := f[link.FrameHeader:]
	m.mu.RLock()
	e, t := m.parts[id], m.own[id]
	m.mu.RUnlock()
	if t != nil && len(t.Hops) == 0 { // zero-hop inbound tunnel: we are the gateway
		m.OwnIn.Add(PacketSize)
		if t.onPacket != nil {
			t.onPacket(b[:PacketSize])
		}
		return
	}
	if e == nil || !e.inbound || !e.last {
		return
	}
	if p != nil && !m.relay.Allow(&e.share, link.FrameSize) {
		m.Throttled.Add(1)
		return
	}
	m.Relayed.Add(link.FrameSize)
	copy(b[offIn:], b[:PacketSize])
	clear(b[:16])
	binary.BigEndian.PutUint64(b[16:], rand.Uint64())
	clear(b[offIn+PacketSize:])
	e.key.Encrypt(b)
	link.SetHeader(f, link.KindCell, e.nextID)
	m.deliver(e.next, f)
}

// Deliver sends packets straight to a gateway, without an outbound tunnel. Only
// for answers of a router that is public anyway (the DHT). Who asks chooses the
// address, so a new link for this counts as a favour.
func (m *Manager) Deliver(l wire.Lease, packets ...[]byte) {
	if l.Gateway != m.o.Keys.Hash && m.o.Link.Peer(l.Gateway) == nil && !m.o.Link.Favour(l.Addr) {
		return
	}
	for _, p := range packets {
		f := link.NewFrame(link.KindGateway, l.Tunnel)
		copy(f[link.FrameHeader:], p)
		m.deliver(link.Target{Hash: l.Gateway, Addrs: []netip.AddrPort{l.Addr}}, f)
	}
}
