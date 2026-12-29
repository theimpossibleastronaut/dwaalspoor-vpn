package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/netdb"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/tunnel"
	"dwaalspoor-vpn/internal/wire"
)

func TestWindow(t *testing.T) {
	var w window
	for _, c := range []struct {
		n  uint64
		ok bool
	}{{0, false}, {1, true}, {1, false}, {5, true}, {3, true}, {3, false}, {3000, true}, {5, false}, {2000, true}, {2000, false}, {100000, true}, {99999, true}, {97952, false}} {
		if w.accept(c.n) != c.ok {
			t.Fatal("packet", c.n)
		}
	}
	// random order within the window: every number exactly once
	var v window
	seen := map[uint64]bool{}
	for range 50000 {
		n := v.top + 1 + uint64(rand.IntN(4))
		if rand.IntN(2) == 0 && v.top > 2000 {
			n = v.top - uint64(rand.IntN(2000))
		}
		if n == 0 {
			continue
		}
		if v.accept(n) == seen[n] {
			t.Fatal("wrong answer for", n, seen[n])
		}
		seen[n] = true
	}
}

func TestFragments(t *testing.T) {
	m := cryptox.Random(13913)
	fr, err := Fragments(m)
	if err != nil {
		t.Fatal(err)
	}
	rand.Shuffle(len(fr), func(i, j int) { fr[i], fr[j] = fr[j], fr[i] })
	var a Assembler
	junk, _ := Fragments(cryptox.Random(3000))
	loose := func(n int) {
		for range n {
			binary.BigEndian.PutUint64(junk[0][1:], rand.Uint64())
			a.Add(junk[0])
		}
	}
	for i := range 500 { // junk must not break it
		loose(300)
		if i < len(fr)-1 {
			a.Add(fr[i])
			a.Add(fr[i])
		}
		if i == len(fr)-1 {
			if !bytes.Equal(a.Add(fr[i]), m) {
				t.Fatal("message damaged")
			}
		}
	}
	loose(3 * maxHeld)
	if a.held > maxHeld || len(a.m) > maxHeld || len(a.order) > maxHeld {
		t.Fatal("no memory limit", a.held, len(a.m), len(a.order))
	}
	for range 3 * maxHeld { // what is finished takes no room
		m, _ := Fragments([]byte{1})
		if len(a.Add(m[0])) != 1 {
			t.Fatal("a short message got lost")
		}
	}
	if a.held > maxHeld || len(a.order) > 2*maxHeld {
		t.Fatal("finished messages take room", a.held, len(a.order))
	}
	if a.Add(nil) != nil || a.Add(junk[0][:20]) != nil {
		t.Fatal("took half a packet")
	}
}

// One puzzle is good for one handshake, whatever comes behind the header.
func TestOnePuzzle(t *testing.T) {
	ep := &Endpoint{Keys: ident.NewDest()}
	ep.init()
	hdr := cryptox.Random(4 + 8 + cryptox.KEMPublicSize + cryptox.KEMCipherSize)
	binary.BigEndian.PutUint32(hdr, uint32(time.Now().Unix()/bucketSize))
	paid := map[uint64]bool{}
	for bits := range 3 { // more work for the same header is another puzzle
		nonce, err := cryptox.Hashcash(t.Context(), puzzle(ep.Keys.Hash, hdr), PowBits+bits)
		if err != nil {
			t.Fatal(err)
		}
		paid[nonce] = true
		for range 200 {
			m := append(binary.BigEndian.AppendUint64([]byte{msgInit}, nonce), hdr...)
			ep.handleInit(append(m, cryptox.Random(100)...))
		}
	}
	if len(ep.seen) != len(paid) || !ep.accept.Allow(190) {
		t.Fatal("one puzzle paid for more than one handshake:", len(ep.seen))
	}
}

// The entrance of our tunnel reads the header of a handshake. When it sends that
// ahead with something else behind it, the real one must still work.
func TestSpoiledHandshake(t *testing.T) {
	ep, k := &Endpoint{Keys: ident.NewDest()}, ident.NewDest()
	ep.init()
	came := 0
	ep.Accept = func(h ident.Hash) bool {
		if h != k.Hash {
			t.Error("somebody else")
		}
		came++
		return false // what comes after this needs tunnels
	}
	ct, ss, err := cryptox.Encapsulate(ep.Keys.KEM.Public())
	if err != nil {
		t.Fatal(err)
	}
	hdr := (&wire.Writer{}).U32(uint32(time.Now().Unix() / bucketSize)).U64(1).Raw(cryptox.GenerateKEM().Public()).Raw(ct).B
	id := (&wire.Writer{}).Raw(k.Sig.Public()).Raw(k.KEM.Public()).Bytes(wire.EncodeLeases([]wire.Lease{{Addr: netip.MustParseAddrPort("1.1.1.1:1"), Expires: time.Now().Add(time.Minute)}})).B
	th := sha256.Sum256(append(append(append([]byte{}, hdr...), ep.Keys.Hash[:]...), id...))
	var zero [12]byte
	box := cryptox.NewAEAD(cryptox.Derive(ss, "session-init", ep.Keys.Hash[:], 32)).Seal(nil, zero[:], append(id, k.Sig.Sign("session-init", th[:])...), hdr)
	nonce, err := cryptox.Hashcash(t.Context(), puzzle(ep.Keys.Hash, hdr), PowBits)
	if err != nil {
		t.Fatal(err)
	}
	// He can also solve the puzzle again for the same message. Then we would make keys
	// that the sender does not have, and that must not be the end of it.
	other, err := cryptox.Hashcash(t.Context(), puzzle(ep.Keys.Hash, append([]byte{}, hdr...)), PowBits+4)
	if err != nil {
		t.Fatal(err)
	}
	send := func(box []byte) {
		ep.handleInit((&wire.Writer{}).U8(msgInit).U64(nonce).Raw(hdr).Raw(box).B)
	}
	for range 500 {
		send(cryptox.Random(len(box)))
	}
	if other != nonce {
		ep.handleInit((&wire.Writer{}).U8(msgInit).U64(other).Raw(hdr).Raw(box).B)
		came--
	}
	if send(box); came != 1 {
		t.Fatal("the real handshake is refused")
	}
	if send(box); came != 1 || !ep.accept.Allow(190) {
		t.Fatal("one puzzle paid for more than one handshake")
	}
}

// A recorded handshake does not take the place of a session that works.
func TestProveFirst(t *testing.T) {
	ep := &Endpoint{}
	ep.init()
	h := ident.NewDest().Hash
	works, replay := &Session{ep: ep, Remote: h, recvSID: 1}, &Session{ep: ep, Remote: h, recvSID: 2}
	works.heard.Store(true)
	works.held = []queued{{KindIP, []byte{1}}}
	if ep.install(works); ep.peers[h] != nil || ep.bySID[1] != works {
		t.Fatal("a session counts before anything came in, and there is no other one")
	}
	ep.current(works)
	ep.install(replay)
	if ep.peers[h] != works || ep.bySID[2] != replay {
		t.Fatal("a session that nobody answers in took over")
	}
	ep.current(replay) // what receive does when it hears something
	if ep.peers[h] != replay || len(replay.held) != 1 || len(works.held) != 0 {
		t.Fatal("the new session did not take over")
	}
}

// The answer to a handshake must arrive when one of the two entrances is broken, the
// second time at the latest.
func TestAnswerAgain(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	k, other, log := ident.NewRouter(), ident.NewRouter(), logx.New(io.Discard, logx.Error, false)
	l, err := link.New(link.Options{Keys: k, Info: func() *wire.RouterInfo { return nil }, Log: log, MaxPeers: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	db := netdb.New(k.Hash, [8]byte{}, 0, false, st)
	i := &wire.RouterInfo{SigPub: other.Sig.Public(), KEMPub: other.KEM.Public(), Published: time.Now(), Caps: wire.CapRelay | wire.CapReachable, Addrs: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:1")}}
	i.Sign(other)
	if err := db.AddRouter(i, i.Addrs[0].Addr()); err != nil {
		t.Fatal(err)
	}
	m := tunnel.NewManager(tunnel.Options{Keys: k, Link: l, DB: db, Log: log, Life: time.Minute})
	m.SetMinNodes(1)
	var came atomic.Int32
	ep := &Endpoint{Log: log, Pool: m.NewPool(t.Context(), "test", 0, 0, 2, func([]byte) { came.Add(1) }, nil)} // without hops, so to ourselves
	ep.init()
	if err := ep.Pool.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	good := ep.Pool.Leases()[0]
	bad := good
	bad.Tunnel++
	for range 50 {
		came.Store(0)
		s := ep.newSession(ident.Hash{1}, false, 1, 2, make([]byte, 32), make([]byte, 32), []wire.Lease{good, bad})
		s.sendMessage([]byte{msgResp})
		if s.sendAgain([]byte{msgResp}); came.Load() != 1 {
			t.Fatal("answers that came:", came.Load())
		}
	}
}

// A service asks for more work when too many want to come in, and for less later.
func TestPrice(t *testing.T) {
	ep := &Endpoint{}
	ep.init()
	for range 100 {
		ep.busy = 10
		ep.price()
	}
	if ep.need != maxPow {
		t.Fatal("price does not go up:", ep.need)
	}
	for range 60 * (maxPow - PowBits) {
		ep.price()
	}
	if ep.need != PowBits {
		t.Fatal("price does not go down:", ep.need)
	}
}

// Too many sessions: the quietest visitors go, what we started ourselves stays.
func TestCrowd(t *testing.T) {
	ep := &Endpoint{}
	ep.init()
	for i := range maxSessions + 10 {
		s := &Session{Remote: ident.Hash{byte(i >> 16), byte(i >> 8), byte(i)}, recvSID: uint64(i), Initiator: i < 5}
		s.lastRecv.Store(int64(i))
		ep.bySID[s.recvSID], ep.peers[s.Remote] = s, s
	}
	ep.crowd()
	if len(ep.bySID) >= maxSessions || len(ep.peers) != len(ep.bySID) || ep.bySID[0] == nil || ep.bySID[5] != nil || ep.bySID[maxSessions] == nil {
		t.Fatal("wrong ones removed", len(ep.bySID))
	}
}
