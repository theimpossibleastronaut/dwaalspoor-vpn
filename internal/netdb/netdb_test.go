package netdb

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/reputation"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/wire"
)

func TestOlder(t *testing.T) {
	for _, x := range []struct {
		v, than string
		older   bool
	}{{"0.1.0", "0.2.0", true}, {"0.2.0", "0.2.0", false}, {"0.10.0", "0.9.9", false}, {"0.9.9", "0.10.0", true}, {"v1.0.0", "0.2.0", false},
		{"0.3.0-rc1", "0.2.0", false}, {"dev", "dev", false}, {"dev", "0.2.0", true}, {"0.2.0", "dev", true}, {"", "0.2.0", true},
		{"99999999999999999999.0.0", "0.2.0", true}, {"0.2", "0.2.0", true}, {"-1.0.0", "0.2.0", true}} {
		if Older(x.v, x.than) != x.older {
			t.Error(x)
		}
	}
}

// Records that are here for a while cannot be pushed out by a flood of new ones,
// also not when those are closer to us.
func TestShelf(t *testing.T) {
	self, now := ident.Hash{7}, time.Now()
	s := newShelf[int](100, time.Hour)
	key := func(i int) ident.Hash { return sha256.Sum256([]byte(strconv.Itoa(i))) }
	for i := range 60 {
		s.put(key(i), i, self, now.Add(-2*time.Hour))
	}
	for i := range 5000 {
		s.put(key(1000+i), 1000+i, self, now)
	}
	if len(s.m) != 100 {
		t.Fatal("no limit:", len(s.m))
	}
	for i := range 60 {
		if _, ok := s.get(key(i)); !ok {
			t.Fatal("an old record was pushed out")
		}
	}
	// Of the new ones the closest stay: that is what makes a DHT work.
	me, far := wire.RoutingKey(self, now), ident.Hash{}
	for h, x := range s.m {
		if x.v >= 1000 && (far.IsZero() || closer(me, wire.RoutingKey(far, now), x.near)) {
			far = h
		}
	}
	n := 0
	for i := range 5000 {
		if closer(me, wire.RoutingKey(key(1000+i), now), wire.RoutingKey(far, now)) {
			n++
		}
	}
	if n > 40 {
		t.Error("not the closest ones:", n)
	}
	// But old records cannot fill everything: then nobody new gets in.
	s = newShelf[int](100, time.Hour)
	for i := range 100 {
		s.put(key(i), i, self, now.Add(-2*time.Hour))
	}
	if out, full := s.put(key(200), 200, self, now); !full || out == 200 {
		t.Error("a full shelf is closed for new records")
	}
}

func info(v4, v6 string) *Entry {
	i := &wire.RouterInfo{SigPub: cryptox.Random(32), KEMPub: cryptox.Random(32)}
	for _, a := range []string{v4, v6} {
		if a != "" {
			i.Addrs = append(i.Addrs, netip.MustParseAddrPort(a))
		}
	}
	return &Entry{Info: i}
}

// A thousand identities on one server, close to every key, are still one voice.
func TestClosestSpreads(t *testing.T) {
	now := time.Now()
	var l []spot
	add := func(e *Entry) {
		l = append(l, spot{e, wire.RoutingKey(e.Info.Hash(), now), e.Ranges(), false})
	}
	for i := range 1000 {
		if i%2 == 0 { // some of them make up a first address in another network
			add(info(fmt.Sprintf("%d.%d.1.1:1", 1+i%200, i%250), "[2a01:4f8::1]:1"))
		} else {
			add(info("198.51.7.7:1", "[2a01:4f8::1]:1"))
		}
	}
	for i := range 20 {
		add(info(fmt.Sprintf("45.%d.1.1:1", i), ""))
	}
	for i := range 50 {
		bad, out := 0, closest(l, ident.Hash{byte(i)}, Replicas)
		for _, e := range out {
			if slices.Contains(e.Ranges(), link.Range(netip.MustParseAddr("2a01:4f8::1"))) {
				bad++
			}
		}
		if len(out) != Replicas || bad > 1 {
			t.Fatal("one server holds", bad, "of", len(out))
		}
	}
	if out := closest(l[:3], ident.Hash{}, 5); len(out) != 3 {
		t.Error("small network:", len(out))
	}
	if out := closest(l[:30], ident.Hash{}, 8); len(out) != 8 {
		t.Error("few networks:", len(out))
	}
}

func BenchmarkClosest(b *testing.B) {
	var l []spot
	for i := range maxRouters {
		e := info(fmt.Sprintf("%d.%d.1.1:1", 1+i%200, i/200), "")
		l = append(l, spot{e, wire.RoutingKey(e.Info.Hash(), time.Now()), e.Ranges(), i%2 == 0})
	}
	for b.Loop() {
		closest(l, ident.Hash{1}, 8)
	}
}

func testDB(t *testing.T) *DB {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return New(ident.Hash{1}, [8]byte{}, 0, false, st)
}

func router(addrs ...string) *wire.RouterInfo {
	k := ident.NewRouter()
	i := &wire.RouterInfo{SigPub: k.Sig.Public(), KEMPub: k.KEM.Public(), Published: time.Now(), Caps: wire.CapRelay | wire.CapReachable, Bandwidth: 10000, Version: "0.5.0"}
	for _, a := range addrs {
		i.Addrs = append(i.Addrs, netip.MustParseAddrPort(a))
	}
	i.Sign(k)
	return i
}

// One computer with many identities is one network, whatever addresses they claim.
func TestOneNetwork(t *testing.T) {
	d, home := testDB(t), netip.MustParseAddr("5.5.5.5")
	for i := range 100 {
		d.AddRouter(router(fmt.Sprintf("%d.1.1.1:1", 20+i)), home)
	}
	yes := func(ident.Hash) bool { return true }
	if c := d.Census(yes); c.Networks != 1 || c.Nodes > 2*perRange {
		t.Errorf("one computer looks like %d nodes in %d networks", c.Nodes, c.Networks)
	}
	d = testDB(t)
	for range 20 { // behind NAT, and only known from others
		if err := d.AddRouter(router(), netip.Addr{}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 30 { // and those that somebody makes up
		if err := d.AddRouter(router(fmt.Sprintf("%d.1.1.1:1", 20+i)), netip.Addr{}); err != nil {
			t.Fatal(err)
		}
	}
	if c := d.Census(yes); c.Networks != 0 || c.Met != 0 || c.Nodes != 50 {
		t.Errorf("only heard of: %d nodes, met %d, in %d networks", c.Nodes, c.Met, c.Networks)
	}
	for _, x := range []struct {
		addrs   []string
		from    string
		strange bool
	}{{[]string{"5.5.1.1:1"}, "5.5.5.5", false}, {[]string{"6.6.1.1:1"}, "5.5.5.5", true}, {[]string{"6.6.1.1:1", "5.5.1.1:1"}, "5.5.5.5", false},
		{nil, "5.5.5.5", false}, {[]string{"6.6.1.1:1"}, "2a01::1", false}, {[]string{"6.6.1.1:1", "[2a02::1]:1"}, "2a01::1", true}} {
		if Strange(router(x.addrs...), netip.MustParseAddr(x.from)) != x.strange {
			t.Error(x)
		}
	}
}

// New identities do not push out the routers that we know.
func TestFullList(t *testing.T) {
	d := testDB(t)
	for i := range maxRouters {
		e := &Entry{Info: &wire.RouterInfo{SigPub: []byte(strconv.Itoa(i)), Published: time.Now()}, Rep: reputation.New(time.Now().Add(-72 * time.Hour)), Seen: time.Now().Add(-72 * time.Hour)}
		d.routers[e.Info.Hash()] = e
	}
	known := d.Entries()
	for i := range 50 {
		d.AddRouter(router(fmt.Sprintf("%d.1.1.1:1", 20+i)), netip.Addr{})
	}
	for _, e := range known {
		if d.Get(e.Info.Hash()) == nil {
			t.Fatal("a new router pushed out one that is still there")
		}
	}
	gone := known[0].Info.Hash()
	d.routers[gone].Info.Published = time.Now().Add(-20 * time.Hour)
	i := router("99.1.1.1:1")
	if d.AddRouter(i, netip.Addr{}); d.Get(gone) != nil || d.Get(i.Hash()) == nil {
		t.Fatal("no room for a new router in the place of one that is gone")
	}
}

func name(t *testing.T, s string) (*wire.NameRecord, []byte) {
	k := ident.NewDest()
	nonce, err := cryptox.Hashcash(t.Context(), wire.NameSubject(s, k.Hash), wire.NameDifficulty(s))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	n := &wire.NameRecord{Name: s, SigPub: k.Sig.Public(), KEMPub: k.KEM.Public(), Registered: now, Renewed: now, Nonce: nonce}
	n.Sign(k)
	return n, n.Encode()
}

// answers makes them, all from another network.
func answers(l ...[]byte) (out []Answer) {
	for i, v := range l {
		out = append(out, Answer{From: ident.Hash{byte(i)}, Range: strconv.Itoa(i), Score: 50, Value: v})
	}
	return
}

// old is the same from routers that we know for days.
func old(l []Answer) []Answer {
	for i := range l {
		l[i].Old = true
	}
	return l
}

func TestNameVotes(t *testing.T) {
	now := time.Now()
	real, r := name(t, "a-rather-long-name")
	evil, e := name(t, "a-rather-long-name")
	_, other := name(t, "a-rather-other-name")
	for _, c := range []struct {
		what string
		l    []Answer
		want *wire.NameRecord
	}{
		{"all agree", answers(r, r, r, r, r, nil, nil), real},
		{"some routers do not have it", answers(r, r, r, nil, nil, nil, nil), real},
		{"two liars among those that say nothing", answers(nil, nil, nil, e, e, nil, nil, nil), nil},
		{"a majority", old(answers(r, r, r, r, e, e, nil)), real},
		{"a majority that we do not know well", answers(r, r, r, r, e, e, nil), nil},
		{"half and a bit", old(answers(r, r, r, r, e, e, e)), nil},
		{"many new routers against the old ones", append(answers(e, e, e, e, e, e, e, e, e), old(answers(r, r, r, nil, nil))...), real},
		{"the owner is new", append(answers(r, r, r, r), old(answers(nil, nil, nil, nil, r))...), real},
		{"no majority", answers(r, r, e, e), nil},
		{"a real record of another name", answers(other, other, other, other, r, r), nil},
		{"nothing", answers(nil, nil), nil},
	} {
		if n, err := Consensus(real.Name, c.l, now); (n == nil) != (c.want == nil) || n != nil && n.Dest() != c.want.Dest() {
			t.Error(c.what, err, n != nil)
		}
	}
	for _, c := range []struct {
		what  string
		l     []Answer
		taken bool
	}{
		{"nobody has it", answers(nil, nil, nil, nil), false},
		{"two old routers against many new ones", append(answers(nil, nil, e, e, e, e), old(answers(r, r))...), true},
		{"the same owner", answers(e, e, e), false},
		{"another owner", answers(r, r, nil, nil, nil), true},
		{"one liar", answers(r, nil, nil, nil, nil), false},
		{"a tiny network", answers(r, nil), true},
		{"both", answers(e, e, e, r, r), false},
	} {
		if taken(c.l, evil, now) != c.taken {
			t.Error(c.what)
		}
	}
}

// Who comes by first does not get a name that others know with another owner.
func TestNameHandOver(t *testing.T) {
	d, now := testDB(t), time.Now()
	real, r := name(t, "a-rather-long-name")
	_, e := name(t, "a-rather-long-name")
	know := [][]byte{r, r, r}
	d.Known = func(string) []Answer { return answers(know...) }
	holds := func() bool {
		for range 100 {
			d.mu.RLock()
			busy := len(d.asking)
			d.mu.RUnlock()
			if busy == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		return d.local(KindName, wire.NameKey(real.Name), now) != nil
	}
	if d.put(KindName, e, now); holds() {
		t.Fatal("the name went to somebody else")
	}
	for i := range 5 {
		if err := d.AddRouter(router(fmt.Sprintf("%d.1.1.1:1", 20+i)), netip.Addr{}); err != nil {
			t.Fatal(err)
		}
	}
	d.spotsAt = time.Time{}
	for know = nil; len(know) < 3; know = append(know, nil) { // silence does not mean that a name is free
		if d.put(KindName, e, now); holds() {
			t.Fatal("the name went to somebody else after this many answers:", len(know))
		}
	}
	know = [][]byte{r, r, r}
	if d.put(KindName, r, now); !holds() {
		t.Fatal("the real owner is refused")
	}
	if d.put(KindName, e, now) == nil {
		t.Fatal("a second owner")
	}
}

// Only the routers that are responsible for a key take it.
func TestMine(t *testing.T) {
	d, now := testDB(t), time.Now()
	if !d.mine(ident.Hash{9}, now) {
		t.Fatal("in a tiny network everybody is responsible")
	}
	for i := range 200 {
		if err := d.AddRouter(router(fmt.Sprintf("%d.1.1.1:1", 20+i)), netip.Addr{}); err != nil {
			t.Fatal(err)
		}
	}
	d.spotsAt = time.Time{}
	n := 0
	for i := range 1000 {
		if d.mine(sha256.Sum256([]byte(strconv.Itoa(i))), now) {
			n++
		}
	}
	if n < 10 || n > 150 { // about 8 in 200, and around midnight twice that
		t.Error("responsible for this many of 1000 keys:", n)
	}
}

func BenchmarkHolders(b *testing.B) {
	var l []spot
	for i := range maxRouters {
		e := info(fmt.Sprintf("%d.%d.1.1:1", 1+i%200, i/200), "")
		e.Rep = reputation.New(time.Now().Add(-time.Duration(i) * time.Hour))
		l = append(l, spot{e, wire.RoutingKey(e.Info.Hash(), time.Now()), e.Ranges(), i%2 == 0})
	}
	for b.Loop() {
		holders(l, ident.Hash{1}, 8, time.Now())
	}
}
