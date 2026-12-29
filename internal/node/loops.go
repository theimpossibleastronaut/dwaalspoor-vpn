package node

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/ipv4"

	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/natmap"
	"dwaalspoor-vpn/internal/netdb"
	"dwaalspoor-vpn/internal/osnet"
	"dwaalspoor-vpn/internal/reputation"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/tunnel"
	"dwaalspoor-vpn/internal/wire"
)

func (n *Node) every(d time.Duration, f func()) {
	go func() {
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-n.ctx.Done():
				return
			case <-t.C:
				f()
			}
		}
	}()
}

func (n *Node) loops() {
	go n.discover()
	go n.reachability()
	go n.nameLoop()
	go n.watchNetwork()
	if n.Cfg.Participate.Enabled {
		n.every(30*time.Second, n.probe)
		n.every(3*time.Minute, n.opinions)
		n.every(time.Hour, n.announce)
	}
	if v4, _ := n.Link.Allows(); v4 && n.Cfg.Network.LANDiscovery {
		go n.lan()
	}
	n.every(5*time.Second, func() { n.TM.Sweep(); n.reap() })
	n.every(time.Second, n.flushPublications)
	n.every(time.Minute, func() {
		n.DB.Sweep()
		if err := n.DB.Save(); err != nil {
			n.Log.Error("store", "%v", err)
		}
	})
	n.every(time.Second, func() { n.measure(); n.watchSize() })
	n.every(2*time.Second, func() {
		if q := n.Log.Drain(); len(q) > 0 {
			n.St.AddLogs(q)
		}
	})
	if Newer(Version, "0.0.0") { // not for a build without a number
		n.every(2*time.Minute, n.lookForUpdate)
	}
	var clock calendar
	n.every(5*time.Minute, func() {
		n.St.Prune(n.Cfg.Storage.Days, n.Cfg.Storage.Rows)
		if clock.steady(time.Now(), time.Since(n.started)) {
			n.St.PruneAudit(n.Cfg.Storage.Audit)
		}
	})
}

// calendar tells whether the date can be trusted. Many computers take it from the
// network without any proof. One wrong answer must not make every row of the audit
// log look too old.
type calendar struct {
	last      time.Time
	up, since time.Duration
}

// steady is true when the date did not jump for an hour. It is asked all the time.
// up is how long we run, and does not follow the date.
func (c *calendar) steady(now time.Time, up time.Duration) bool {
	now = now.Round(0)
	if jump := now.Sub(c.last) - (up - c.up); c.last.IsZero() || jump.Abs() > 5*time.Minute {
		c.since = up
	}
	c.last, c.up = now, up
	return up-c.since >= time.Hour
}

// ParseSeed reads "host:port#hash". The hash is mandatory: without it anyone
// between us and the seed could pretend to be it.
func ParseSeed(ctx context.Context, s string, lookup func(context.Context, string) ([]netip.Addr, error)) (link.Target, error) {
	at, hs, _ := strings.Cut(s, "#")
	h, err := ident.ParseHash(hs)
	if err != nil {
		return link.Target{}, err
	}
	host, port, err := net.SplitHostPort(at)
	if err != nil {
		return link.Target{}, err
	}
	p, err := net.LookupPort("udp", port)
	if err != nil {
		return link.Target{}, err
	}
	ips, err := lookup(ctx, host)
	t := link.Target{Hash: h}
	for _, a := range ips {
		t.Addrs = append(t.Addrs, netip.AddrPortFrom(a.Unmap(), uint16(p)))
	}
	return t, err
}

// canDial tells whether we share an internet protocol with a router. When we do
// not, it is no failure of that router that we cannot test it.
func (n *Node) canDial(r *wire.RouterInfo) bool {
	return slices.ContainsFunc(r.Addrs, n.Link.Dialable)
}

// bridge keeps a link over IPv4 and one over IPv6 when we can use both. Others
// can only test and publish an address that was used, and nodes with both are
// what holds a network of IPv4-only and IPv6-only nodes together.
func (n *Node) bridge(ctx context.Context) {
	missing := false
	can := n.families()
	for _, is4 := range []bool{true, false} {
		if is4 && can&wire.CapIPv4 == 0 || !is4 && can&wire.CapIPv6 == 0 {
			continue
		}
		fits := func(a netip.AddrPort) bool { return a.Addr().Unmap().Is4() == is4 && n.Link.Dialable(a) }
		if slices.ContainsFunc(n.Link.Peers(), func(p *link.Peer) bool { return p.Remote.Addr().Is4() == is4 }) {
			continue
		}
		var try []link.Target
		for _, e := range n.DB.Random(3, func(e *netdb.Entry) bool {
			return e.Info.Has(wire.CapReachable) && slices.ContainsFunc(e.Info.Addrs, fits)
		}) {
			try = append(try, link.TargetOf(e.Info))
		}
		var seeds []string
		if len(try) == 0 {
			seeds = n.seeds(ctx, false)
		}
		for _, s := range seeds {
			if t, err := ParseSeed(ctx, s, n.lookup); err == nil && t.Hash != n.rk.Hash {
				try = append(try, t)
			}
		}
		found := false
		for _, t := range try {
			t.Addrs = slices.DeleteFunc(slices.Clone(t.Addrs), func(a netip.AddrPort) bool { return !fits(a) })
			t.Introducers = nil
			if len(t.Addrs) == 0 || n.Link.Peer(t.Hash) != nil {
				continue
			}
			if _, err := n.Link.Connect(ctx, t); err == nil {
				found = true
				break
			}
		}
		missing = missing || !found
	}
	if missing {
		n.bridgeN++
	} else {
		n.bridgeN = 0
	}
	n.bridgeAt = time.Now().Add(min(10*time.Second<<min(n.bridgeN, 6), 10*time.Minute))
}

// dialSome connects to several routers at the same time, and is done when enough
// of them answer. One after the other would take minutes when a node comes back
// after hours, and many routers that it knows are gone.
func (n *Node) dialSome(ctx context.Context, l []*netdb.Entry, want int) (found int) {
	ch := make(chan bool, len(l))
	for _, e := range l {
		go func() {
			_, err := n.Link.Connect(ctx, link.TargetOf(e.Info))
			if n.ctx.Err() == nil && (err == nil || ctx.Err() == nil && n.Link.Links() > 0) {
				n.DB.Touch(e.Info.Hash(), err == nil)
			}
			ch <- err == nil
		}()
	}
	for range l {
		if <-ch {
			if found++; found >= want {
				break
			}
		}
	}
	return
}

// discover keeps enough connections and learns about new routers.
func (n *Node) discover() {
	wait, first := 100*time.Millisecond, true
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(wait):
		}
		peers := n.Link.Peers()
		relays := 0
		for _, p := range peers {
			if p.Info().Has(wire.CapRelay) {
				relays++
			}
		}
		want := 2
		if n.Cfg.Participate.Enabled {
			want = 4
		}
		// Only networks where we met a router count, see netdb.Census. So visit some
		// more after the start, until there are enough of them for a tunnel.
		var few *tunnel.TooFewError
		narrow := errors.As(n.TM.Enough(), &few) && few.Networks
		if narrow {
			want = max(want, relays+few.Need-few.Have)
		}
		ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
		if relays < want {
			free := func(e *netdb.Entry) bool {
				return e.Info.Has(wire.CapReachable) && n.canDial(e.Info) && n.Link.Peer(e.Info.Hash()) == nil && !(narrow && e.Met())
			}
			try := n.DB.Random(3*(want-relays), free)
			if first { // our tunnels start at these, so find out now whether they are there
				for _, h := range n.TM.Guards() {
					if e := n.DB.Get(h); e != nil && free(e) {
						try = append(try, e)
					}
				}
			}
			relays += n.dialSome(ctx, try, want-relays)
		}
		first = false
		if relays == 0 || n.DB.Len() < 4 {
			seeds := n.seeds(ctx, relays == 0)
			rand.Shuffle(len(seeds), func(i, j int) { seeds[i], seeds[j] = seeds[j], seeds[i] })
			for _, s := range seeds {
				t, err := ParseSeed(ctx, s, n.lookup)
				if err == nil && t.Hash != n.rk.Hash {
					_, err = n.Link.Connect(ctx, t)
				}
				if err != nil {
					n.Log.Warn("seed", "seed %s: %v", s, err)
				} else {
					break
				}
			}
		}
		if n.Cfg.Participate.Enabled && time.Now().After(n.bridgeAt) {
			n.bridge(ctx)
		}
		if peers = n.Link.Peers(); len(peers) > 0 {
			for range min(2, len(peers)) {
				p := peers[rand.IntN(len(peers))]
				if b, err := p.Request(ctx, rpcPeers, nil); err == nil {
					r := &wire.Reader{B: b}
					for range min(int(r.U8()), 16) {
						raw := r.Bytes(16 << 10)
						if r.Err != nil {
							break
						}
						if i, err := wire.DecodeRouterInfo(raw); err == nil {
							n.DB.AddRouter(i, netip.Addr{})
						} else if !errors.Is(err, wire.ErrNewer) {
							n.forged.Add(1)
							n.DB.Rep(p.Hash).Punish("forged router record")
						}
					}
				}
			}
		}
		cancel()
		switch l := n.DB.Len(); {
		case (l < 12 || narrow) && time.Since(n.started) < time.Minute:
			wait = 700 * time.Millisecond
		case l < 12 || narrow:
			wait = 5 * time.Second
		case l < 100:
			wait = 20 * time.Second
		default:
			wait = 90 * time.Second
		}
		wait += rand.N(wait / 2)
	}
}

// reachability finds out how the outside world can reach us: directly, through
// a port mapping, or only with the help of introducers.
func (n *Node) reachability() {
	if !n.Cfg.Participate.Enabled {
		return
	}
	wait := time.Second
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-n.kick:
			time.Sleep(time.Second)
		case <-time.After(wait):
		}
		peers := n.Link.Peers()
		if len(peers) == 0 {
			wait = 2 * time.Second
			continue
		}
		port := uint16(n.Link.Port())
		ports := map[uint16]bool{port: true}
		for _, a := range n.Cfg.Listen.Announce {
			if x, err := netip.ParseAddrPort(a); err == nil {
				ports[x.Port()] = true
			}
		}
		n.mu.Lock()
		m, round := n.mapping, n.checked
		n.checked++
		n.mu.Unlock()
		if v4, _ := n.Link.Allows(); v4 && n.upnp.Load() && !n.Cfg.Dev.AllowPrivate && !n.hasPublicAddress() && round%3 == 0 {
			if x, err := natmap.Map(n.ctx, int(port)); err != nil {
				if round == 0 {
					n.Log.Info("nat", "no automatic port mapping: %v", err)
				}
			} else if !n.upnp.Load() { // switched off while we were busy
				x.Release()
				m = nil
			} else {
				if m == nil {
					n.Log.Info("nat", "port mapping made with %s", x.Method)
				}
				m = x
				n.mu.Lock()
				n.mapping = x
				n.mu.Unlock()
			}
		}
		if m != nil {
			ports[m.External.Port()] = true
		}
		good := false
		rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
		var seen sightings
		for _, p := range peers {
			at, from := p.Seen.Addr(), link.Range(p.Remote.Addr())
			if !p.Alive() || !seen.wants(at.Is4(), from) {
				continue
			}
			for q := range ports {
				ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
				ok, err := n.Link.CheckReachable(ctx, p, q)
				cancel()
				if err == nil {
					seen.add(at.Is4(), from, netip.AddrPortFrom(at, q), ok)
				}
			}
		}
		n.mu.Lock()
		for _, a := range seen.agreed() {
			if n.Link.Dialable(a) {
				n.confirmed[a] = time.Now()
				good = true
			}
		}
		n.mu.Unlock()
		changed := false
		n.mu.Lock()
		for a, t := range n.confirmed {
			if time.Since(t) > 45*time.Minute {
				delete(n.confirmed, a)
			}
		}
		if good {
			n.failed = 0
		} else if n.failed++; n.failed >= 3 {
			clear(n.confirmed)
		}
		reach := len(n.confirmed) > 0
		had := map[netip.AddrPort]bool{}
		for _, a := range n.info.Load().Addrs {
			had[a] = true
		}
		for a := range n.confirmed {
			changed = changed || !had[a]
		}
		changed = changed || n.info.Load().Caps&(wire.CapIPv4|wire.CapIPv6) != n.families()
		changed = changed || len(had) != min(len(n.confirmed), wire.MaxAddrs)
		if !reach { // choose routers that can introduce others to us
			var intro []ident.Hash
			for _, h := range n.intro {
				if n.Link.Peer(h) != nil {
					intro = append(intro, h)
				}
			}
			for _, p := range peers {
				if len(intro) < wire.MaxIntroducers && p.Info().Has(wire.CapRelay|wire.CapReachable) && p.Alive() && !slices.Contains(intro, p.Hash) {
					intro = append(intro, p.Hash)
					changed = true
				}
			}
			n.intro = intro
		} else {
			n.intro = nil
		}
		introducers := len(n.intro)
		n.mu.Unlock()
		if changed {
			n.announce()
			if reach {
				n.Log.Info("nat", "this node is reachable from outside")
			} else {
				n.Log.Info("nat", "not reachable directly, using %d introducers", introducers)
			}
		}
		switch {
		case reach && round > 1:
			wait = 12 * time.Minute
		case round < 5:
			wait = 6 * time.Second
		default:
			wait = 2 * time.Minute
		}
	}
}

// sightings is what our neighbours say about our address. One of them can lie: it
// tells which address it sees, and also whether that can be reached. Then we would
// publish an address of somebody else, and nobody finds us. So neighbours in two
// networks have to say the same, unless we have none in a second network.
type sightings struct {
	asked map[bool]map[string]bool // per address family, the networks that answered
	yes   map[netip.AddrPort]map[string]bool
}

// wants tells whether an answer from this network still helps.
func (s *sightings) wants(v4 bool, from string) bool {
	for a, l := range s.yes {
		if a.Addr().Is4() == v4 && len(l) > 1 {
			return false
		}
	}
	return !s.asked[v4][from] && len(s.asked[v4]) < 5
}

func (s *sightings) add(v4 bool, from string, a netip.AddrPort, ok bool) {
	if s.asked == nil {
		s.asked, s.yes = map[bool]map[string]bool{true: {}, false: {}}, map[netip.AddrPort]map[string]bool{}
	}
	s.asked[v4][from] = true
	if ok {
		if s.yes[a] == nil {
			s.yes[a] = map[string]bool{}
		}
		s.yes[a][from] = true
	}
}

func (s *sightings) agreed() (out []netip.AddrPort) {
	for a, l := range s.yes {
		if len(l) > 1 || len(s.asked[a.Addr().Is4()]) == 1 {
			out = append(out, a)
		}
	}
	return
}

func (n *Node) hasPublicAddress() bool {
	l, _ := net.InterfaceAddrs()
	for _, a := range l {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && link.Public(p.Addr()) {
			return true
		}
	}
	return false
}

func (n *Node) nameLoop() {
	wait := 2 * time.Second
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(wait):
		}
		if n.TM.Enough() != nil { // comes back by itself, without a growing delay
			wait = 2 * time.Second
			continue
		}
		ctx, cancel := context.WithTimeout(n.ctx, 2*time.Minute)
		err := n.claimName(ctx)
		cancel()
		if err != nil {
			n.Log.Warn("names", "%v", err)
			wait = min(wait*2, 10*time.Minute)
		} else {
			wait = 6 * time.Hour
		}
	}
}

// probe checks whether routers we have not heard from are still there.
func (n *Node) probe() {
	l := n.DB.Random(200, func(e *netdb.Entry) bool { return e.Info.Has(wire.CapReachable) && n.canDial(e.Info) })
	sort.Slice(l, func(i, j int) bool { return l[i].Probed.Before(l[j].Probed) })
	for _, e := range l[:min(2, len(l))] {
		ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		_, err := n.Link.Connect(ctx, link.TargetOf(e.Info))
		cancel()
		if n.ctx.Err() == nil && len(n.Link.Peers()) > 0 { // offline ourselves? then it says nothing
			n.DB.Touch(e.Info.Hash(), err == nil)
		}
	}
}

// opinions asks well-behaved peers what they think of a random sample.
func (n *Node) opinions() {
	sample := n.DB.Random(48, nil)
	if len(sample) == 0 {
		return
	}
	var req []byte
	for _, e := range sample {
		h := e.Info.Hash()
		req = append(req, h[:]...)
	}
	votes := make([][]reputation.Vote, len(sample))
	peers := n.Link.Peers()
	rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
	for _, p := range peers[:min(6, len(peers))] {
		ctx, cancel := context.WithTimeout(n.ctx, 8*time.Second)
		b, err := p.Request(ctx, rpcOpinions, req)
		cancel()
		if err != nil || len(b) != len(sample) {
			continue
		}
		s, r := n.DB.Rep(p.Hash).Score(), link.Range(p.Remote.Addr())
		for i, o := range b {
			if sample[i].Info.Hash() != p.Hash { // nobody judges himself
				votes[i] = append(votes[i], reputation.Vote{Opinion: o, Weight: s, Range: r})
			}
		}
	}
	for i, e := range sample {
		n.DB.Rep(e.Info.Hash()).Merge(votes[i])
	}
}

// reap closes links nobody uses. Only the side that dialled does this: the
// other side may depend on the link to be reachable behind NAT.
func (n *Node) reap() {
	used := n.needed()
	peers := n.Link.Peers()
	left := len(peers)
	for _, p := range peers {
		if left > 5 && p.Client && !used[p.Hash] && p.Idle() > 2*time.Minute {
			p.Close("idle")
			left--
		}
	}
}

// watchNetwork notices a wake-up from sleep or another network, and starts
// fresh connections right away instead of waiting for timeouts.
func (n *Node) watchNetwork() {
	last := time.Now()
	print := n.fingerprint()
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		slept := now.Round(0).Sub(last.Round(0)) > 25*time.Second
		last = now
		cur := n.fingerprint()
		if !slept && (cur == print || cur == "") {
			continue
		}
		print = cur
		n.Log.Info("net", "network changed or computer woke up, reconnecting")
		n.roaming.Store(true) // remembered for a week, then we count as a stable node again
		n.St.Put("roamed", binary.BigEndian.AppendUint64(nil, uint64(now.Unix())))
		osnet.Refresh(n.Cfg.VPN.Interface)
		n.mu.Lock()
		clear(n.confirmed)
		n.checked, n.failed = 0, 0
		n.tested = [2]bool{}
		n.mapping = nil
		n.mu.Unlock()
		if err := n.Link.Rebind(); err != nil {
			n.Log.Error("net", "cannot open the network socket: %v", err)
			continue
		}
		n.DB.Online()
		n.TM.Reset()
		n.Kick()
	}
}

// fingerprint changes when we get another place on the internet. Where possible
// it is the address of the route to the outside. A list of all interfaces also
// changes when a container starts, and then a server would look like a laptop.
func (n *Node) fingerprint() string {
	if b := n.Cfg.Listen.Bind; b != "" {
		return b // a fixed address does not move
	}
	if runtime.GOOS == "linux" || n.iface == nil {
		v4, v6 := routeIP("udp4", "192.0.2.1:9"), routeIP("udp6", "[2001:db8::1]:9")
		if a, err := netip.ParseAddr(v6); err == nil {
			p, _ := a.Prefix(64) // temporary addresses change daily
			v6 = p.String()
		}
		if v4 != "" || v6 != "" {
			return v4 + " " + v6
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var l []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || i.Name == n.Cfg.VPN.Interface {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			if p.Addr().Is6() { // temporary addresses change daily: only look at the network
				p, _ = p.Addr().Prefix(64)
			}
			l = append(l, i.Name+p.String())
		}
	}
	sort.Strings(l)
	return strings.Join(l, " ")
}

// lan finds nodes on the local network with multicast. Off by default.
func (n *Node) lan() {
	group := &net.UDPAddr{IP: net.IPv4(239, 255, 77, 77), Port: 27177}
	c, err := net.ListenMulticastUDP("udp4", nil, group)
	if err != nil {
		n.Log.Warn("lan", "%v", err)
		return
	}
	ipv4.NewPacketConn(c).SetMulticastLoopback(true)
	go func() {
		<-n.ctx.Done()
		c.Close()
	}()
	n.every(20*time.Second, func() {
		h := n.rk.Hash
		b := append(append([]byte("DWS1"), n.netID[:]...), h[:]...)
		c.WriteTo(binary.BigEndian.AppendUint16(b, uint16(n.Link.Port())), group)
	})
	b := make([]byte, 256)
	for {
		k, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return
		}
		if k != 46 || string(b[:4]) != "DWS1" || [8]byte(b[4:12]) != n.netID {
			continue
		}
		h := ident.Hash(b[12:44])
		if h == n.rk.Hash || n.Link.Peer(h) != nil || len(n.Link.Peers()) > 30 {
			continue
		}
		go n.Link.ConnectLAN(n.ctx, h, netip.AddrPortFrom(from.Addr().Unmap(), binary.BigEndian.Uint16(b[44:])))
	}
}

// ------------------------------------------------------------------ metrics

type Rates struct {
	Up    float64 `json:"up"` // bytes per second
	Down  float64 `json:"down"`
	Relay float64 `json:"relay"`
}

func (n *Node) measure() {
	cur := [4]uint64{n.Link.Out.Load(), n.Link.In.Load(), n.TM.Relayed.Load()}
	n.mu.Lock()
	r := Rates{float64(cur[0] - n.last[0]), float64(cur[1] - n.last[1]), float64(cur[2] - n.last[2])}
	n.last = cur
	// Smooth a little: 1-second values jump around.
	n.rate = Rates{0.6*n.rate.Up + 0.4*r.Up, 0.6*n.rate.Down + 0.4*r.Down, 0.6*n.rate.Relay + 0.4*r.Relay}
	n.metricTick++
	save, rate := n.metricTick%5 == 0, n.rate
	n.mu.Unlock()
	if save {
		_, own := n.TM.Counts()
		n.St.AddMetric(store.Metric{TS: time.Now().Unix(), Up: int64(rate.Up), Down: int64(rate.Down), Relay: int64(rate.Relay), Peers: len(n.Link.Peers()), Tunnels: own})
	}
}
