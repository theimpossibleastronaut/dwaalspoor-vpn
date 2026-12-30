// Package node combines all parts into one running program.
package node

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/limit"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/natmap"
	"dwaalspoor-vpn/internal/netdb"
	"dwaalspoor-vpn/internal/osnet"
	"dwaalspoor-vpn/internal/session"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/tunnel"
	"dwaalspoor-vpn/internal/vnet"
	"dwaalspoor-vpn/internal/wire"
)

// Version is set by the build tool.
var Version = "dev"

const (
	rpcPeers    = 16
	rpcAnnounce = 17
	rpcOpinions = 18
)

type Node struct {
	Cfg  *config.Config
	Log  *logx.Logger
	St   *store.Store
	Seed bool

	rk, svcK, cliK, exitK *ident.Keys
	Link                  *link.Transport
	DB                    *netdb.DB
	TM                    *tunnel.Manager
	explore, svcP, cliP   *tunnel.Pool
	exitP                 *tunnel.Pool
	exp, svc, cli, exit   *session.Endpoint
	Net                   *vnet.Net
	gateway               []osnet.LAN // where other devices come from
	iface                 *osnet.Interface

	ctx     context.Context
	stop    context.CancelFunc
	started time.Time
	adapter string      // interface, loopback or none
	port    int         // the port that stays the same
	upnp    atomic.Bool // may change while we run
	undoDNS func()
	tmUp    atomic.Bool // TM is there, links can come in before that
	small   bool        // the last thing watchSize reported
	weak    bool        // and whether it warned about a small network
	roaming atomic.Bool // this computer sleeps or changes networks
	pow     uint64
	netID   [8]byte
	secret  []byte

	mu        sync.Mutex
	cfgMu     sync.Mutex
	info      atomic.Pointer[wire.RouterInfo]
	confirmed map[netip.AddrPort]time.Time
	checked   int
	failed    int
	intro     []ident.Hash
	mapping   *natmap.Mapping
	portCheck *PortCheck
	portAsked time.Time
	reseeded  []string  // seeds from the reseed server
	reseedAt  time.Time // when to ask again
	reseedN   int       // failures
	reseedOK  int       // answers that did not help
	reseedErr error
	tested    [2]bool   // was there a link over IPv4, and over IPv6?
	bridgeAt  time.Time // only used by discover
	bridgeN   int
	kick      chan struct{}

	dhtLimit  *limit.Bucket
	visits    *limit.Bucket
	slow      *limit.Keyed[ident.Hash] // requests of one neighbour that cost us a lot
	handOut   *limit.Bucket            // lists of routers, for all neighbours together
	handRange *limit.Keyed[string]     // and for one network, or it could take them all
	routerIn  session.Assembler
	pending   map[uint64]*ask
	leases    map[ident.Hash]*cachedLease
	published map[ident.Hash]*publication
	exitHash  ident.Hash
	exitOwn   bool
	exitAsked time.Time
	leakAsked time.Time
	newest    string // the newest release, as far as we know
	badExit   map[ident.Hash]time.Time

	Waiting           atomic.Bool // a restored backup waits for a restart
	forged, conflicts atomic.Uint64
	changed           map[string]string // settings that wait for a restart, with the value we run with
	auditMu           sync.Mutex
	auditAt           time.Time
	auditRows         int
	auditErr          string

	nameState  NameState
	rate       Rates
	last       [4]uint64
	metricTick int
}

type ask struct {
	key []byte
	ch  chan []byte
}
type cachedLease struct {
	ls *wire.LeaseSet
	at time.Time
}
type publication struct {
	kind  uint8
	key   ident.Hash
	rec   []byte
	at    time.Time
	pause time.Duration // from at to the next time
	busy  bool
}

// plan says when to store it again. Entrances are only in the memory of a router, and
// while many restart, those that we know can be the next ones to forget them. So new
// entrances go out again soon, and then less and less often. A name stays on disk.
func (p *publication) plan(stored int) {
	switch {
	case stored == 0:
		p.pause = 3 * time.Second
	case p.kind == netdb.KindName:
		p.pause = 30 * time.Minute
	default:
		p.pause = min(max(2*p.pause, 5*time.Second), 4*time.Minute)
	}
}

type NameState struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "", working, active, taken, failed
	Copies int    `json:"copies"`
}

func (n *Node) keys(name string, make func() *ident.Keys, load func([]byte) (*ident.Keys, error)) (*ident.Keys, error) {
	if b, ok := n.St.Get("key-" + name); ok {
		return load(b)
	}
	k := make()
	return k, n.St.Put("key-"+name, k.Seed())
}

// Start brings the node up. It returns quickly: tunnels appear in the background.
func Start(parent context.Context, cfg *config.Config, st *store.Store, log *logx.Logger, seed bool) (*Node, error) {
	n := &Node{Cfg: cfg, St: st, Log: log, Seed: seed, started: time.Now(), confirmed: map[netip.AddrPort]time.Time{},
		kick: make(chan struct{}, 1), dhtLimit: limit.NewBucket(1000, 2000), visits: limit.NewBucket(1, 20), slow: limit.NewKeyed[ident.Hash](0.5, 20, 20000), handOut: limit.NewBucket(60, 300), handRange: limit.NewKeyed[string](2, 40, 20000), pending: map[uint64]*ask{},
		leases: map[ident.Hash]*cachedLease{}, published: map[ident.Hash]*publication{}, badExit: map[ident.Hash]time.Time{}, changed: map[string]string{}, secret: cryptox.Random(32)}
	n.ctx, n.stop = context.WithCancel(parent)
	if err := n.start(cfg, st, log, seed); err != nil {
		n.Close() // the next try, in this same process, needs the port and the interface
		return nil, err
	}
	return n, nil
}

func (n *Node) start(cfg *config.Config, st *store.Store, log *logx.Logger, seed bool) error {
	h := sha256.Sum256([]byte("dwaalspoor/v1 network " + cfg.Network.ID))
	copy(n.netID[:], h[:])
	var err error
	if cfg.Participate.Enabled {
		if n.rk, err = n.keys("router", ident.NewRouter, ident.RouterFromSeed); err != nil {
			return err
		}
		if err = n.mint(); err != nil {
			return err
		}
	} else {
		// A client that does not relay has no reputation to keep. A new router
		// identity on every start means entry relays cannot recognise it.
		n.rk = ident.NewRouter()
	}
	if n.svcK, err = n.keys("service", ident.NewDest, ident.DestFromSeed); err != nil {
		return err
	}
	if cfg.VPN.Identity == "persistent" {
		if n.cliK, err = n.keys("client", ident.NewDest, ident.DestFromSeed); err != nil {
			return err
		}
	} else {
		n.cliK = ident.NewDest()
	}
	if cfg.Exit.Enabled {
		if n.exitK, err = n.keys("exit", ident.NewDest, ident.DestFromSeed); err != nil {
			return err
		}
	}
	if b, ok := st.Get("roamed"); ok && len(b) == 8 {
		n.roaming.Store(time.Since(time.Unix(int64(binary.BigEndian.Uint64(b)), 0)) < 7*24*time.Hour)
	}
	newest, _ := st.Get("update")
	n.newest = string(newest)
	n.upnp.Store(cfg.Listen.UPnP)
	n.DB = netdb.New(n.rk.Hash, n.netID, cfg.Network.PowBits, cfg.Dev.AllowPrivate, st)
	n.DB.Version = Version
	n.DB.Known = func(name string) []netdb.Answer {
		n.mu.Lock()
		p := n.explore
		n.mu.Unlock()
		if p == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(n.ctx, 12*time.Second)
		defer cancel()
		return n.DB.LookupBoth(ctx, n.asker(p), netdb.KindName, wire.NameKey(name))
	}
	n.sign()
	maxPeers := 60
	if cfg.Participate.Enabled {
		maxPeers = 600
	}
	open := func(p int) error {
		n.Link, err = link.New(link.Options{Keys: n.rk, NetID: n.netID, PSK: cfg.Network.PSK, Bind: cfg.Listen.Bind, Family: cfg.Family(), Port: p, MaxPeers: maxPeers,
			AllowPrivate: cfg.Dev.AllowPrivate, Info: n.info.Load, Handler: n, Log: log, Control: osnet.Control, OnRemote: osnet.OnRemote, Needed: n.needed})
		return err
	}
	if err = n.openPort(open); err != nil {
		return err
	}

	var guards []tunnel.Guard
	if b, ok := st.Get("guards"); ok {
		json.Unmarshal(b, &guards)
	}
	n.TM = tunnel.NewManager(tunnel.Options{Keys: n.rk, Link: n.Link, DB: n.DB, Log: log, SameNetwork: cfg.Dev.AllowPrivate || cfg.Tunnels.SameNet, MaxHops: max(cfg.Tunnels.InHops, cfg.Tunnels.OutHops), Mbit: cfg.Participate.Bandwidth,
		RouterPacket: n.routerPacket, Guards: guards, Life: time.Duration(cfg.Tunnels.Lifetime) * time.Minute, Cover: cfg.Tunnels.Cover,
		SaveGuards: func(g []tunnel.Guard) { b, _ := json.Marshal(g); go st.Put("guards", b) }})
	n.tmUp.Store(true)
	if s := cfg.Network.PSK; s != "" && len(s) < 20 {
		log.Warn("network", "network.psk is short: a node that one of you connects to can try to guess it. Take at least 20 random characters")
	}
	n.TM.SetMinNodes(cfg.Network.MinNodes)
	n.TM.SetParticipation(cfg.Participate.Enabled, cfg.Participate.Bandwidth, cfg.Participate.MaxTunnels)

	t := cfg.Tunnels
	pool := func(to **tunnel.Pool, name string, ep *session.Endpoint, in, out, count int) {
		if b, ok := st.Get("published-" + ep.Keys.Hash.String()); ok && len(b) == 8 {
			if at := time.Unix(int64(binary.BigEndian.Uint64(b)), 0); at.Before(time.Now().Add(wire.MaxClockSkew)) {
				ep.PublishAfter(at)
			}
		}
		ep.Log, ep.Resolve = log, n.leaseSet
		ep.Gone = func(h ident.Hash) bool { return n.Link.Peer(h) == nil && n.DB.Down(h) }
		ep.Run(n.ctx)
		p := n.TM.NewPool(n.ctx, name, in, out, count, ep.OnPacket, ep.OnLeases)
		ep.Pool = p
		n.mu.Lock() // the pool runs already, and what it finds is published through the pool
		*to = p
		n.mu.Unlock()
	}
	n.exp = &session.Endpoint{Keys: n.cliK, OnOther: n.dhtAnswer}
	n.svc = &session.Endpoint{Keys: n.svcK, Ping: func() bool { return cfg.Node.Ping }}
	n.cli = &session.Endpoint{Keys: n.cliK, Ping: func() bool { return false }, OnFail: n.exitFailed}
	for _, ep := range []*session.Endpoint{n.svc, n.cli} {
		ep.OnLeft, ep.OnOther = n.forgetLease, n.dhtAnswer
	}
	if cfg.Node.Publish && !seed {
		n.svc.OnLease = n.publishLease
	}
	pool(&n.explore, "explore", n.exp, min(t.InHops, 2), min(t.OutHops, 2), 2)
	if !seed {
		pool(&n.svcP, "service", n.svc, t.InHops, t.OutHops, t.Count)
		pool(&n.cliP, "client", n.cli, t.InHops, t.OutHops, t.Count)
	} else {
		for _, ep := range []*session.Endpoint{n.svc, n.cli} { // not used, but never without a start
			ep.Log, ep.Resolve, ep.Pool = log, n.leaseSet, n.explore
			ep.Run(n.ctx)
		}
	}
	if n.exitK != nil {
		n.exit = &session.Endpoint{Keys: n.exitK, OnLease: n.publishLease, OnOther: n.dhtAnswer, Ping: func() bool { return true }}
		pool(&n.exitP, "exit", n.exit, cfg.Exit.Hops, cfg.Exit.Hops, max(2, t.Count))
	}
	n.Net, err = vnet.New(n.ctx, vnet.Options{Cfg: cfg, Log: log, Client: n.cli, Svc: n.svc, Exit: n.exit, Resolve: n.Resolve,
		ResolveAddr: n.resolveAddr, PickExit: n.PickExit, Dialer: osnet.Control, Check: n.Check, Self: n.isSelf})
	if err != nil {
		return err
	}
	if err := n.Net.SetServices(cfg.Services); err != nil {
		log.Error("service", "%v", err)
	}
	if cfg.VPN.Mode == "full" {
		n.warmUp(n.ctx)
	}
	adapter := cfg.VPN.Adapter
	if adapter == "auto" {
		adapter = "interface"
		if err := osnet.Driver(); err != nil && cfg.VPN.Mode != "full" { // full mode has no second choice: osnet.Up reports the error
			adapter = "loopback"
			log.Warn("loopback", "%v. Working without driver: .dwaalspoor names get a loopback address", err)
		}
	}
	if seed {
		adapter = "none"
	}
	n.adapter = adapter
	if adapter == "loopback" {
		if err := n.startLoopback(); err != nil && cfg.VPN.Adapter == "auto" { // nobody asked for this mode, so do without it
			log.Warn("loopback", "%v. Only the SOCKS5 proxy works now", err)
			n.adapter = "none"
		} else if err != nil {
			return err
		}
	}
	if cfg.Gateway.Enabled {
		n.gateway = osnet.LANs(cfg.VPN.Interface, cfg.Gateway.Networks)
	}
	if adapter == "interface" {
		up := osnet.Setup{Name: cfg.VPN.Interface, Addr6: n.cliK.Addr(), Full: cfg.VPN.Mode == "full", KillSwitch: cfg.VPN.KillSwitch, ManageDNS: cfg.VPN.ManageDNS}
		for _, x := range cfg.LAN.Reach { // checked in vnet.New
			r, _ := config.ParseReach(x)
			up.Reach = append(up.Reach, r.As)
		}
		for _, l := range osnet.LANs(cfg.VPN.Interface, nil) {
			for _, r := range up.Reach {
				if r.Overlaps(l.Net) {
					log.Warn("tun", "you are in %s yourself, so lan.reach for %s does not work there. Give it another address: see docs/home-network.md", l.Net, r)
				}
			}
		}
		if up.Full && !osnet.Marks {
			log.Warn("tun", "on this system every program can reach the nodes we are connected to around the tunnel, and so can a hostile network: see docs/exit.md")
		}
		for _, l := range n.gateway {
			up.Forward = append(up.Forward, l.Name)
		}
		n.iface, err = osnet.Up(up)
		if err != nil {
			return fmt.Errorf("%w\n(set vpn.adapter to \"none\" to run without a network interface, with only the SOCKS5 proxy)", err)
		}
		if len(n.iface.Upstream) > 0 {
			n.Net.SystemDNS.Store(&n.iface.Upstream)
		}
		if n.iface.NoIPv6 {
			n.Net.NoIPv6.Store(true)
			log.Info("tun", "this system has no IPv6: names resolve to local IPv4 aliases")
		}
		n.Net.Attach(n.iface)
	}
	if err := n.startGateway(); err != nil {
		return err
	}
	n.loops()
	if cfg.VPN.Mode == "full" {
		time.AfterFunc(2*time.Second, func() { n.PickExit() })
	}
	log.Info("node", "started, version %s, udp port %d, participating: %v", Version, n.Link.Port(), cfg.Participate.Enabled)
	return nil
}

// startLoopback opens the driverless mode. Without the rights to change the
// DNS settings of the system it still works for programs that use our DNS
// server or the proxy, so that is a warning and not an error.
func (n *Node) startLoopback() error {
	if err := n.Net.StartLoopback(n.Cfg.VPN.LoopPorts); err != nil {
		return fmt.Errorf("loopback mode: %w", err)
	}
	if !n.Cfg.VPN.ManageDNS {
		return nil
	}
	up, undo, err := osnet.LoopbackDNS()
	if err != nil {
		n.Log.Warn("loopback", "cannot register .dwaalspoor with the system, run as administrator: %v", err)
		return nil
	}
	n.undoDNS = undo
	if len(up) > 0 {
		n.Net.SystemDNS.Store(&up)
	}
	return nil
}

// smallNetwork tells whether we work with less than what is safe, because the
// owner said so.
func (n *Node) smallNetwork() bool {
	if n.TM.MinNodes() >= tunnel.SafeNodes {
		return false
	}
	nodes, _ := n.TM.Available()
	in, out := n.hops()
	return nodes < tunnel.SafeNodes || in < n.Cfg.Tunnels.InHops || out < n.Cfg.Tunnels.OutHops
}

// hops is the number of relays our tunnels really have: the shortest one counts.
func (n *Node) hops() (in, out int) {
	in, out = n.Cfg.Tunnels.InHops, n.Cfg.Tunnels.OutHops
	if n.cliP == nil {
		return
	}
	i, o := n.cliP.Tunnels()
	for _, t := range i {
		in = min(in, len(t.Hops))
	}
	for _, t := range o {
		out = min(out, len(t.Hops))
	}
	return
}

// Check returns an error when there is no point in trying: the network is too
// small and no tunnel is left from better times.
func (n *Node) Check() error {
	if n.TM.Searching() { // give it a moment
		return nil
	}
	return n.tooSmall()
}

func (n *Node) tooSmall() error {
	err := n.TM.Enough()
	if err == nil {
		return nil
	}
	p := n.cliP
	if p == nil {
		p = n.explore
	}
	if in, out := p.Tunnels(); len(in) > 0 && len(out) > 0 {
		return nil
	}
	return err
}

// watchSize logs when the network becomes too small, or large enough again.
func (n *Node) watchSize() {
	if n.TM.Searching() {
		return
	}
	switch err := n.TM.Enough(); {
	case err != nil && !n.small:
		n.small = true
		n.Log.Error("network", "%v. No tunnels are built. This node keeps running, so others can join", err)
	case err == nil && n.small:
		n.small = false
		n.Log.Info("network", "enough nodes again, building tunnels")
	}
	if weak := n.TM.Enough() == nil && n.smallNetwork(); weak != n.weak {
		if n.weak = weak; weak {
			n.Log.Warn("network", "small network, accepted with network.min_nodes = %d: it works, but others can guess who you are", n.TM.MinNodes())
		} else {
			n.Log.Info("network", "the network is large enough now, you can set network.min_nodes back to %d", tunnel.SafeNodes)
		}
	}
}

// mint makes the proof of work for our router identity, once.
func (n *Node) mint() error {
	if b, ok := n.St.Get("pow"); ok && len(b) == 8 {
		n.pow = binary.BigEndian.Uint64(b)
		if cryptox.CheckIdentity(n.rk.Hash[:], n.pow, n.Cfg.Network.PowBits) {
			return nil
		}
	}
	n.Log.Info("node", "creating proof of work for the router identity, this happens once")
	var err error
	if n.pow, err = cryptox.MintIdentity(n.ctx, n.rk.Hash[:], n.Cfg.Network.PowBits); err != nil {
		return err
	}
	return n.St.Put("pow", binary.BigEndian.AppendUint64(nil, n.pow))
}

// sign renews our RouterInfo with everything we currently know about ourselves.
func (n *Node) sign() {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now().Truncate(time.Second)
	if old := n.info.Load(); old != nil && !now.After(old.Published) {
		now = old.Published.Add(time.Second)
	}
	i := &wire.RouterInfo{NetID: n.netID, SigPub: n.rk.Sig.Public(), KEMPub: n.rk.KEM.Public(), PowNonce: n.pow, Published: now, Version: Version}
	if n.Cfg.Participate.Enabled {
		i.Caps = wire.CapRelay
		i.Bandwidth = uint32(min(n.Cfg.Participate.Bandwidth*1000, 4e9))
		for a := range n.confirmed {
			if len(i.Addrs) < wire.MaxAddrs {
				i.Addrs = append(i.Addrs, a)
			}
		}
		sort.Slice(i.Addrs, func(a, b int) bool { // IPv4 first, always in the same order
			x, y := i.Addrs[a], i.Addrs[b]
			if x.Addr().Is4() != y.Addr().Is4() {
				return x.Addr().Is4()
			}
			return x.Compare(y) < 0
		})
		i.Caps |= n.families()
		if len(i.Addrs) > 0 {
			i.Caps |= wire.CapReachable
			n.setSelf(i.Addrs[0])
		} else {
			for _, h := range n.intro {
				if p := n.Link.Peer(h); p != nil && len(i.Introducers) < wire.MaxIntroducers && len(p.Info().Addrs) > 0 {
					// The hole is made in the protocol that we use with the introducer.
					a := p.Info().Addrs[0]
					for _, x := range p.Info().Addrs {
						if x.Addr().Is4() == p.Remote.Addr().Is4() {
							a = x
							break
						}
					}
					i.Introducers = append(i.Introducers, wire.Introducer{Router: h, Addr: a})
				}
			}
		}
		if n.Seed {
			i.Caps |= wire.CapSeed
		}
		if n.roaming.Load() { // still useful in the middle of a tunnel, not as a gateway
			i.Caps |= wire.CapIntermittent
		}
		if n.exitK != nil && len(i.Addrs) > 0 {
			i.Caps |= wire.CapExit
			i.ExitDest = n.exitK.Hash
		}
	}
	i.Sign(n.rk)
	n.info.Store(i)
}

// families are the capability bits for the internet protocols we can use.
func (n *Node) families() (c uint16) {
	if n.Link == nil {
		return 0
	}
	v4, v6 := n.Link.Talks()
	if v4 && (n.Cfg.Dev.AllowPrivate || hasRoute("udp4", "192.0.2.1:9")) {
		c |= wire.CapIPv4
	}
	if v6 && (n.Cfg.Dev.AllowPrivate && n.Cfg.Family() != "auto" || hasRoute("udp6", "[2001:db8::1]:9")) {
		c |= wire.CapIPv6
	}
	return c
}

// isSelf tells whether a is an address that we publish as our own. Behind NAT it
// belongs to the router at home.
func (n *Node) isSelf(a netip.Addr) bool {
	return slices.ContainsFunc(n.info.Load().Addrs, func(x netip.AddrPort) bool { return x.Addr().Unmap() == a })
}

func (n *Node) setSelf(a netip.AddrPort) {
	if n.TM != nil {
		n.TM.SetSelfAddr(a)
	}
}

func (n *Node) announce() {
	n.sign()
	if !n.Cfg.Participate.Enabled {
		return
	}
	b := n.info.Load().Encode()
	for _, p := range n.Link.Peers() {
		go func() {
			ctx, cancel := context.WithTimeout(n.ctx, 8*time.Second)
			defer cancel()
			p.Request(ctx, rpcAnnounce, b)
		}()
	}
}

// Hold keeps the kill switch in place when the node closes for a restart.
func (n *Node) Hold() {
	if n.iface != nil {
		n.iface.Hold = true
	}
}

func (n *Node) Close() {
	if n.cli != nil && n.cliP != nil {
		// Our services and our exit say it too: after a restart the visitors then
		// come back in seconds, and do not wait for an answer that never comes.
		for _, ep := range []*session.Endpoint{n.cli, n.svc, n.exit} {
			if ep != nil {
				ep.Close()
			}
		}
		time.Sleep(50 * time.Millisecond) // let the goodbye leave
	}
	n.stop()
	if n.iface != nil {
		n.iface.Close()
	}
	if n.undoDNS != nil {
		n.undoDNS()
	}
	if n.Net != nil {
		n.Net.Close()
	}
	if n.mapping != nil {
		n.mapping.Release()
	}
	if n.Link != nil {
		n.Link.Close()
	}
	if n.DB != nil {
		n.DB.Save()
	}
	if q := n.Log.Drain(); len(q) > 0 {
		n.St.AddLogs(q)
	}
}

// ------------------------------------------------------------- link.Handler

func (n *Node) Frame(p *link.Peer, kind byte, tunnel uint32, f []byte) {
	if n.tmUp.Load() {
		n.TM.Frame(p, kind, tunnel, f)
	}
}

// needed lists the neighbours whose link must stay open.
func (n *Node) needed() map[ident.Hash]bool {
	u := map[ident.Hash]bool{}
	if n.tmUp.Load() {
		u = n.TM.InUse()
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, h := range n.intro {
		u[h] = true
	}
	return u
}

func (n *Node) PeerUp(p *link.Peer) error {
	if n.DB.Rep(p.Hash).Banned() {
		return errors.New("banned")
	}
	if i := p.Info(); i.Has(wire.CapRelay) {
		if !n.Cfg.Dev.AllowPrivate && netdb.Strange(i, p.Remote.Addr()) {
			n.visit(i)
			return errors.New("it says that it is in another network")
		}
		if err := n.DB.AddRouter(i, p.Remote.Addr()); err != nil {
			return err
		}
	}
	if p.Client {
		n.DB.Touch(p.Hash, true)
	} else {
		n.DB.Back(p.Hash)
	}
	n.mu.Lock()
	f := &n.tested[0]
	if p.Remote.Addr().Is6() {
		f = &n.tested[1]
	}
	first := !*f
	*f = true
	n.mu.Unlock()
	if first { // now this protocol can be tested, do not wait for the next round
		n.Kick()
	}
	return nil
}

// visit looks whether a router is where it says it is. When it is, that gives us
// the link that we refused before. A router that gives a false address gets no
// links, so with one computer nobody can seem to be in many networks.
func (n *Node) visit(i *wire.RouterInfo) {
	if !n.tmUp.Load() || !n.visits.Allow(1) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		defer cancel()
		if _, err := n.Link.Connect(ctx, link.Target{Hash: i.Hash(), Addrs: i.Addrs}); err != nil && ctx.Err() == nil {
			n.DB.Touch(i.Hash(), false)
		}
	}()
}

func (n *Node) PeerDown(p *link.Peer) {
	if p.Left() {
		n.DB.Avoid(p.Hash)
	}
	if n.tmUp.Load() {
		n.TM.PeerDown(p.Hash)
		if p.Left() {
			n.TM.PeerLeft(p.Hash)
		}
	}
	n.mu.Lock()
	lost := slices.Contains(n.intro, p.Hash)
	n.mu.Unlock()
	if lost {
		n.Kick()
	}
}

func (n *Node) Kick() {
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

func (n *Node) Request(ctx context.Context, p *link.Peer, typ byte, b []byte) ([]byte, error) {
	if typ == tunnel.RPCBuild {
		if !n.tmUp.Load() {
			return nil, link.ErrRefused
		}
		return n.TM.HandleBuild(ctx, p, b)
	}
	if !n.slow.Allow(p.Hash, 1) || typ == rpcPeers && !(n.handRange.Allow(link.Range(p.Remote.Addr()), 1) && n.handOut.Allow(1)) {
		return nil, link.ErrRefused
	}
	switch typ {
	case rpcPeers:
		// One network range sees the same 24 routers for an hour. That is plenty
		// to join, and it makes mapping the whole network slow work.
		key := sha256.Sum256(append(append([]byte(link.Range(p.Remote.Addr())), n.secret...), time.Now().Format("2006010215")...))
		l := n.DB.Closest(key, 24)
		rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
		l = l[:min(6, len(l))]
		l = append(l, n.DB.Random(2, nil)...)
		w := &wire.Writer{}
		w.U8(uint8(len(l)))
		for _, e := range l {
			w.Bytes(e.Info.Encode())
		}
		return w.B, nil
	case rpcAnnounce:
		i, err := wire.DecodeRouterInfo(b)
		if err != nil || i.Hash() != p.Hash { // only about yourself
			return nil, link.ErrRefused
		}
		if i.Has(wire.CapRelay) && !n.Cfg.Dev.AllowPrivate && netdb.Strange(i, p.Remote.Addr()) {
			return nil, link.ErrRefused
		}
		p.SetInfo(i)
		if i.Has(wire.CapRelay) {
			return nil, n.DB.AddRouter(i, p.Remote.Addr())
		}
		return nil, nil
	case rpcOpinions:
		if len(b) == 0 || len(b) > 64*32 || len(b)%32 != 0 {
			return nil, link.ErrRefused
		}
		out := make([]byte, 0, 64)
		for i := 0; i < len(b); i += 32 {
			o := uint8(0)
			if e := n.DB.Get(ident.Hash(b[i : i+32])); e != nil {
				o = e.Rep.Opinion()
			}
			out = append(out, o)
		}
		return out, nil
	}
	return nil, link.ErrRefused
}

// ------------------------------------------------------ DHT through tunnels

const msgDHT = 9

// askDHT looks something up. That goes through our exploratory tunnels.
func (n *Node) askDHT(ctx context.Context, to *wire.RouterInfo, msg []byte) ([]byte, error) {
	return n.askVia(ctx, n.explore, to, msg)
}

// asker is askDHT for the owner of a destination: everything that has to do with
// its record goes through its own tunnels. The router that answers sees where the
// answer goes. Would that be the same entrance as for our questions, it could see
// what the owner of a service looks for, and which service belongs to which exit.
func (n *Node) asker(p *tunnel.Pool) netdb.Asker {
	return func(ctx context.Context, to *wire.RouterInfo, msg []byte) ([]byte, error) {
		return n.askVia(ctx, p, to, msg)
	}
}

// askVia sends a sealed question through one of our tunnels. The relay at the end
// of the tunnel cannot read it, the router that answers does not know who asked.
func (n *Node) askVia(ctx context.Context, via *tunnel.Pool, to *wire.RouterInfo, msg []byte) ([]byte, error) {
	if err := via.Ready(ctx); err != nil {
		return nil, err
	}
	a := &ask{key: cryptox.Random(32), ch: make(chan []byte, 2)}
	id := cryptox.RandomUint64()
	n.mu.Lock()
	n.pending[id] = a
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		delete(n.pending, id)
		n.mu.Unlock()
	}()
	for range 3 {
		l := via.Leases()
		out := via.Outbound(nil, to.Addrs...)
		if len(l) > 0 && out != nil {
			w := &wire.Writer{}
			w.Bytes(wire.EncodeLeases(l[rand.IntN(len(l)):][:1])).Raw(a.key).U64(id).Raw(msg)
			box, err := cryptox.SealTo(to.KEMPub, "dht-request", w.B)
			if err != nil {
				return nil, err
			}
			fr, err := session.Fragments(box)
			if err != nil {
				return nil, err
			}
			var addr netip.AddrPort // not for us, but for the relay at the end of our tunnel
			if e := out.End(); e != nil {
				addr = e.Address(to.Addrs)
			}
			if !addr.IsValid() && len(to.Addrs) > 0 {
				addr = to.Addrs[0]
			}
			for _, f := range fr {
				out.Send(to.Hash(), addr, 0, f)
			}
		}
		select {
		case b := <-a.ch:
			return b, nil
		case <-time.After(2500 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("dht: no answer")
}

func (n *Node) dhtAnswer(typ byte, m []byte) {
	if typ != msgDHT || len(m) < 8 {
		return
	}
	n.mu.Lock()
	a := n.pending[binary.BigEndian.Uint64(m)]
	n.mu.Unlock()
	if a == nil {
		return
	}
	if b, err := cryptox.OpenWithKey(a.key, m[8:], nil); err == nil {
		select {
		case a.ch <- b:
		default:
		}
	}
}

// routerPacket is the server side: a sealed question from an unknown sender.
func (n *Node) routerPacket(b []byte) {
	if b[0] != 2 { // only fragments
		return
	}
	m := n.routerIn.Add(b)
	if m == nil || !n.dhtLimit.Allow(1) {
		return
	}
	go func() {
		defer n.Log.Survive("dht")
		p, err := n.rk.KEM.OpenFrom("dht-request", m)
		if err != nil {
			return
		}
		r := &wire.Reader{B: p}
		lb, key, id := r.Bytes(1024), r.Raw(32), r.U64()
		if r.Err != nil {
			return
		}
		l, err := wire.DecodeLeases(lb)
		if err != nil || len(l) == 0 {
			return
		}
		ans := n.DB.Handle(r.B)
		if ans == nil {
			return
		}
		fr, err := session.Fragments((&wire.Writer{}).U8(msgDHT).U64(id).Raw(cryptox.SealWithKey(key, ans, nil)).B)
		if err != nil {
			return
		}
		n.TM.Deliver(l[0], fr...)
	}()
}

// ------------------------------------------------------------------- leases

func (n *Node) publishLease(ls *wire.LeaseSet) {
	n.St.Put("published-"+ls.Hash().String(), binary.BigEndian.AppendUint64(nil, uint64(ls.Published.Unix())))
	n.publish(ls.Hash(), netdb.KindLease, wire.LeaseKey(ident.Addr(ls.Hash())), ls.Encode())
}

func (n *Node) publish(id ident.Hash, kind uint8, key ident.Hash, rec []byte) {
	n.mu.Lock()
	// A new one, also when the old one is still on its way: a router that does not
	// answer can keep that busy for seconds, and what it carries is out of date.
	n.published[id] = &publication{kind: kind, key: key, rec: rec}
	n.mu.Unlock()
	go n.flushPublications()
}

// flushPublications stores what is new, and again what plan says.
func (n *Node) flushPublications() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, p := range n.published {
		via := n.svcP
		if n.exitK != nil && id == n.exitK.Hash {
			via = n.exitP
		}
		if via == nil || p.busy || time.Since(p.at) < p.pause { // without a pool: we are still starting
			continue
		}
		p.busy, p.at = true, time.Now()
		kind, key, rec := p.kind, p.key, p.rec
		go func() {
			ctx, cancel := context.WithTimeout(n.ctx, 25*time.Second)
			defer cancel()
			c := n.DB.Store(ctx, n.asker(via), kind, key, rec)
			n.mu.Lock()
			p.plan(c)
			p.busy = false
			current := n.published[id] == p
			n.mu.Unlock()
			if c > 0 || !current {
				return
			}
			n.Log.Debug("dht", "record not stored yet, trying again")
			// Perhaps the network has one that says it is newer, for example because
			// we are a restored backup. Then only a new date helps.
			for _, ep := range []*session.Endpoint{n.svc, n.exit} {
				if kind == netdb.KindLease && ep != nil && ep.Keys.Hash == id && ctx.Err() == nil {
					ep.Publish(ep.Pool.Leases())
				}
			}
		}()
	}
}

// leaseSet finds the entrances of a destination.
func (n *Node) leaseSet(ctx context.Context, h ident.Hash, fresh bool) (*wire.LeaseSet, error) {
	n.mu.Lock()
	c := n.leases[h]
	n.mu.Unlock()
	if c != nil && !fresh && time.Since(c.at) < 3*time.Minute && time.Until(c.ls.Expires()) > 30*time.Second {
		return c.ls, nil
	}
	return n.findLease(ctx, ident.Addr(h), fresh, func(l *wire.LeaseSet) bool { return l.Hash() == h })
}

// forgetLease: after a goodbye the known entrances lead nowhere.
func (n *Node) forgetLease(h ident.Hash) {
	n.mu.Lock()
	delete(n.leases, h)
	n.mu.Unlock()
}

func (n *Node) findLease(ctx context.Context, a netip.Addr, all bool, ok func(*wire.LeaseSet) bool) (*wire.LeaseSet, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var best *wire.LeaseSet
	good := 0
	check := func(v []byte) bool {
		l, err := wire.DecodeLeaseSet(v, time.Now())
		if err != nil || !ok(l) || ident.Addr(l.Hash()) != a {
			return false
		}
		if best == nil || l.Published.After(best.Published) {
			best = l
		}
		// To find the newest one we ask more than one router. But whoever has gone
		// away must not keep us waiting.
		if good++; good == 1 {
			time.AfterFunc(1200*time.Millisecond, cancel)
		}
		return !all || good >= 4
	}
	n.DB.Lookup(ctx, n.askDHT, netdb.KindLease, wire.LeaseKey(a), check)
	if best == nil {
		return nil, errors.New("destination not found, it may be offline")
	}
	n.mu.Lock()
	if len(n.leases) > 5000 {
		clear(n.leases)
	}
	n.leases[best.Hash()] = &cachedLease{best, time.Now()}
	n.mu.Unlock()
	return best, nil
}

func (n *Node) resolveAddr(ctx context.Context, a netip.Addr) (ident.Hash, error) {
	l, err := n.findLease(ctx, a, false, func(*wire.LeaseSet) bool { return true })
	if err != nil {
		return ident.Hash{}, err
	}
	return l.Hash(), nil
}

// ------------------------------------------------------------------- names

// Resolve turns a hash or a chosen name into a destination.
func (n *Node) Resolve(ctx context.Context, s string) (ident.Hash, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if h, err := ident.ParseHash(s[strings.LastIndexByte(strings.TrimSuffix(s, "."+ident.TLD), '.')+1:]); err == nil {
		return h, nil // also sub.<hash>.dwaalspoor
	}
	name, err := ident.CleanName(s)
	if err != nil {
		return ident.Hash{}, err
	}
	if own, err := ident.CleanName(n.Cfg.Node.Hostname); err == nil && own == name {
		return n.svcK.Hash, nil
	}
	book, _ := n.St.Book()
	for _, e := range book {
		if e.Name == name {
			h, err := ident.ParseHash(e.Hash)
			if err == nil && e.Source == "network" && time.Since(e.Added) > 24*time.Hour {
				go n.recheck(name, h)
			}
			return h, err
		}
	}
	if err := n.tooSmall(); err != nil { // "not found" would be the wrong story
		return ident.Hash{}, err
	}
	rec, err := n.lookupName(ctx, n.askDHT, name)
	if err != nil {
		return ident.Hash{}, err
	}
	// Trust on first use: from now on this name means this hash, whatever the
	// network says later.
	n.St.BookSet(store.BookEntry{Name: name, Hash: rec.Dest().String(), Source: "network", Added: time.Now()})
	return rec.Dest(), nil
}

func (n *Node) lookupName(ctx context.Context, ask netdb.Asker, name string) (*wire.NameRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	r, err := netdb.Consensus(name, n.DB.Lookup(ctx, ask, netdb.KindName, wire.NameKey(name), nil), time.Now())
	if errors.Is(err, netdb.ErrDisagree) {
		n.conflicts.Add(1)
	}
	return r, err
}

// recheck warns when the network now gives another answer than the pinned one.
func (n *Node) recheck(name string, h ident.Hash) {
	ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
	defer cancel()
	r, err := n.lookupName(ctx, n.askDHT, name)
	if err != nil {
		return
	}
	if r.Dest() != h {
		n.conflicts.Add(1)
		n.Log.Warn("names", "%s.dwaalspoor now has another owner in the network. Keeping the pinned address. Remove it with \"name forget\" if you trust the change.", name)
		return
	}
	n.St.BookSet(store.BookEntry{Name: name, Hash: h.String(), Source: "network", Added: time.Now()})
}

func (n *Node) setName(name, status string, copies int) {
	n.mu.Lock()
	n.nameState = NameState{name, status, copies}
	n.mu.Unlock()
}
func (n *Node) Name() NameState {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.nameState
}

// claimName registers or renews our chosen name.
func (n *Node) claimName(ctx context.Context) error {
	if n.Cfg.Node.Hostname == "" || !n.Cfg.Node.Publish || n.Seed {
		n.setName("", "", 0)
		return nil
	}
	name, err := ident.CleanName(n.Cfg.Node.Hostname)
	if err != nil {
		n.setName(n.Cfg.Node.Hostname, "failed", 0)
		return err
	}
	now, ask := time.Now().Truncate(time.Second), n.asker(n.svcP)
	var rec *wire.NameRecord
	if b, ok := n.St.Get("name-record"); ok {
		if r, err := wire.DecodeNameRecord(b, now); err == nil && r.Name == name && r.Dest() == n.svcK.Hash {
			rec = r
		}
	}
	if rec == nil {
		n.setName(name, "working", 0)
		if r, err := n.lookupName(ctx, ask, name); err == nil && r.Dest() != n.svcK.Hash {
			n.setName(name, "taken", 0)
			return fmt.Errorf("the name %s is already taken", name)
		}
		nonce, err := cryptox.Hashcash(ctx, wire.NameSubject(name, n.svcK.Hash), wire.NameDifficulty(name))
		if err != nil {
			return err
		}
		rec = &wire.NameRecord{Name: name, SigPub: n.svcK.Sig.Public(), KEMPub: n.svcK.KEM.Public(), Registered: now, Renewed: now, Nonce: nonce}
		rec.Sign(n.svcK)
	} else if now.Sub(rec.Renewed) > 24*time.Hour {
		rec.Renewed = now
		rec.Sign(n.svcK)
	}
	n.St.Put("name-record", rec.Encode())
	key := wire.NameKey(name)
	copies := n.DB.Store(ctx, ask, netdb.KindName, key, rec.Encode())
	if copies == 0 {
		n.setName(name, "failed", 0)
		return errors.New("name not stored yet")
	}
	r, err := n.lookupName(ctx, ask, name)
	if err == nil && r.Dest() != n.svcK.Hash {
		n.setName(name, "taken", copies)
		return fmt.Errorf("the name %s is already taken", name)
	}
	n.publish(key, netdb.KindName, key, rec.Encode())
	if err != nil { // we do not know enough routers yet, but each time we meet more of those that visitors ask
		n.setName(name, "working", copies)
		return fmt.Errorf("the name %s cannot be found yet: %w", name, err)
	}
	n.setName(name, "active", copies)
	return nil
}

// -------------------------------------------------------------------- exit

// PickExit returns the exit for clearnet traffic. The choice stays the same as
// long as it works: every change breaks open connections. own means a node of
// the owner, which lets us in because it knows our name (exit.allow there).
func (n *Node) PickExit() (h ident.Hash, own, ok bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.exitHash.IsZero() {
		return n.exitHash, n.exitOwn, true
	}
	if e := n.Cfg.VPN.Exit; e != "auto" {
		if h, err := ident.ParseHash(e); err == nil {
			public := false // the address of a public exit says so itself
			for _, x := range n.DB.Entries() {
				public = public || x.Info.Has(wire.CapExit) && x.Info.ExitDest == h
			}
			if !public && time.Since(n.started) < 10*time.Second && n.DB.Len() == 0 {
				return ident.Hash{}, false, false // we know nobody yet
			}
			n.exitHash, n.exitOwn = h, !public
			return h, !public, true
		}
		if !n.exitAsked.IsZero() && time.Since(n.exitAsked) < 5*time.Second {
			return ident.Hash{}, false, false
		}
		n.exitAsked = time.Now()
		go func() {
			ctx, cancel := context.WithTimeout(n.ctx, 20*time.Second)
			defer cancel()
			if h, err := n.Resolve(ctx, e); err == nil {
				n.mu.Lock()
				if n.Cfg.VPN.Exit == e {
					n.exitHash, n.exitOwn = h, true
				}
				n.mu.Unlock()
			}
		}()
		return ident.Hash{}, false, false
	}
	now := time.Now()
	usable := func(e *netdb.Entry) bool {
		x := e.Info.ExitDest
		return e.Info.Has(wire.CapExit) && !x.IsZero() && (n.exitK == nil || x != n.exitK.Hash)
	}
	e := n.DB.Pick(func(e *netdb.Entry) bool { return usable(e) && now.After(n.badExit[e.Info.ExitDest]) })
	if e == nil { // all of them failed, maybe because of our own connection: try again, rather than no internet for minutes
		e = n.DB.Pick(usable)
	}
	if e == nil {
		return ident.Hash{}, false, false
	}
	n.exitHash, n.exitOwn = e.Info.ExitDest, false
	return n.exitHash, false, true
}

func (n *Node) exitFailed(h ident.Hash) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if h == n.exitHash && n.Cfg.VPN.Exit == "auto" {
		n.badExit[h] = time.Now().Add(5 * time.Minute)
		n.exitHash = ident.Hash{}
		n.Log.Warn("exit", "exit does not answer, choosing another one")
	}
}

// startGateway opens our interface for other devices on the local network.
func (n *Node) startGateway() error {
	if !n.Cfg.Gateway.Enabled {
		return nil
	}
	switch {
	case !osnet.CanForward:
		return errors.New("the gateway only works on Linux")
	case n.iface == nil:
		return errors.New("the gateway needs a network interface: run as root, with vpn.adapter on auto or interface")
	case len(n.gateway) == 0:
		return errors.New("the gateway found no private network on this computer")
	}
	var nets []netip.Prefix
	for _, l := range n.gateway {
		nets = append(nets, l.Net)
		n.Log.Info("gateway", "devices in %s can use this node", l.Net)
	}
	return n.Net.StartGateway(nets)
}
