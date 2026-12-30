package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/osnet"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/tunnel"
	"dwaalspoor-vpn/internal/vnet"
	"dwaalspoor-vpn/internal/wire"
)

// This file is what the CLI, the GUI and the MCP server may ask of a node.

type Status struct {
	Version       string    `json:"version"`
	Uptime        int64     `json:"uptime_seconds"`
	Router        string    `json:"router"`
	Address       string    `json:"address"` // <hash>.dwaalspoor
	IPv6          string    `json:"ipv6"`
	ClientIPv6    string    `json:"client_ipv6"`
	ClientAddress string    `json:"client_address"` // who we are to services we visit
	Name          NameState `json:"name"`
	Port          int       `json:"udp_port"`
	Participating bool      `json:"participating"`
	Bandwidth     float64   `json:"bandwidth_mbit"`
	Reachable     string    `json:"reachable"` // yes, introducers, no, checking, client
	Mapping       string    `json:"port_mapping"`
	UPnP          bool      `json:"upnp"`
	Peers         int       `json:"peers"`
	Known         int       `json:"known_routers"`
	Tunnels       int       `json:"own_tunnels"`
	Relayed       int       `json:"relayed_tunnels"`
	Ready         bool      `json:"ready"`
	Light         string    `json:"light"`   // green, orange or red: can others reach us?
	State         string    `json:"state"`   // ready, connecting or error
	Problem       string    `json:"problem"` // code, see below; the CLI and GUI translate it
	Available     int       `json:"available_nodes"`
	Needed        int       `json:"needed_nodes"`
	Networks      int       `json:"available_networks"` // different networks these nodes are in
	NeedNets      int       `json:"needed_networks"`
	Small         bool      `json:"small_network"` // it works, but only because network.min_nodes is low
	Reseed        string    `json:"reseed"`
	Family        string    `json:"family"` // auto, ipv4 or ipv6
	InHops        int       `json:"inbound_hops"`
	OutHops       int       `json:"outbound_hops"`
	Rate          Rates     `json:"rate"`
	TotalUp       uint64    `json:"total_up"`
	TotalDown     uint64    `json:"total_down"`
	TotalRelay    uint64    `json:"total_relay"`
	Mode          string    `json:"mode"` // split, full, socks
	Interface     string    `json:"interface"`
	Socks         string    `json:"socks"`
	Exit          string    `json:"exit"`
	IsExit        bool      `json:"is_exit"`
	IsSeed        bool      `json:"is_seed"`
	Sessions      int       `json:"sessions"`
	Services      int       `json:"services"`
	StoredLeases  int       `json:"stored_leases"`
	StoredNames   int       `json:"stored_names"`
	Blocked       uint64    `json:"blocked_packets"`
	Replayed      uint64    `json:"replayed_cells"`
	Corrupt       uint64    `json:"corrupt_cells"`
	Throttled     uint64    `json:"throttled_cells"`
	Refused       uint64    `json:"refused_connections"`
	Warnings      uint64    `json:"warnings"`
	Errors        uint64    `json:"errors"`
	Guarded       bool      `json:"kill_switch"`     // it is really there, not only switched on
	Exits         int       `json:"known_exits"`     // public ones
	OwnExit       bool      `json:"own_exit"`        // the exit is a node of the owner
	FullProblem   string    `json:"full_problem"`    // why full mode is not possible here: rights, tun or driver
	Gateway       bool      `json:"gateway"`         // other devices can use this node
	Devices       int       `json:"gateway_devices"` // and this many do
	NeedRestart   bool      `json:"restart_needed"`  // a changed setting waits for a restart
	Update        string    `json:"update"`          // a newer version of this program, if there is one
}

func (n *Node) Status() Status {
	relayed, own := n.TM.Counts()
	leases, names := n.DB.Stored()
	cnt := n.Log.Counts()
	n.mu.Lock()
	ownExit := n.exitOwn && !n.exitHash.IsZero()
	rerr := n.reseedErr
	update := n.newest
	if !n.Cfg.Node.Updates || !Newer(update, Version) {
		update = ""
	}
	rate, exit, reach, intro, m, checked := n.rate, n.exitHash, len(n.confirmed) > 0, len(n.intro), n.mapping, n.checked
	n.mu.Unlock()
	n.cfgMu.Lock()
	restart := len(n.changed) > 0 || n.Waiting.Load()
	n.cfgMu.Unlock()
	s := Status{Version: Version, Update: update, NeedRestart: restart, Uptime: int64(time.Since(n.started).Seconds()), Router: n.rk.Hash.String(), Address: n.svcK.Hash.String() + "." + ident.TLD,
		IPv6: n.svcK.Addr().String(), ClientIPv6: n.cliK.Addr().String(), ClientAddress: n.cliK.Hash.String() + "." + ident.TLD, Name: n.Name(), Port: n.Link.Port(), Participating: n.Cfg.Participate.Enabled,
		Bandwidth: n.Cfg.Participate.Bandwidth, Peers: len(n.Link.Peers()), Known: n.DB.Len(), Tunnels: own, Relayed: relayed,
		InHops: n.Cfg.Tunnels.InHops, OutHops: n.Cfg.Tunnels.OutHops, Rate: rate, TotalUp: n.Link.Out.Load(), TotalDown: n.Link.In.Load(),
		TotalRelay: n.TM.Relayed.Load(), Mode: n.Cfg.VPN.Mode, IsExit: n.exitK != nil, IsSeed: n.Seed, Services: len(n.Cfg.Services),
		StoredLeases: leases, StoredNames: names, Replayed: n.TM.Replayed.Load(), Corrupt: n.TM.Corrupt.Load(), Throttled: n.TM.Throttled.Load(),
		Refused: n.Link.Dropped.Load() + n.svc.Refused.Load(), Warnings: cnt[2], Errors: cnt[3], Sessions: len(n.cli.Sessions()) + len(n.svc.Sessions())}
	s.Exits, s.FullProblem = len(n.Exits()), fullProblem()
	if n.Net != nil {
		s.Gateway, s.Devices = n.Cfg.Gateway.Enabled && n.iface != nil, n.Net.Devices()
	}
	if n.iface != nil {
		s.Interface, s.Guarded = n.Cfg.VPN.Interface, n.iface.Guarded
	} else if n.adapter == "loopback" {
		s.Mode = "loopback"
	} else {
		s.Mode = "socks"
	}
	if n.Cfg.Socks.Enabled && !n.Seed {
		s.Socks = n.Cfg.Socks.Listen
	}
	if n.Net != nil {
		s.Blocked = n.Net.Blocked.Load()
	}
	s.OwnExit = ownExit
	s.UPnP, s.Reseed, s.Family = n.upnp.Load(), n.Cfg.Network.Reseed, n.Cfg.Family()
	if m != nil {
		s.Mapping = m.Method
	}
	if !exit.IsZero() {
		s.Exit = exit.String() + "." + ident.TLD
	}
	switch {
	case !n.Cfg.Participate.Enabled:
		s.Reachable = "client"
	case reach:
		s.Reachable = "yes"
	case intro > 0:
		s.Reachable = "introducers"
	case checked < 3:
		s.Reachable = "checking"
	default:
		s.Reachable = "no"
	}
	p := n.cliP
	if p == nil {
		p = n.explore
	}
	in, out := p.Tunnels()
	s.Ready = len(in) > 0 && len(out) > 0
	s.InHops, s.OutHops = n.hops()
	s.Small = n.smallNetwork()
	s.Available, s.Networks = n.TM.Available()
	s.Needed, s.NeedNets = n.TM.MinNodes(), max(n.Cfg.Tunnels.InHops, n.Cfg.Tunnels.OutHops)
	var short *tunnel.TooFewError
	few := errors.As(n.TM.Enough(), &short)
	switch {
	case few && !n.TM.Searching():
		// Also when old tunnels still work: they are about to expire.
		s.State, s.Problem = "error", "few_nodes"
		if short.Networks {
			s.Problem = "few_networks"
		}
		if s.Peers == 0 && len(n.Cfg.Network.Seeds) == 0 && !n.Seed {
			if n.Cfg.Network.Reseed == "" {
				s.Problem = "no_seeds"
			} else if rerr != nil {
				s.Problem = "reseed"
			}
		}
	case s.Ready:
		s.State = "ready"
	default:
		s.State, s.Problem = "connecting", "building"
		if s.Peers == 0 {
			s.Problem = "no_connection"
		} else if few {
			s.Problem = "searching"
		}
	}
	switch {
	case s.State == "error" || s.Reachable == "no":
		s.Light = "red"
	case s.State == "ready" && s.Reachable == "yes":
		s.Light = "green"
	default: // connecting, behind NAT with introducers, or client only
		s.Light = "orange"
	}
	return s
}

func fullProblem() string {
	switch err := osnet.Ready(); {
	case err == nil:
		return ""
	case errors.Is(err, osnet.ErrRights):
		return "rights"
	case errors.Is(err, osnet.ErrTUN):
		return "tun"
	}
	return "driver"
}

type Peer struct {
	Hash      string  `json:"hash"`
	Score     float64 `json:"score"`
	Direct    float64 `json:"direct"`
	Age       float64 `json:"age"`
	Reach     float64 `json:"reach"`
	Consensus float64 `json:"consensus"`
	Votes     int     `json:"votes"`
	Days      float64 `json:"known_days"`
	Seen      int64   `json:"last_seen"`
	Connected bool    `json:"connected"`
	RTT       float64 `json:"rtt_ms"`
	Bandwidth uint32  `json:"bandwidth_kbit"`
	Caps      string  `json:"caps"`
	Network   string  `json:"network"`
	Version   string  `json:"version"`
	Banned    string  `json:"banned"`
}

func caps(c uint16) string {
	var l []string
	for _, x := range []struct {
		c uint16
		n string
	}{{wire.CapRelay, "relay"}, {wire.CapReachable, "reachable"}, {wire.CapExit, "exit"}, {wire.CapSeed, "seed"}, {wire.CapIntermittent, "intermittent"}} {
		if c&x.c != 0 {
			l = append(l, x.n)
		}
	}
	return strings.Join(l, ",")
}

func (n *Node) Peers() []Peer {
	out := []Peer{}
	now := time.Now()
	for _, e := range n.DB.Entries() {
		p := e.Rep.Parts(now)
		x := Peer{Hash: e.Info.Hash().String(), Score: p.Score, Direct: p.Direct, Age: p.Age, Reach: p.Reach, Consensus: p.Consensus, Votes: p.Votes,
			Days: now.Sub(e.Rep.First).Hours() / 24, Seen: e.Seen.Unix(), Bandwidth: e.Info.Bandwidth, Caps: caps(e.Info.Caps), Network: e.Range(), Version: e.Info.Version}
		if p.Banned {
			x.Banned = p.Reason
		}
		if l := n.Link.Peer(e.Info.Hash()); l != nil {
			x.Connected, x.RTT = true, float64(l.RTT().Microseconds())/1000
		}
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

type PingResult struct {
	Target string    `json:"target"`
	Hash   string    `json:"hash"`
	RTT    []float64 `json:"rtt_ms"` // -1 means lost
	Setup  float64   `json:"setup_ms"`
	Relays int       `json:"own_relays"`
}

// Ping measures the round trip through both tunnels. The target learns that a
// destination pinged it, not where it is.
func (n *Node) Ping(ctx context.Context, target string, count int) (*PingResult, error) {
	if err := n.Check(); err != nil {
		return nil, err
	}
	h, err := n.Resolve(ctx, target)
	if err != nil {
		return nil, err
	}
	hin, hout := n.hops()
	r := &PingResult{Target: target, Hash: h.String(), Relays: hin + hout}
	st := time.Now()
	s, err := n.cli.Session(ctx, h)
	if err != nil {
		return nil, err
	}
	r.Setup = ms(time.Since(st))
	for i := range min(max(count, 1), 20) {
		if i > 0 {
			select {
			case <-time.After(300 * time.Millisecond):
			case <-ctx.Done():
				return r, nil
			}
		}
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		d, err := s.PingOnce(c)
		cancel()
		if err != nil {
			r.RTT = append(r.RTT, -1)
		} else {
			r.RTT = append(r.RTT, ms(d))
		}
	}
	return r, nil
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

type TraceHop struct {
	N       int       `json:"n"`
	Router  string    `json:"router"`
	Network string    `json:"network"`
	Score   float64   `json:"score"`
	RTT     []float64 `json:"rtt_ms"`
}
type TraceResult struct {
	Target string     `json:"target"`
	Hash   string     `json:"hash"`
	Hops   []TraceHop `json:"hops"` // our own relays: the only ones we may know
	End    []float64  `json:"end_rtt_ms"`
}

// Trace shows our half of the route. The other half belongs to the target,
// and nobody outside it can see that. That is the point of this network.
func (n *Node) Trace(ctx context.Context, target string) (*TraceResult, error) {
	if err := n.Check(); err != nil {
		return nil, err
	}
	h, err := n.Resolve(ctx, target)
	if err != nil {
		return nil, err
	}
	p := n.cliP
	if p == nil {
		p = n.explore
	}
	if err := p.Ready(ctx); err != nil {
		return nil, err
	}
	var hops []tunnel.TraceHop
	for try := 0; ; try++ {
		if hops, err = p.Trace(ctx, 3); err == nil {
			break
		}
		if try == 3 || ctx.Err() != nil {
			return nil, err
		}
	}
	r := &TraceResult{Target: target, Hash: h.String(), Hops: []TraceHop{}}
	for i, x := range hops {
		t := TraceHop{N: i + 1, Router: x.Router.Short(), Network: x.Range, Score: x.Score}
		for _, d := range x.RTT {
			if d < 0 {
				t.RTT = append(t.RTT, -1)
			} else {
				t.RTT = append(t.RTT, ms(d))
			}
		}
		r.Hops = append(r.Hops, t)
	}
	if pr, err := n.Ping(ctx, h.String(), 3); err == nil {
		r.End = pr.RTT
	}
	return r, nil
}

// ---------------------------------------------------------------- settings

func (n *Node) forbiddenTarget(t string) error {
	h, port, err := net.SplitHostPort(t)
	if err != nil {
		return err
	}
	for _, own := range []string{n.Cfg.Control.Listen, n.Cfg.Socks.Listen} {
		_, p, _ := net.SplitHostPort(own)
		ip, e := netip.ParseAddr(h)
		if p == port && (h == "localhost" || e == nil && (ip.IsLoopback() || ip.IsUnspecified())) {
			return errors.New("the control port and the proxy of this node cannot be exposed")
		}
	}
	return nil
}

func (n *Node) Services() []config.Service {
	n.cfgMu.Lock()
	defer n.cfgMu.Unlock()
	return append([]config.Service{}, n.Cfg.Services...)
}

func (n *Node) AddService(s config.Service) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if err := n.forbiddenTarget(s.Target); err != nil {
		return err
	}
	for _, a := range s.Allow {
		if _, err := ident.ParseHash(a); err != nil {
			if _, err := ident.CleanName(a); err != nil {
				return fmt.Errorf("allow %q: %w", a, err)
			}
		}
	}
	if s.Name == "" {
		s.Name = s.Proto + "-" + strconv.Itoa(s.Port)
	}
	n.cfgMu.Lock()
	defer n.cfgMu.Unlock()
	old := n.Cfg.Services
	n.Cfg.Services = append(slices.DeleteFunc(slices.Clone(old), func(x config.Service) bool { return x.Name == s.Name }), s)
	return n.applyServices(old)
}

func (n *Node) RemoveService(name string) error {
	n.cfgMu.Lock()
	defer n.cfgMu.Unlock()
	old := n.Cfg.Services
	l := slices.DeleteFunc(slices.Clone(old), func(x config.Service) bool { return x.Name == name })
	if len(l) == len(old) {
		return fmt.Errorf("no service called %q", name)
	}
	n.Cfg.Services = l
	return n.applyServices(old)
}

func (n *Node) applyServices(old []config.Service) error {
	err := n.Cfg.Validate()
	if err == nil {
		if err = n.Net.SetServices(n.Cfg.Services); err == nil {
			// Not n.Cfg.Save(): the file can hold settings that wait for a restart,
			// and n.Cfg can hold choices from the command line, for this run only.
			var disk *config.Config
			if disk, err = config.Load(n.dir()); err == nil {
				disk.Services = n.Cfg.Services
				err = disk.Save()
			}
		}
	}
	if err != nil {
		n.Cfg.Services = old
		err = errors.Join(err, n.Net.SetServices(old)) // not silent: then a service is down
	}
	return err
}

// live lists settings that work without a restart.
var live = map[string]bool{"participate.bandwidth_mbit": true, "participate.max_tunnels": true, "storage.keep_days": true, "storage.keep_rows": true, "storage.audit_days": true, "vpn.exit": true,
	"listen.upnp": true, "network.min_nodes": true, "node.answer_ping": true, "node.language": true, "node.update_check": true, "mcp.scopes": true, "mcp.enabled": true, "exit.block_ports": true, "exit.max_flows_per_client": true}

func (n *Node) dir() string { return strings.TrimSuffix(n.Cfg.Path(), "config.toml") }

// Live tells whether a setting works without a restart.
func Live(key string) bool { return live[key] }

// Changed lists the settings that wait for a restart, with the values this node
// runs with. Putting them back is the way out when the restart fails.
func (n *Node) Changed() map[string]string {
	n.cfgMu.Lock()
	defer n.cfgMu.Unlock()
	return maps.Clone(n.changed)
}

// SetConfig stores a setting. restart tells whether it needs a restart.
func (n *Node) SetConfig(key, val string) (restart bool, err error) {
	n.cfgMu.Lock()
	defer n.cfgMu.Unlock()
	disk, err := config.Load(n.dir())
	if err != nil {
		return false, err
	}
	was := disk.Text(key)
	if err := disk.Set(key, val); err != nil {
		return false, err
	}
	if key == "node.hostname" && val != "" {
		if _, err := ident.CleanName(val); err != nil {
			return false, err
		}
	}
	if err := disk.Save(); err != nil {
		return false, err
	}
	if live[key] {
		n.mu.Lock() // PickExit reads vpn.exit
		err := n.Cfg.Set(key, val)
		if key == "vpn.exit" {
			n.exitHash, n.exitOwn, n.exitAsked = ident.Hash{}, false, time.Time{}
		}
		n.mu.Unlock()
		if err != nil {
			return false, err
		}
		if key == "vpn.exit" {
			n.PickExit() // starts looking up a name now, not at the first packet
		}
		n.TM.SetParticipation(n.Cfg.Participate.Enabled, n.Cfg.Participate.Bandwidth, n.Cfg.Participate.MaxTunnels)
		if key == "participate.bandwidth_mbit" {
			go n.announce()
		}
		if key == "listen.upnp" {
			n.SetUPnP(n.Cfg.Listen.UPnP)
		}
		if key == "network.min_nodes" {
			n.TM.SetMinNodes(n.Cfg.Network.MinNodes)
		}
		if strings.HasPrefix(key, "storage.") {
			go n.St.Prune(n.Cfg.Storage.Days, n.Cfg.Storage.Rows)
			go n.St.PruneAudit(n.Cfg.Storage.Audit)
		}
		return false, nil
	}
	if _, ok := n.changed[key]; !ok {
		n.changed[key] = was
	}
	if n.changed[key] == disk.Text(key) { // back to where it was
		delete(n.changed, key)
		return false, nil
	}
	return true, nil
}

// ConfigOnDisk returns the settings as they will be after a restart.
func (n *Node) ConfigOnDisk() (map[string]any, error) {
	c, err := config.Load(n.dir())
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	for _, k := range c.Keys() {
		m[k], _ = c.Get(k)
	}
	for k, v := range m {
		if config.Secret(k) && v != "" {
			m[k] = config.Hidden
		}
	}
	return m, nil
}

func (n *Node) BookAdd(name, hash string) error {
	c, err := ident.CleanName(name)
	if err != nil {
		return err
	}
	h, err := ident.ParseHash(hash)
	if err != nil {
		return err
	}
	return n.St.BookSet(store.BookEntry{Name: c, Hash: h.String(), Source: "manual", Added: time.Now()})
}

// Fetch gets a page from a .dwaalspoor site, for AI agents. No clearnet, no
// redirects to elsewhere, limited size and time.
func (n *Node) Fetch(ctx context.Context, raw string, limit int64) (status int, ctype, body string, truncated bool, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, "", "", false, err
	}
	check := func(u *url.URL) error {
		if u.Scheme != "http" || !vnet.IsOverlayName(u.Hostname()) || strings.ContainsAny(u.Hostname(), ":%[]") {
			return errors.New("only http:// addresses ending in .dwaalspoor are allowed")
		}
		return nil
	}
	if err := check(u); err != nil {
		return 0, "", "", false, err
	}
	tr := &http.Transport{DisableKeepAlives: true, Proxy: nil, DialContext: func(ctx context.Context, _, a string) (net.Conn, error) {
		h, p, err := net.SplitHostPort(a)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return nil, err
		}
		if !vnet.IsOverlayName(h) { // whatever a library made of it
			return nil, errors.New("not a .dwaalspoor name")
		}
		return n.Net.Dial(ctx, h, uint16(port))
	}}
	c := http.Client{Transport: tr, Timeout: 45 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 4 {
			return errors.New("too many redirects")
		}
		return check(r.URL)
	}}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return 0, "", "", false, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0") // do not stand out
	r, err := c.Do(req)
	if err != nil {
		return 0, "", "", false, err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if int64(len(b)) > limit {
		b, truncated = b[:limit], true
	}
	return r.StatusCode, r.Header.Get("Content-Type"), strings.ToValidUTF8(string(b), "\uFFFD"), truncated, err
}

type Resolved struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
	IPv6 string `json:"ipv6"`
}

func (n *Node) ResolveInfo(ctx context.Context, s string) (*Resolved, error) {
	h, err := n.Resolve(ctx, s)
	if err != nil {
		return nil, err
	}
	return &Resolved{s, h.String() + "." + ident.TLD, ident.Addr(h).String()}, nil
}
