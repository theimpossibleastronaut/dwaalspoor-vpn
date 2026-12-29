package node

import (
	"cmp"
	"context"
	"encoding/hex"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/netdb"
	"dwaalspoor-vpn/internal/osnet"
	"dwaalspoor-vpn/internal/vnet"
	"dwaalspoor-vpn/internal/wire"
)

// Leak is the answer to: what does the outside world see of the programs on this
// computer? The test sends a packet the way a browser would, without any help
// from us, and asks other nodes where it came from.
type Leak struct {
	At      int64    `json:"at"`
	Mode    string   `json:"mode"`    // full, or split when only .dwaalspoor is protected
	Verdict string   `json:"verdict"` // hidden, leak, open (split: that is how it should be) or unsure
	IPv4    LeakSide `json:"ipv4"`
	IPv6    LeakSide `json:"ipv6"`
	DNS     string   `json:"dns"` // tunnel, outside, or unknown
	Guarded bool     `json:"kill_switch"`
}

type LeakSide struct {
	State string `json:"state"` // hidden, same, none (nothing gets out) or unknown (nobody could tell)
	Seen  string `json:"seen"`  // the address of ordinary programs
	Real  string `json:"real"`  // the address of this connection
}

// LeakTest takes at most about ten seconds.
func (n *Node) LeakTest(ctx context.Context) (*Leak, error) {
	n.mu.Lock()
	if time.Since(n.leakAsked) < 3*time.Second {
		n.mu.Unlock()
		return nil, ErrTooSoon
	}
	n.leakAsked = time.Now()
	n.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	r := &Leak{At: time.Now().Unix(), Mode: "split", Guarded: n.iface != nil && n.iface.Guarded}
	if n.iface != nil && n.Cfg.VPN.Mode == "full" {
		r.Mode = "full"
	}
	var wg sync.WaitGroup
	wg.Go(func() { r.IPv4 = n.leakSide(ctx, true) })
	wg.Go(func() { r.IPv6 = n.leakSide(ctx, false) })
	wg.Go(func() { r.DNS = n.leakDNS(ctx, r.Mode == "full") })
	wg.Wait()
	r.judge()
	return r, nil
}

func (r *Leak) judge() {
	a, b := r.IPv4.State, r.IPv6.State
	switch {
	case r.Mode != "full":
		r.Verdict = "open"
	case a == "same" || b == "same" || r.DNS == "outside":
		r.Verdict = "leak"
	case a == "hidden" || b == "hidden":
		r.Verdict = "hidden"
	default:
		r.Verdict = "unsure"
	}
}

// own collects every address that would give us away.
func (n *Node) own() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	a, b := n.seenAs()
	for _, s := range []string{a, b} {
		if ip, err := netip.ParseAddr(s); err == nil {
			out[ip] = true
		}
	}
	l, _ := net.InterfaceAddrs()
	for _, x := range l {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() != n.cliK.Addr() {
			out[p.Addr().Unmap()] = true
		}
	}
	return out
}

func (n *Node) leakSide(ctx context.Context, v4 bool) (s LeakSide) {
	real4, real6 := n.seenAs()
	if s.Real = real6; v4 {
		s.Real = real4
	}
	var ask []netip.AddrPort
	for _, e := range n.DB.Entries() {
		// On BSD our own routes let every program reach a connected node directly.
		if !osnet.Marks && n.Link.Peer(e.Info.Hash()) != nil || !e.Info.Has(wire.CapReachable) {
			continue
		}
		for _, a := range e.Info.Addrs {
			if a.Addr().Unmap().Is4() == v4 && n.Link.Valid(a) {
				ask = append(ask, a)
				break
			}
		}
	}
	rand.Shuffle(len(ask), func(i, j int) { ask[i], ask[j] = ask[j], ask[i] })
	round := func(control func(string, string, syscall.RawConn) error) (seen []netip.Addr) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, a := range ask[:min(len(ask), 6)] {
			wg.Go(func() {
				if ip, err := link.AskEcho(ctx, a, control); err == nil {
					mu.Lock()
					seen = append(seen, ip)
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		return
	}
	var around, plain []netip.Addr
	var wg sync.WaitGroup
	wg.Go(func() { plain = round(nil) })
	if osnet.Marks { // the same question over the bare connection, to know who can answer
		wg.Go(func() { around = round(osnet.Control) })
	}
	wg.Wait()
	own := n.own()
	for _, a := range around {
		own[a] = true
		s.Real = a.String()
	}
	switch {
	case len(plain) == 0 && len(around) == 0:
		s.State = "unknown"
	case len(plain) == 0:
		s.State = "none"
	default:
		s.State, s.Seen = "hidden", plain[0].String()
		for _, a := range plain { // one node that sees our own address is enough
			if own[a] {
				s.State, s.Seen = "same", a.String()
			}
		}
	}
	return
}

// leakDNS asks the system for a name that nobody ever used, and looks whether the
// question comes in at our own DNS server.
func (n *Node) leakDNS(ctx context.Context, full bool) string {
	if !full {
		return "unknown"
	}
	name := "leak-" + hex.EncodeToString(cryptox.Random(8)) + ".example.com" // example.com exists for things like this
	seen := n.Net.WatchDNS(name)
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		(&net.Resolver{}).LookupNetIP(c, "ip4", name)
		close(done)
	}()
	for {
		if seen() {
			return "tunnel"
		}
		select {
		case <-done:
			if seen() {
				return "tunnel"
			}
			return "outside"
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// ------------------------------------------------------------------- exits

// Exit is a way to the internet that this node can choose.
type Exit struct {
	Hash    string  `json:"hash"`
	Score   float64 `json:"score"`
	Network string  `json:"network"`
	Version string  `json:"version"`
	Current bool    `json:"current"`
}

// Exits lists the public exits, best first, and tells what is in use now.
func (n *Node) Exits() []Exit {
	now := time.Now()
	n.mu.Lock()
	use := n.exitHash
	n.mu.Unlock()
	out := []Exit{}
	for _, e := range n.DB.Entries() {
		p := e.Rep.Parts(now)
		if x := e.Info.ExitDest; e.Info.Has(wire.CapExit) && !x.IsZero() && !p.Banned && (n.exitK == nil || x != n.exitK.Hash) {
			out = append(out, Exit{Hash: x.String(), Score: p.Score, Network: netdb.RangeOf(e.Info), Version: e.Info.Version, Current: x == use})
		}
	}
	slices.SortFunc(out, func(a, b Exit) int { return cmp.Compare(b.Score, a.Score) })
	return out
}

// ----------------------------------------------------------------- gateway

// GatewayInfo is what someone fills in on a tv or a phone. It holds local
// addresses, so it is not in Status.
type GatewayInfo struct {
	On       bool           `json:"on"`
	Possible bool           `json:"possible"` // on this system
	Full     bool           `json:"full"`     // everything, or only .dwaalspoor
	DNS      string         `json:"dns"`
	Devices  int            `json:"devices"` // in the last ten minutes
	Networks []GatewayPlace `json:"networks"`
	Forward  string         `json:"firewall"`
}
type GatewayPlace struct {
	Interface string `json:"interface"`
	Address   string `json:"address"` // of this computer: the gateway for the others
	Network   string `json:"network"`
	Mask      string `json:"mask"`
	IPv6      bool   `json:"ipv6"` // devices there may have a way around us
}

func (n *Node) GatewayInfo() GatewayInfo {
	g := GatewayInfo{On: n.Cfg.Gateway.Enabled && n.iface != nil, Possible: osnet.CanForward, Full: n.Cfg.VPN.Mode == "full", DNS: vnet.DNS4.String(), Devices: n.Net.Devices(), Networks: []GatewayPlace{},
		Forward: "sudo ufw route allow out on " + n.Cfg.VPN.Interface}
	l := n.gateway
	if l == nil {
		l = osnet.LANs(n.Cfg.VPN.Interface, n.Cfg.Gateway.Networks)
	}
	for _, x := range l {
		g.Networks = append(g.Networks, GatewayPlace{x.Name, x.Addr.String(), x.Net.String(), net.IP(net.CIDRMask(x.Net.Bits(), 32)).String(), x.IPv6})
	}
	return g
}
