package node

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/osnet"
)

// The UDP port is chosen once and then kept, because a port forward in a home
// router points to it.

// newPort picks from 20000-32767. Linux, Windows and macOS hand out higher
// ports to other programs, so a port from there could be taken at any time.
func newPort() int { return 20000 + cryptox.RandomIntn(12768) }

// openPort opens the socket on our port. When another program holds it we use a
// temporary one, but we do not forget the real one.
func (n *Node) openPort(open func(int) error) error {
	if p := n.Cfg.Listen.Port; p != 0 {
		n.port = p
		return open(p)
	}
	b, ok := n.St.Get("port")
	if !ok || len(b) != 2 {
		var err error
		for range 20 {
			n.port = newPort()
			if err = open(n.port); err == nil {
				n.St.Put("port", binary.BigEndian.AppendUint16(nil, uint16(n.port)))
				return nil
			}
		}
		return err
	}
	n.port = int(binary.BigEndian.Uint16(b))
	err := open(n.port)
	if err == nil {
		return nil
	}
	if e := open(0); e != nil {
		return e
	}
	n.Log.Error("net", "udp port %d is in use by another program, using %d for now. A port forward does not work until the next start: %v", n.port, n.Link.Port(), err)
	return nil
}

// PortInfo is what someone needs to know to forward the port by hand. It
// contains the public address, so it is not in Status and AI agents cannot see it.
type PortInfo struct {
	Port      int        `json:"port"`         // UDP, the same outside and inside
	Open      int        `json:"open_port"`    // differs from port when another program holds that one
	UPnP      bool       `json:"upnp"`         // is automatic mapping switched on?
	Mapping   string     `json:"port_mapping"` // and did it work?
	Family    string     `json:"family"`
	Forward   bool       `json:"needs_forward"` // false when this computer has a public address, or uses only IPv6
	Local     string     `json:"local_ip"`      // forward to this address
	LocalWas  string     `json:"local_ip_was"`  // address at the last good check, when it was another one
	Public    string     `json:"public_ip"`     // how others see us
	IPv6      string     `json:"ipv6"`
	Firewall  string     `json:"firewall"` // command that opens the port on this computer
	Reachable string     `json:"reachable"`
	Check     *PortCheck `json:"check"` // the last one, if any
}

type PortCheck struct {
	At    int64 `json:"at"`
	OK    bool  `json:"ok"`
	Asked int   `json:"asked"` // nodes that gave an answer
	Yes   int   `json:"yes"`   // nodes that got through
}

func (n *Node) PortInfo() PortInfo {
	p := PortInfo{Port: n.port, Open: n.Link.Port(), UPnP: n.upnp.Load(), Family: n.Cfg.Family(), Forward: !n.hasPublicAddress() && n.Cfg.Family() != "ipv6", Local: localIP(), Reachable: n.Status().Reachable, Firewall: firewall(n.port)}
	p.Public, p.IPv6 = n.seenAs()
	if b, ok := n.St.Get("port_ip"); ok && string(b) != p.Local {
		p.LocalWas = string(b)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.mapping != nil {
		p.Mapping = n.mapping.Method
	}
	p.Check = n.portCheck
	return p
}

// routeIP is our address on the way to a destination. Nothing is sent:
// connecting a UDP socket only picks the route.
func routeIP(network, to string) string {
	d := net.Dialer{Control: osnet.Control}
	c, err := d.Dial(network, to)
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

func localIP() string { return routeIP("udp4", "192.0.2.1:9") }

func hasRoute(network, to string) bool { return routeIP(network, to) != "" }

// seenAs returns our addresses as most of our peers see them.
func (n *Node) seenAs() (v4, v6 string) {
	votes := map[netip.Addr]int{}
	var a4, a6 netip.Addr
	for _, p := range n.Link.Peers() {
		a := p.Seen.Addr()
		votes[a]++
		if a.Is4() && votes[a] > votes[a4] {
			a4, v4 = a, a.String()
		} else if a.Is6() && votes[a] > votes[a6] {
			a6, v6 = a, a.String()
		}
	}
	return v4, v6
}

func firewall(port int) string {
	switch runtime.GOOS {
	case "windows":
		return fmt.Sprintf(`New-NetFirewallRule -DisplayName "dwaalspoor-vpn" -Direction Inbound -Protocol UDP -LocalPort %d -Action Allow`, port)
	case "linux":
		return fmt.Sprintf("sudo ufw allow %d/udp", port)
	case "darwin":
		return "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp /Library/dwaalspoor-vpn/dwaalspoor-vpn"
	default:
		return fmt.Sprintf("pass in proto udp to port %d", port)
	}
}

var (
	ErrPortTaken = errors.New("another program is using our port, restart after closing it")
	ErrNoTester  = errors.New("no connected node can test the port right now, try again in a moment")
	ErrTooSoon   = errors.New("wait a few seconds between two checks")
)

// CheckPort asks up to three nodes to have someone connect to our port, from an
// address that our router has never seen. The majority decides, so one liar or
// one node with a bad connection does not.
func (n *Node) CheckPort(ctx context.Context) (*PortCheck, error) {
	if n.Link.Port() != n.port {
		return nil, ErrPortTaken
	}
	n.mu.Lock()
	if time.Since(n.portAsked) < 5*time.Second {
		n.mu.Unlock()
		return nil, ErrTooSoon
	}
	n.portAsked = time.Now()
	n.mu.Unlock()

	peers := n.Link.Peers()
	rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
	v4 := func(p *link.Peer) bool { return p.Seen.Addr().Is4() }
	if slices.ContainsFunc(peers, v4) { // a forward is about IPv4
		peers = slices.DeleteFunc(peers, func(p *link.Peer) bool { return !v4(p) })
	}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
		r  = &PortCheck{}
		at = map[netip.AddrPort]bool{}
	)
	for i := 0; i < len(peers) && r.Asked < 3; i += 3 { // next ones only when these did not answer
		for _, p := range peers[i:min(i+3, len(peers))] {
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				ok, err := n.Link.CheckReachable(ctx, p, uint16(n.port))
				if err != nil {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				r.Asked++
				at[netip.AddrPortFrom(p.Seen.Addr(), uint16(n.port))] = true
				if ok {
					r.Yes++
				}
			})
		}
		wg.Wait()
		if ctx.Err() != nil {
			break
		}
	}
	if r.Asked == 0 {
		return nil, ErrNoTester
	}
	r.OK, r.At = r.Yes*2 > r.Asked, time.Now().Unix()
	n.mu.Lock()
	n.portCheck = r
	for a := range at {
		if r.OK && n.Link.Dialable(a) {
			n.confirmed[a] = time.Now()
		} else {
			delete(n.confirmed, a)
		}
	}
	n.mu.Unlock()
	if r.OK {
		n.St.Put("port_ip", []byte(localIP()))
		n.Log.Info("nat", "port check: udp %d is open, %d of %d nodes got through", n.port, r.Yes, r.Asked)
	} else {
		n.Log.Warn("nat", "port check: udp %d is closed, %d of %d nodes got through", n.port, r.Yes, r.Asked)
	}
	n.Kick() // tell the network
	return r, nil
}

// SetUPnP switches automatic port mapping on or off, without a restart.
func (n *Node) SetUPnP(on bool) {
	n.upnp.Store(on)
	n.mu.Lock()
	m := n.mapping
	if !on {
		n.mapping = nil
	}
	n.checked = 0
	n.mu.Unlock()
	if !on && m != nil {
		go m.Release()
	}
	n.Kick()
}
