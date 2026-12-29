package osnet

import (
	"net"
	"net/netip"
	"strings"
)

// LAN is a private network that this computer is in.
type LAN struct {
	Name string       // of the interface
	Addr netip.Addr   // our address
	Net  netip.Prefix // the network
	IPv6 bool         // devices there can also have IPv6 of their own
}

// Networks that programs make for themselves. Nobody has a tv in there.
var virtual = []string{"docker", "br-", "veth", "virbr", "vmnet", "vEthernet", "tun", "tap", "wg", "tailscale", "zt"}

// LANs lists the local networks, except behind our own interface. With only,
// just the ones in that list.
func LANs(own string, only []string) (out []LAN) {
	l, _ := net.Interfaces()
	for _, x := range l {
		if x.Name == own || x.Flags&net.FlagUp == 0 || x.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		skip := false
		for _, v := range virtual {
			skip = skip || strings.HasPrefix(x.Name, v)
		}
		addrs, _ := x.Addrs()
		v6 := false
		var found []LAN
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := p.Addr()
			if ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				v6 = true
			}
			if !ip.Is4() || !ip.IsPrivate() {
				continue
			}
			listed := len(only) == 0 && !skip // when the owner names a network, the kind of interface does not matter
			for _, o := range only {
				q, err := netip.ParsePrefix(o)
				listed = listed || err == nil && q.Contains(ip)
			}
			if listed {
				found = append(found, LAN{Name: x.Name, Addr: ip, Net: p.Masked()})
			}
		}
		for _, f := range found {
			f.IPv6 = v6
			out = append(out, f)
		}
	}
	return
}
