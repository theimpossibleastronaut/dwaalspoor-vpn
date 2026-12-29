package osnet

import "net/netip"

// The kill switch of Windows, as a list of rules for its firewall engine (the
// Windows Filtering Platform). WFP looks at every new connection, before any
// route is chosen. In our own layer the matching rule with the highest weight
// decides, so the list reads from top to bottom.
//
// This file has no build tag: the meaning of the rules is tested everywhere,
// wall_windows.go only hands them to Windows.

type wallRule struct {
	name   string
	weight uint8 // 0 to 15
	permit bool
	in     bool // also for connections that come in
	v4, v6 bool

	// All that is filled in must match. More networks: one of them.
	self, loop, tun bool // our own program, inside this computer, through the tunnel
	proto           uint8
	local, remote   uint16 // ports
	nets            []netip.Prefix
}

func nets(l ...string) (out []netip.Prefix) {
	for _, s := range l {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}

// Your own network: the only addresses that full mode reaches outside the tunnel.
var (
	local4 = nets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32")
	local6 = nets("fe80::/10", "fc00::/7", "ff00::/8")
)

func wallRules() []wallRule {
	return []wallRule{
		// We talk to the other nodes over the normal connection.
		{name: "dwaalspoor-vpn itself", weight: 15, permit: true, in: true, v4: true, v6: true, self: true},
		{name: "inside this computer", weight: 14, permit: true, in: true, v4: true, v6: true, loop: true},
		{name: "through the tunnel", weight: 13, permit: true, in: true, v4: true, v6: true, tun: true},
		// Without an address there is no network at all.
		{name: "DHCP", weight: 12, permit: true, in: true, v4: true, proto: 17, local: 68, remote: 67},
		{name: "DHCPv6", weight: 12, permit: true, in: true, v6: true, proto: 17, local: 546, remote: 547},
		// The router at home would ask the provider: that tells which sites you visit.
		{name: "DNS outside the tunnel", weight: 11, v4: true, v6: true, proto: 17, remote: 53},
		{name: "DNS outside the tunnel", weight: 11, v4: true, v6: true, proto: 6, remote: 53},
		// Your own network keeps working, like on Linux.
		{name: "local network", weight: 10, permit: true, in: true, v4: true, nets: local4},
		{name: "local network", weight: 10, permit: true, in: true, v6: true, nets: local6},
		{name: "everything else", weight: 0, in: true, v4: true, v6: true},
	}
}
