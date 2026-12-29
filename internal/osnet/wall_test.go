package osnet

import (
	"net/netip"
	"testing"
)

type attempt struct {
	self, loop, tun, in bool
	proto               uint8
	local, remote       uint16
	to                  string
}

// decide does what the Windows Filtering Platform does with our rules.
func decide(a attempt) (permit bool, by string) {
	ip := netip.MustParseAddr(a.to)
	best := -1
	for _, r := range wallRules() {
		if ip.Is4() && !r.v4 || ip.Is6() && !r.v6 || a.in && !r.in || r.self && !a.self || r.loop && !a.loop || r.tun && !a.tun ||
			r.proto != 0 && r.proto != a.proto || r.local != 0 && r.local != a.local || r.remote != 0 && r.remote != a.remote {
			continue
		}
		hit := len(r.nets) == 0
		for _, n := range r.nets {
			hit = hit || n.Contains(ip)
		}
		if hit && int(r.weight) > best {
			best, permit, by = int(r.weight), r.permit, r.name
		}
	}
	return
}

func TestWall(t *testing.T) {
	const tcp, udp, icmp6 = 6, 17, 58
	for _, c := range []struct {
		what string
		a    attempt
		want bool
	}{
		{"browser to a website", attempt{proto: tcp, remote: 443, to: "93.184.216.34"}, false},
		{"browser to a website over IPv6", attempt{proto: tcp, remote: 443, to: "2606:4700::1111"}, false},
		{"browser with QUIC", attempt{proto: udp, remote: 443, to: "93.184.216.34"}, false},
		{"the same through the tunnel", attempt{tun: true, proto: tcp, remote: 443, to: "93.184.216.34"}, true},
		{"our node to a relay", attempt{self: true, proto: udp, remote: 4567, to: "203.0.113.5"}, true},
		{"a relay to our node", attempt{self: true, in: true, proto: udp, local: 4567, to: "203.0.113.5"}, true},
		{"stranger to another program", attempt{in: true, proto: tcp, local: 445, to: "203.0.113.5"}, false},
		{"program to itself", attempt{loop: true, proto: tcp, remote: 7657, to: "127.0.0.1"}, true},
		{"printer", attempt{proto: tcp, remote: 9100, to: "192.168.1.20"}, true},
		{"DNS of the router", attempt{proto: udp, remote: 53, to: "192.168.1.1"}, false},
		{"DNS of the router over TCP", attempt{proto: tcp, remote: 53, to: "192.168.1.1"}, false},
		{"DNS of the router over IPv6", attempt{proto: udp, remote: 53, to: "fe80::1"}, false},
		{"DNS of Google", attempt{proto: udp, remote: 53, to: "8.8.8.8"}, false},
		{"DNS through the tunnel", attempt{tun: true, proto: udp, remote: 53, to: "198.18.77.53"}, true},
		{"new address", attempt{proto: udp, local: 68, remote: 67, to: "255.255.255.255"}, true},
		{"new address from a router outside", attempt{proto: udp, local: 68, remote: 67, to: "100.64.0.1"}, true},
		{"new IPv6 address", attempt{proto: udp, local: 546, remote: 547, to: "ff02::1:2"}, true},
		{"IPv6 neighbours", attempt{proto: icmp6, to: "ff02::1:ff00:1"}, true},
		{"ping to outside over IPv6", attempt{proto: icmp6, to: "2606:4700::1111"}, false},
	} {
		if got, by := decide(c.a); got != c.want {
			t.Errorf("%s: permitted %v, by %q", c.what, got, by)
		}
	}
}
