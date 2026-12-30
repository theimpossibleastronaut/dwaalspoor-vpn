package osnet

import (
	"net/netip"
	"strings"
)

// How BSD and macOS send everything into the tunnel, without touching the default route.
// The most specific route wins, so there are three layers:
//
//	/32, /128   the other nodes, over the normal gateway   (OnRemote)
//	/2          everything, into the tunnel                (tunnelNets)
//	/1          everything, refused: the kill switch       (guardNets)
//
// When we crash, the interface goes down and takes the routes of the second
// layer with it. What is left is the third: no connection, instead of a leak.
// Your own network has more specific routes and keeps working. That is also the
// weak spot of both: a hostile network can hand out such routes as well, and the
// first layer is open to every program. Linux and Windows do not have this.
//
// The addresses of the overlay have two layers, also when only .dwaalspoor goes
// into the tunnel: they mean nothing outside, so nobody there may see them.
//
// This file has no build tag, so that the lists are tested on every system.

func split(bits int) (v4, v6 []netip.Prefix) {
	for i := range 1 << bits {
		b := byte(i << (8 - bits))
		v4 = append(v4, netip.PrefixFrom(netip.AddrFrom4([4]byte{b}), bits))
		v6 = append(v6, netip.PrefixFrom(netip.AddrFrom16([16]byte{b}), bits))
	}
	return
}

// guardNets is what the kill switch refuses.
func guardNets(full bool) []netip.Prefix {
	out := nets("198.18.0.0/15", "fd5a::/15")
	if full {
		v4, v6 := split(1)
		out = append(append(out, v4...), v6...)
	}
	return out
}

// overlayNets go into the tunnel. They are smaller than their guard, so they win.
// IPv6 has fd5a::/16 from the address of the interface.
var overlayNets = nets("198.18.0.0/16", "198.19.0.0/16")

// guardRoute is the command for one route of the kill switch.
func guardRoute(op string, p netip.Prefix) []string {
	fam, via := "-inet", "127.0.0.1"
	if p.Addr().Is6() {
		fam, via = "-inet6", "::1"
	}
	return []string{"-n", op, fam, "-net", p.String(), via, "-reject"}
}

// gatewayFrom reads the default gateway from "netstat -rn". It looks for the
// default route itself: "route get default" would answer with our own routes. On
// macOS every interface can have one of its own, with an I: only programs that choose
// that interface use it.
func gatewayFrom(table string) string {
	for l := range strings.Lines(table) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "default" && !(len(f) > 2 && strings.Contains(f[2], "I")) {
			return f[1]
		}
	}
	return ""
}
