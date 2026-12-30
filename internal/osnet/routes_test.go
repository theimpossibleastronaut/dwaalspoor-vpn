package osnet

import (
	"net/netip"
	"strings"
	"testing"
)

// Every address must be in exactly one route of each layer, and the tunnel must
// win from the kill switch.
func TestLayers(t *testing.T) {
	t4, t6 := split(2)
	g4, g6 := split(1)
	for _, a := range []string{"0.0.0.1", "1.1.1.1", "63.255.255.255", "64.0.0.0", "127.255.0.1", "128.0.0.1", "191.1.1.1", "192.0.2.1", "223.255.255.254", "::1", "2001:db8::1", "4000::1", "8000::1", "fd5a::1", "ffff::1"} {
		ip := netip.MustParseAddr(a)
		count := func(l []netip.Prefix) (n, bits int) {
			for _, p := range l {
				if p.Contains(ip) {
					n, bits = n+1, p.Bits()
				}
			}
			return
		}
		n1, b1 := count(append(t4, t6...))
		n2, b2 := count(append(g4, g6...))
		if n1 != 1 || n2 != 1 || b1 <= b2 {
			t.Errorf("%s: %d tunnel routes /%d, %d guard routes /%d", a, n1, b1, n2, b2)
		}
	}
	for _, a := range []string{"198.18.77.53", "198.19.255.1"} {
		ip := netip.MustParseAddr(a)
		in := func(l []netip.Prefix) (bits int) {
			for _, p := range l {
				if p.Contains(ip) {
					bits = max(bits, p.Bits())
				}
			}
			return
		}
		if tunnel, guard := in(overlayNets), in(guardNets(false)); guard == 0 || tunnel <= guard {
			t.Errorf("%s: tunnel route /%d, guard route /%d", a, tunnel, guard)
		}
	}
	if s := strings.Join(guardRoute("add", g4[1]), " "); s != "-n add -inet -net 128.0.0.0/1 127.0.0.1 -reject" {
		t.Error(s)
	}
	if s := strings.Join(guardRoute("delete", g6[1]), " "); s != "-n delete -inet6 -net 8000::/1 ::1 -reject" {
		t.Error(s)
	}
}

func TestGatewayFrom(t *testing.T) {
	for want, table := range map[string]string{
		"192.168.1.1":   "Routing tables\n\nInternet:\nDestination        Gateway            Flags     Netif Expire\n0.0.0.0/1          127.0.0.1          UGRS        lo0\n0.0.0.0/2          198.18.77.53       UGS        tun7\ndefault            192.168.1.1        UGS         em0\n127.0.0.1          link#2             UH          lo0\n",
		"192.168.1.254": "Routing tables\n\nInternet:\nDestination        Gateway            Flags   Refs      Use   Mtu  Prio Iface\ndefault            192.168.1.254      UGS        4       10     -     8 em0  \n224/4              127.0.0.1          URS        0        0 32768     8 lo0  \n",
		"fe80::1%em0":   "Internet6:\nDestination                       Gateway                       Flags     Netif Expire\ndefault                           fe80::1%em0                   UGS         em0\n",
		"192.168.64.1":  "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            link#14            UCSIg           bridge100      !\ndefault            192.168.64.1       UGScg                 en0       \n",
		"fe80::1%en0":   "Routing tables\n\nInternet6:\nDestination                             Gateway                                 Flags               Netif Expire\ndefault                                 fe80::%utun0                            UGcIg               utun0       \ndefault                                 fe80::1%en0                             UGcg                  en0       \n",
		"":              "Routing tables\n\nInternet:\nDestination        Gateway\n10.0.0.0/8         link#1  U em0\n",
	} {
		if g := gatewayFrom(table); g != want {
			t.Errorf("got %q, want %q", g, want)
		}
	}
}
