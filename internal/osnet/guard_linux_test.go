package osnet

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"dwaalspoor-vpn/internal/vnet"
)

// TestGuard asks a real kernel which way packets go. It runs in a network
// namespace of its own, for which no root is needed.
func TestGuard(t *testing.T) {
	if os.Getenv("IN_NS") == "" {
		c := exec.Command(os.Args[0], "-test.run=^TestGuard$", "-test.v")
		c.Env = append(os.Environ(), "IN_NS=1")
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}}, GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}}}
		out, err := c.CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("%s", out)
		} else if err != nil {
			t.Skip("no namespaces here: ", err)
		}
		t.Logf("%s", out)
		return
	}
	nl, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	wan, err := Up(Setup{Name: "wan0", Addr6: netip.MustParseAddr("2001:db8::2")})
	if err != nil {
		t.Skip("no interfaces here: ", err)
	}
	dropRules(nl, nil)
	dev, _ := net.InterfaceByName("wan0")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(nl.addr(uint32(dev.Index), netip.MustParsePrefix("192.168.77.2/24")))
	for _, p := range overlay {
		must(nl.route(unix.RTM_DELROUTE, p, uint32(dev.Index), table, 100, unix.RTN_UNICAST))
	}
	// The default routes, and what a hostile network adds to them.
	for _, p := range nets("0.0.0.0/0", "::/0", "93.0.0.0/8", "93.184.216.34/32", "2606::/16", "198.18.77.0/24", "fd5a:1::/32") {
		must(nl.route(unix.RTM_NEWROUTE, p, uint32(dev.Index), unix.RT_TABLE_MAIN, 0, unix.RTN_UNICAST))
	}

	const direct, tunnel, refused = "direct", "tunnel", "refused"
	way := func(network, to string, own bool) string {
		d := net.Dialer{}
		if own {
			d.Control = Control
		}
		c, err := d.Dial(network, to) // UDP: nothing is sent, the kernel only chooses a way
		if err != nil {
			return refused
		}
		defer c.Close()
		a := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		if a == vnet.TUN4 || a == netip.MustParseAddr("fd5a:1::2") {
			return tunnel
		}
		return direct
	}
	type want struct{ web, web6, lan, dns, overlay, overlay6 string }
	check := func(when string, w want) {
		t.Helper()
		for _, c := range []struct{ to, want string }{{"93.184.216.34:443", w.web}, {"93.1.1.1:443", w.web}, {"1.1.1.1:443", w.web}, {"[2606:4700::1111]:443", w.web6}, {"[2a00::1]:443", w.web6},
			{"192.168.77.9:80", w.lan}, {"192.168.77.1:53", w.dns}, {"8.8.8.8:53", w.dns}, {"198.18.77.53:53", w.overlay}, {"198.19.1.1:80", w.overlay}, {"[fd5a:1::9]:80", w.overlay6}} {
			if got := way("udp", c.to, false); got != c.want {
				t.Errorf("%s: %s goes %s, want %s", when, c.to, got, c.want)
			}
		}
		for _, a := range []string{"93.184.216.34:443", "1.1.1.1:53", "[2606:4700::1111]:443", "192.168.77.1:53"} {
			if got := way("udp", a, true); got != direct {
				t.Errorf("%s: our own packet to %s goes %s", when, a, got)
			}
		}
	}
	// Up also gave wan0 the IPv4 address of the tunnel. Leave only its own.
	must(nl.do(unix.RTM_DELADDR, 0, attr(append([]byte{unix.AF_INET, 15, 0, 0}, u32(uint32(dev.Index))...), unix.IFA_LOCAL, vnet.TUN4.AsSlice())))
	check("before", want{direct, direct, direct, direct, direct, direct})

	s := Setup{Name: "tun0", Addr6: netip.MustParseAddr("fd5a:1::2"), Full: true, KillSwitch: true}
	up := func() *Interface {
		t.Helper()
		i, err := Up(s)
		must(err)
		return i
	}
	i := up()
	if !i.Guarded || i.NoIPv6 {
		t.Fatal(i.Guarded, i.NoIPv6)
	}
	check("full", want{tunnel, tunnel, direct, tunnel, tunnel, tunnel})
	i.Device.Close() // a crash
	check("full, crashed", want{refused, refused, direct, refused, refused, refused})
	i = up()
	check("full, again", want{tunnel, tunnel, direct, tunnel, tunnel, tunnel})
	i.Close()
	check("full, stopped", want{direct, direct, direct, direct, direct, direct})

	// The tunnel gets no IPv6, but the computer has it.
	s.Addr6 = netip.MustParseAddr("ff02::1")
	if i = up(); !i.NoIPv6 {
		t.Fatal("the kernel took a multicast address")
	}
	check("full without IPv6", want{tunnel, refused, direct, tunnel, tunnel, refused})

	s.Full, s.Addr6, s.Reach = false, netip.MustParseAddr("fd5a:1::2"), nets("10.7.0.0/16")
	i.Device.Close()
	i = up()
	check("split", want{direct, direct, direct, direct, tunnel, tunnel})
	if a, b := way("udp", "10.7.1.1:80", false), way("udp", "10.8.1.1:80", false); a != tunnel || b != direct {
		t.Error("the network behind another node:", a, b)
	}
	i.Device.Close()
	check("split, crashed", want{direct, direct, direct, direct, refused, refused})
	dropRules(nl, nil)
	check("cleaned", want{direct, direct, direct, direct, direct, direct})
	wan.Close()
}
