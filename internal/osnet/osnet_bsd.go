//go:build freebsd || openbsd

package osnet

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"dwaalspoor-vpn/internal/vnet"
)

// Control does nothing: BSD has no per-socket mark. OnRemote takes its place.
func Control(network, address string, c syscall.RawConn) error { return nil }

var bypass struct {
	sync.Mutex
	on  bool
	gw  map[bool]string // default gateway, for IPv4 (true) and IPv6 (false)
	ref map[netip.Addr]int
}

// OnRemote keeps a host route to every relay we talk to, over the normal
// gateway. Otherwise our own packets would go into our own tunnel.
func OnRemote(a netip.Addr, up bool) {
	bypass.Lock()
	defer bypass.Unlock()
	if bypass.ref == nil {
		bypass.ref = map[netip.Addr]int{}
	}
	n := bypass.ref[a]
	if up {
		bypass.ref[a]++
		if n == 0 {
			hostRoute(a, "add")
		}
	} else if n > 1 {
		bypass.ref[a]--
	} else {
		delete(bypass.ref, a)
		hostRoute(a, "delete")
	}
}

func fam(v4 bool) string {
	if v4 {
		return "-inet"
	}
	return "-inet6"
}

func hostRoute(a netip.Addr, op string) {
	if gw := bypass.gw[a.Is4()]; bypass.on && gw != "" && !a.IsLoopback() {
		run("route", "-n", op, fam(a.Is4()), "-host", a.String(), gw)
	}
}

func defaultGateway(v4 bool) string {
	out, _ := exec.Command("netstat", "-rn", "-f", fam(v4)[1:]).Output()
	return gatewayFrom(string(out))
}

// guard sets or removes the kill switch, see routes.go.
func guard(op string, v6 bool) (err error) {
	g4, g6 := split(1)
	if v6 {
		g4 = append(g4, g6...)
	}
	for _, p := range g4 {
		if e := run("route", guardRoute(op, p)...); e != nil && op == "add" && p.Addr().Is4() && !strings.Contains(e.Error(), "exist") {
			err = e // "File exists": still there from before a crash or a restart
		}
	}
	return
}

// device adds the 4-byte address family header that BSD expects.
type device struct {
	f  *os.File
	rb []byte
	mu sync.Mutex
	wb []byte
}

func (d *device) Read(b []byte) (int, error) {
	n, err := d.f.Read(d.rb)
	if err != nil || n < 4 {
		return 0, err
	}
	return copy(b, d.rb[4:n]), nil
}
func (d *device) Write(b []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wb = append(d.wb[:0], 0, 0, 0, unix.AF_INET)
	if b[0]>>4 == 6 {
		d.wb[3] = unix.AF_INET6
	}
	d.wb = append(d.wb, b...)
	n, err := d.f.Write(d.wb)
	return max(0, n-4), err
}
func (d *device) Close() error { return d.f.Close() }

func Up(s Setup) (*Interface, error) {
	if !strings.HasPrefix(s.Name, "tun") {
		return nil, errors.New("on BSD the interface must be called tun0, tun1, ...")
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("a network interface needs root; set vpn.adapter to none for SOCKS5 only")
	}
	run("ifconfig", s.Name, "create") // may exist already
	f, err := openTUN(s.Name)
	if err != nil {
		return nil, err
	}
	i := &Interface{Device: &device{f: f, rb: make([]byte, 65540)}}
	i.onClose(func() { run("ifconfig", s.Name, "destroy") })
	fail := func(err error) (*Interface, error) { i.Close(); return nil, err }
	for _, c := range [][]string{
		{"ifconfig", s.Name, "mtu", fmt.Sprint(MTU)},
		{"ifconfig", s.Name, "inet", vnet.TUN4.String(), vnet.DNS4.String(), "netmask", "255.255.255.255"},
		{"ifconfig", s.Name, "up"},
		{"route", "-n", "add", "-inet", "198.18.0.0/15", vnet.DNS4.String()},
	} {
		if err := run(c[0], c[1:]...); err != nil {
			return fail(err)
		}
	}
	i.NoIPv6 = run("ifconfig", s.Name, "inet6", s.Addr6.String(), "prefixlen", "16") != nil
	if s.Full {
		bypass.Lock()
		bypass.on, bypass.gw = true, map[bool]string{true: defaultGateway(true), false: defaultGateway(false)}
		for a := range bypass.ref {
			hostRoute(a, "add")
		}
		bypass.Unlock()
		i.onClose(func() {
			bypass.Lock()
			for a := range bypass.ref {
				hostRoute(a, "delete")
			}
			bypass.on = false
			bypass.Unlock()
		})
		// The kill switch first, then the tunnel over it. Refused is also right for
		// IPv6 when our interface has none.
		if s.KillSwitch {
			if err := guard("add", true); err != nil {
				return fail(fmt.Errorf("kill switch: %w", err))
			}
			i.Guarded = true
			i.onClose(func() {
				if !i.Hold {
					guard("delete", true)
				}
			})
		}
		t4, t6 := split(2)
		for _, p := range t4 {
			if err := run("route", "-n", "add", "-inet", "-net", p.String(), vnet.DNS4.String()); err != nil {
				return fail(err)
			}
		}
		for _, p := range t6 {
			if !i.NoIPv6 {
				run("route", "-n", "add", "-inet6", "-net", p.String(), s.Addr6.String())
			}
		}
	}
	for _, p := range s.Reach {
		gw := vnet.DNS4.String()
		if p.Addr().Is6() {
			gw = s.Addr6.String()
		}
		// When we are in that network ourselves this fails, and the direct way stays.
		run("route", "-n", "add", fam(p.Addr().Is4()), "-net", p.String(), gw)
	}
	if s.ManageDNS {
		up, err := takeResolvConf(vnet.DNS4)
		if err != nil {
			return fail(fmt.Errorf("dns: %w", err))
		}
		i.Upstream = up
		i.onClose(restoreResolvConf)
	}
	return i, nil
}

func Cleanup(name string) error {
	restoreResolvConf()
	run("ifconfig", name, "destroy")
	guard("delete", true)
	return nil
}

// Refresh reads the default gateway again after a network change.
func Refresh(string) {
	bypass.Lock()
	defer bypass.Unlock()
	if bypass.on {
		bypass.gw = map[bool]string{true: defaultGateway(true), false: defaultGateway(false)}
	}
}

// Driver reports whether a network interface is possible here.
func Driver() error { return nil }

// CanForward: is there a gateway mode on this system?
const CanForward = false

// Ready tells what is missing for a network interface, or nil.
func Ready() error {
	if os.Geteuid() != 0 {
		return ErrRights
	}
	return nil
}

// LoopbackDNS points the system to the DNS server of loopback mode.
func LoopbackDNS() (up []netip.AddrPort, undo func(), err error) {
	up, err = takeResolvConf(vnet.LoopDNS)
	return up, restoreResolvConf, err
}

// Marks tells whether Control takes a socket out of the tunnel. On BSD a route
// for each address does that, for all programs.
const Marks = false
