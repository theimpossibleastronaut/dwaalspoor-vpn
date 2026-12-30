//go:build freebsd || openbsd || darwin

package osnet

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"dwaalspoor-vpn/internal/vnet"
)

// macOS is a BSD as well. Only the name of the interface, the way into it and the
// DNS settings are different.
const mac = runtime.GOOS == "darwin"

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
		route("-n", op, fam(a.Is4()), "-host", a.String(), gw)
	}
}

// route changes the routing table. On macOS the program ends without an error code
// when that fails, and then only its text tells.
func route(args ...string) error {
	out, err := exec.Command(tool("route"), args...).CombinedOutput()
	if s := strings.TrimSpace(string(out)); err != nil || strings.Contains(s, "routing socket") {
		return fmt.Errorf("route %s: %v: %s", strings.Join(args, " "), err, s)
	}
	return nil
}

func defaultGateway(v4 bool) string {
	out, _ := exec.Command(tool("netstat"), "-rn", "-f", fam(v4)[1:]).Output()
	return gatewayFrom(string(out))
}

// guard sets or removes the kill switch, see routes.go.
func guard(op string, full bool) (err error) {
	for _, p := range guardNets(full) {
		if p.Addr().Is6() && !hasIPv6() {
			continue
		}
		if e := route(guardRoute(op, p)...); e != nil && op == "add" && !strings.Contains(e.Error(), "exist") {
			err = e // "File exists": still there from before a crash or a restart
		}
	}
	return
}

// hasIPv6 is false when the kernel was built without it.
func hasIPv6() bool {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err == nil {
		unix.Close(fd)
	}
	return !errors.Is(err, unix.EAFNOSUPPORT) && !errors.Is(err, unix.EPROTONOSUPPORT)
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
	kind := "tun"
	if mac {
		kind = "utun"
	}
	if !strings.HasPrefix(s.Name, kind) {
		return nil, fmt.Errorf("on this system the interface must be called %s0, %[1]s1, ...", kind)
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("a network interface needs root; set vpn.adapter to none for SOCKS5 only")
	}
	run("ifconfig", s.Name, "create") // may exist already, and macOS makes it when we open it
	f, err := openTUN(s.Name)
	if err != nil {
		return nil, err
	}
	i := &Interface{Device: &device{f: f, rb: make([]byte, 65540)}}
	i.onClose(func() { run("ifconfig", s.Name, "destroy") })
	fail := func(err error) (*Interface, error) { i.Close(); return nil, err }
	into := func(p netip.Prefix) error { // the tunnel
		to := []string{vnet.DNS4.String()}
		if mac {
			to = []string{"-interface", s.Name}
		} else if p.Addr().Is6() {
			to[0] = s.Addr6.String()
		}
		return route(append([]string{"-n", "add", fam(p.Addr().Is4()), "-net", p.String()}, to...)...)
	}
	for _, c := range [][]string{
		{"ifconfig", s.Name, "mtu", fmt.Sprint(MTU)},
		{"ifconfig", s.Name, "inet", vnet.TUN4.String(), vnet.DNS4.String(), "netmask", "255.255.255.255"},
		{"ifconfig", s.Name, "up"},
	} {
		if err := run(c[0], c[1:]...); err != nil {
			return fail(err)
		}
	}
	for _, p := range overlayNets {
		if err := into(p); err != nil {
			return fail(err)
		}
	}
	i.NoIPv6 = run("ifconfig", s.Name, "inet6", s.Addr6.String(), "prefixlen", "16") != nil
	if mac && !i.NoIPv6 { // here the address alone does not always make the route
		if err := into(netip.PrefixFrom(s.Addr6, 16).Masked()); err != nil && !strings.Contains(err.Error(), "exist") {
			return fail(err)
		}
	}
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
	}
	// The kill switch first, then the tunnel over it. Refused is also right for
	// IPv6 when our interface has none.
	if err := guard("add", s.Full && s.KillSwitch); err != nil {
		return fail(fmt.Errorf("kill switch: %w", err))
	}
	i.Guarded = s.Full && s.KillSwitch
	i.onClose(func() {
		if !i.Hold {
			guard("delete", true)
		}
	})
	if s.Full {
		t4, t6 := split(2)
		for _, p := range t4 {
			if err := into(p); err != nil {
				return fail(err)
			}
		}
		for _, p := range t6 {
			if i.NoIPv6 {
				break
			}
			if err := into(p); err != nil && !s.KillSwitch {
				return fail(err) // with the kill switch it is refused, without it this would be a leak
			}
		}
	}
	for _, p := range s.Reach {
		into(p) // when we are in that network ourselves this fails, and the direct way stays
	}
	if s.ManageDNS {
		up, err := takeDNS(vnet.DNS4, s.Full)
		if err != nil {
			return fail(fmt.Errorf("dns: %w", err))
		}
		i.Upstream = up
		i.onClose(restoreDNS)
	}
	return i, nil
}

// macDNS is our place in the network settings of macOS. Programs there do not read
// /etc/resolv.conf. What is under "State:" is gone when the computer restarts.
const macDNS = "State:/Network/Service/dwaalspoor-vpn/DNS"

func scutil(lines ...string) (string, error) {
	c := exec.Command(tool("scutil"))
	c.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := c.CombinedOutput()
	return string(out), err
}

// takeDNS points the system to our DNS server. On macOS only for .dwaalspoor, unless
// everything goes through the tunnel: then for every name, and "" means that.
func takeDNS(server netip.Addr, full bool) ([]netip.AddrPort, error) {
	if !mac {
		return takeResolvConf(server)
	}
	names := "dwaalspoor"
	if full {
		names = `""`
	}
	out, err := scutil("d.init", "d.add ServerAddresses * "+server.String(), "d.add SupplementalMatchDomains * "+names, "d.add SupplementalMatchDomainsNoSearch # 1", "set "+macDNS, "show "+macDNS)
	if err == nil && !strings.Contains(out, server.String()) { // it never ends with an error code
		err = fmt.Errorf("scutil: %s", strings.TrimSpace(out))
	}
	return nil, err
}

func restoreDNS() {
	if mac {
		scutil("remove " + macDNS)
	} else {
		restoreResolvConf()
	}
}

func Cleanup(name string) error {
	restoreDNS()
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
	up, err = takeDNS(vnet.LoopDNS, false)
	return up, restoreDNS, err
}

// Marks tells whether Control takes a socket out of the tunnel. On BSD a route
// for each address does that, for all programs.
const Marks = false
