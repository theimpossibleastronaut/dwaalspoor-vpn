package osnet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"dwaalspoor-vpn/internal/vnet"
)

const (
	mark  = 0x6477 // "dw": our own packets carry this mark and skip the tunnel
	table = 25719  // routing table for full mode
	prefM = 25710  // rule priorities
	prefT = 25711
)

// Control marks a socket of our own, so it never ends up in our own tunnel.
func Control(network, address string, c syscall.RawConn) error {
	c.Control(func(fd uintptr) {
		unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark) // needs root; without root there is no TUN either
	})
	return nil
}

// OnRemote is only needed on BSD.
func OnRemote(netip.Addr, bool) {}

// Refresh is only needed on Windows and BSD.
func Refresh(string) {}

// Up creates and configures the interface with netlink. No iproute2 needed.
func Up(s Setup) (*Interface, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("/dev/net/tun does not exist: load the module with \"modprobe tun\"")
		}
		return nil, fmt.Errorf("cannot open /dev/net/tun (root or CAP_NET_ADMIN needed): %w", err)
	}
	ifr, err := unix.NewIfreq(s.Name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("cannot create interface %s: %w", s.Name, err)
	}
	unix.SetNonblock(fd, true)
	i := &Interface{Device: os.NewFile(uintptr(fd), "/dev/net/tun")}
	fail := func(err error) (*Interface, error) { i.Close(); return nil, err }
	dev, err := net.InterfaceByName(s.Name)
	if err != nil {
		return fail(err)
	}
	// Do not announce ourselves on the interface.
	os.WriteFile("/proc/sys/net/ipv6/conf/"+s.Name+"/addr_gen_mode", []byte("1"), 0o644)
	os.WriteFile("/proc/sys/net/ipv6/conf/"+s.Name+"/disable_ipv6", []byte("0"), 0o644)
	nl, err := dialNetlink()
	if err != nil {
		return fail(err)
	}
	defer nl.close()
	idx := uint32(dev.Index)
	if err := nl.linkUp(idx, MTU); err != nil {
		return fail(fmt.Errorf("link: %w", err))
	}
	if err := nl.addr(idx, netip.PrefixFrom(vnet.TUN4, 15)); err != nil {
		return fail(fmt.Errorf("ipv4 address: %w", err))
	}
	if err := nl.addr(idx, netip.PrefixFrom(s.Addr6, 16)); err != nil {
		i.NoIPv6 = true // every destination also has an IPv4 alias
	}
	if s.Full {
		// After a crash or a restart the kill switch is still there. It is not
		// removed first: there must be no moment without it.
		fresh := func(err error) error {
			if errors.Is(err, unix.EEXIST) {
				return nil
			}
			return err
		}
		for _, p := range []string{"0.0.0.0/0", "::/0"} {
			d := netip.MustParsePrefix(p)
			if i.NoIPv6 && d.Addr().Is6() {
				continue
			}
			if err := nl.route(unix.RTM_NEWROUTE, d, idx, table, 100, unix.RTN_UNICAST); err != nil {
				return fail(fmt.Errorf("route: %w", err))
			}
			if s.KillSwitch { // stays when we crash: no route is better than a leak
				if err := nl.route(unix.RTM_NEWROUTE, d, 0, table, 4000000, unix.RTN_UNREACHABLE); err != nil {
					return fail(fmt.Errorf("kill switch: %w", err))
				}
			}
			fam := uint8(unix.AF_INET)
			if d.Addr().Is6() {
				fam = unix.AF_INET6
			}
			// 1: everything except a default route may still use the main table (your LAN).
			// 2: whatever is left and not marked as ours goes into the tunnel.
			if err := errors.Join(fresh(nl.rule(unix.RTM_NEWRULE, fam, prefM, unix.RT_TABLE_MAIN, 0, true)), fresh(nl.rule(unix.RTM_NEWRULE, fam, prefT, table, mark, false))); err != nil {
				return fail(fmt.Errorf("rule: %w", err))
			}
		}
		i.Guarded = s.KillSwitch
		i.onClose(func() {
			if s.KillSwitch && i.Hold {
				return
			}
			if nl, err := dialNetlink(); err == nil {
				cleanupRules(nl)
				nl.close()
			}
		})
	}
	for _, p := range s.Reach {
		if p.Addr().Is6() && i.NoIPv6 {
			continue
		}
		// A high metric: when we are in that network ourselves, the direct way wins.
		if err := nl.route(unix.RTM_NEWROUTE, p, idx, unix.RT_TABLE_MAIN, 5000, unix.RTN_UNICAST); err != nil {
			return fail(fmt.Errorf("route to %s: %w", p, err))
		}
	}
	for _, f := range append(slices.Clone(s.Forward), s.Name) {
		if len(s.Forward) == 0 {
			break
		}
		// Only for these interfaces. The switch for the whole system would also
		// open other networks to each other.
		sw := "/proc/sys/net/ipv4/conf/" + f + "/forwarding"
		old, err := os.ReadFile(sw)
		if err == nil {
			err = os.WriteFile(sw, []byte("1"), 0o644)
		}
		if err != nil {
			return fail(fmt.Errorf("gateway: %w", err))
		}
		if f != s.Name {
			i.onClose(func() { os.WriteFile(sw, old, 0o644) })
		}
	}
	if s.ManageDNS {
		if resolvedActive() {
			domain := "~dwaalspoor"
			args := [][]string{{"dns", s.Name, vnet.DNS4.String()}, {"domain", s.Name, domain}, {"dnssec", s.Name, "no"}, {"dnsovertls", s.Name, "no"}, {"llmnr", s.Name, "no"}}
			if s.Full {
				args[1] = append(args[1], "~.")
				args = append(args, []string{"default-route", s.Name, "yes"})
			} else {
				args = append(args, []string{"default-route", s.Name, "no"})
			}
			for n, a := range args {
				if err := run("resolvectl", a...); err != nil && n < 2 {
					return fail(err)
				}
			}
			i.onClose(func() { run("resolvectl", "revert", s.Name) })
		} else {
			up, err := takeResolvConf(vnet.DNS4)
			if err != nil {
				return fail(fmt.Errorf("dns: %w", err))
			}
			i.Upstream = up
			i.onClose(restoreResolvConf)
		}
	}
	return i, nil
}

func resolvedActive() bool {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return false
	}
	b, _ := os.ReadFile(resolvConf)
	return strings.Contains(string(b), "127.0.0.53") && run("resolvectl", "status") == nil
}

// Cleanup removes what a crash may have left behind, including the kill switch.
func Cleanup(name string) error {
	restoreResolvConf()
	nl, err := dialNetlink()
	if err != nil {
		return err
	}
	defer nl.close()
	cleanupRules(nl)
	return nil
}

func cleanupRules(nl *netlink) {
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		for range 4 {
			nl.rule(unix.RTM_DELRULE, fam, prefM, unix.RT_TABLE_MAIN, 0, true)
			nl.rule(unix.RTM_DELRULE, fam, prefT, table, mark, false)
		}
		d := netip.MustParsePrefix("0.0.0.0/0")
		if fam == unix.AF_INET6 {
			d = netip.MustParsePrefix("::/0")
		}
		nl.route(unix.RTM_DELROUTE, d, 0, table, 4000000, unix.RTN_UNREACHABLE)
	}
}

// ---------------------------------------------------------------------------
// A tiny netlink client: five messages, one reply each.

type netlink struct {
	fd  int
	seq uint32
}

func dialNetlink() (*netlink, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	return &netlink{fd: fd}, unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}
func (n *netlink) close() { unix.Close(n.fd) }

func attr(b []byte, typ uint16, data []byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(4+len(data)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}
func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func (n *netlink) do(typ uint16, flags uint16, body []byte) error {
	n.seq++
	h := unix.NlMsghdr{Len: uint32(unix.SizeofNlMsghdr + len(body)), Type: typ, Flags: unix.NLM_F_REQUEST | unix.NLM_F_ACK | flags, Seq: n.seq}
	msg := append(unsafe.Slice((*byte)(unsafe.Pointer(&h)), unix.SizeofNlMsghdr), body...)
	if err := unix.Sendto(n.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	b := make([]byte, 8192)
	for {
		k, _, err := unix.Recvfrom(n.fd, b, 0)
		if err != nil {
			return err
		}
		if k < 20 || binary.NativeEndian.Uint32(b[8:]) != n.seq || binary.NativeEndian.Uint16(b[4:]) != unix.NLMSG_ERROR {
			continue
		}
		if e := int32(binary.NativeEndian.Uint32(b[16:])); e != 0 {
			return syscall.Errno(-e)
		}
		return nil
	}
}

func (n *netlink) linkUp(idx uint32, mtu int) error {
	m := unix.IfInfomsg{Family: unix.AF_UNSPEC, Index: int32(idx), Flags: unix.IFF_UP, Change: unix.IFF_UP}
	b := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(&m)), unix.SizeofIfInfomsg)...)
	b = attr(b, unix.IFLA_MTU, u32(uint32(mtu)))
	return n.do(unix.RTM_NEWLINK, 0, attr(b, unix.IFLA_TXQLEN, u32(1000)))
}

func (n *netlink) addr(idx uint32, p netip.Prefix) error {
	m := unix.IfAddrmsg{Family: unix.AF_INET, Prefixlen: uint8(p.Bits()), Index: idx}
	if p.Addr().Is6() {
		m.Family, m.Flags = unix.AF_INET6, unix.IFA_F_NODAD
	}
	b := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(&m)), unix.SizeofIfAddrmsg)...)
	b = attr(b, unix.IFA_LOCAL, p.Addr().AsSlice())
	return n.do(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, attr(b, unix.IFA_ADDRESS, p.Addr().AsSlice()))
}

func (n *netlink) route(op uint16, dst netip.Prefix, idx, tbl, metric uint32, typ uint8) error {
	m := unix.RtMsg{Family: unix.AF_INET, Dst_len: uint8(dst.Bits()), Table: unix.RT_TABLE_UNSPEC, Protocol: unix.RTPROT_STATIC, Type: typ}
	if dst.Addr().Is6() {
		m.Family = unix.AF_INET6
	}
	b := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(&m)), unix.SizeofRtMsg)...)
	b = attr(b, unix.RTA_TABLE, u32(tbl))
	b = attr(b, unix.RTA_PRIORITY, u32(metric))
	if idx != 0 {
		b = attr(b, unix.RTA_OIF, u32(idx))
	}
	f := uint16(0)
	if op == unix.RTM_NEWROUTE {
		f = unix.NLM_F_CREATE | unix.NLM_F_REPLACE
	}
	return n.do(op, f, b)
}

func (n *netlink) rule(op uint16, fam uint8, prio, tbl, fw uint32, suppress bool) error {
	m := unix.RtMsg{Family: fam, Table: unix.RT_TABLE_UNSPEC, Type: unix.FR_ACT_TO_TBL}
	if fw != 0 {
		m.Flags = unix.FIB_RULE_INVERT
	}
	b := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(&m)), unix.SizeofRtMsg)...)
	b = attr(b, unix.FRA_PRIORITY, u32(prio))
	b = attr(b, unix.FRA_TABLE, u32(tbl))
	if fw != 0 {
		b = attr(b, unix.FRA_FWMARK, u32(fw))
	}
	if suppress {
		b = attr(b, unix.FRA_SUPPRESS_PREFIXLEN, u32(0))
	}
	f := uint16(0)
	if op == unix.RTM_NEWRULE {
		f = unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	return n.do(op, f, b)
}

// Driver reports whether a network interface is possible here.
func Driver() error { return nil }

// CanForward: is there a gateway mode on this system?
const CanForward = true

// Ready tells what is missing for a network interface, or nil.
func Ready() error {
	if os.Geteuid() != 0 {
		return ErrRights
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return ErrTUN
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
const Marks = true
