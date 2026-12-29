// Package osnet is the only place with operating system specific code: the TUN
// interface, routes, DNS settings, and keeping our own sockets out of the tunnel.
package osnet

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"dwaalspoor-vpn/internal/session"
	"dwaalspoor-vpn/internal/vnet"
)

// Setup is everything the operating system needs to know.
type Setup struct {
	Name       string
	Addr6      netip.Addr // our client address inside fd5a::/16
	Full       bool       // route all traffic, not only .dwaalspoor
	KillSwitch bool
	ManageDNS  bool
	Reach      []netip.Prefix // networks behind our other nodes
	Forward    []string       // interfaces with devices that may use us as gateway
}

const MTU = session.MTU

// What can be missing for a network interface.
var (
	ErrRights = errors.New("this needs more rights: run dwaalspoor-vpn as a system service, or as administrator")
	ErrTUN    = errors.New("this system has no network interfaces for programs: the tun module is missing")
)

// Interface is a configured TUN device.
type Interface struct {
	vnet.Device
	Upstream []netip.AddrPort // DNS servers we replaced and must forward to
	NoIPv6   bool             // IPv6 is switched off on this system
	Guarded  bool             // the kill switch is on
	Hold     bool             // on Close, leave the kill switch: we come back in a moment
	undo     []func()
}

func (i *Interface) onClose(f func()) { i.undo = append(i.undo, f) }

// Close undoes everything in reverse order.
func (i *Interface) Close() error {
	for n := len(i.undo) - 1; n >= 0; n-- {
		i.undo[n]()
	}
	i.undo = nil
	return i.Device.Close()
}

// tool finds a program of the system itself, or "". We are root, so the PATH of
// whoever started us does not decide which program that is.
func tool(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	for _, d := range []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/run/current-system/sw/bin/"} {
		if _, err := os.Stat(d + name); err == nil {
			return d + name
		}
	}
	return ""
}

func run(name string, args ...string) error {
	out, err := exec.Command(tool(name), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

const (
	resolvConf = "/etc/resolv.conf"
	resolvSave = "/etc/resolv.conf.dwaalspoor-backup"
	resolvMark = "# Written by dwaalspoor-vpn. The original is restored when it stops.\n"
)

// takeResolvConf points the system to our DNS server, for systems without
// systemd-resolved. It returns the previous servers: names outside
// .dwaalspoor keep going there in split mode.
func takeResolvConf(server netip.Addr) ([]netip.AddrPort, error) {
	old, err := os.ReadFile(resolvConf)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if i, err := os.Lstat(resolvConf); err == nil && i.Mode()&os.ModeSymlink != 0 {
		// Never write through a link: on WSL it leads to a file that all
		// distributions share. Put the link itself aside.
		os.Remove(resolvSave)
		if err := os.Rename(resolvConf, resolvSave); err != nil {
			return nil, err
		}
	} else if strings.HasPrefix(string(old), resolvMark) { // left over from a crash
		if b, err := os.ReadFile(resolvSave); err == nil {
			old = b
		}
	} else if err := os.WriteFile(resolvSave, old, 0o644); err != nil {
		return nil, err
	}
	var up []netip.AddrPort
	keep := ""
	for l := range strings.Lines(string(old)) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil && a != vnet.DNS4 && a != vnet.LoopDNS {
				up = append(up, netip.AddrPortFrom(a, 53))
			}
		} else if f[0] == "search" || f[0] == "domain" {
			keep += l
		}
	}
	err = os.WriteFile(resolvConf, []byte(resolvMark+"nameserver "+server.String()+"\n"+keep), 0o644)
	if err == nil {
		err = os.Chmod(resolvConf, 0o644) // every program reads this, also when our umask is strict
	}
	return up, err
}

func restoreResolvConf() {
	b, err := os.ReadFile(resolvConf)
	if err != nil || !strings.HasPrefix(string(b), resolvMark) {
		return // somebody else changed it in the meantime
	}
	if i, err := os.Lstat(resolvSave); err == nil && i.Mode()&os.ModeSymlink != 0 {
		os.Rename(resolvSave, resolvConf)
		return
	}
	if old, err := os.ReadFile(resolvSave); err == nil && os.WriteFile(resolvConf, old, 0o644) == nil {
		os.Remove(resolvSave)
	}
}
