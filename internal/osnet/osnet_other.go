//go:build !linux && !windows && !freebsd && !openbsd && !darwin

package osnet

import (
	"errors"
	"net/netip"
	"syscall"
)

func Control(network, address string, c syscall.RawConn) error { return nil }
func OnRemote(netip.Addr, bool)                                {}
func Up(Setup) (*Interface, error) {
	return nil, errors.New("no network interface support on this system yet; set vpn.adapter to none for SOCKS5 only")
}
func Cleanup(string) error { return nil }

func Refresh(string) {}

func Driver() error { return nil }
func LoopbackDNS() ([]netip.AddrPort, func(), error) {
	return nil, func() {}, errors.New("not supported on this system yet")
}

const CanForward = false

func Ready() error { return ErrTUN }

// Marks tells whether Control takes a socket out of the tunnel. On BSD a route
// for each address does that, for all programs.
const Marks = false
