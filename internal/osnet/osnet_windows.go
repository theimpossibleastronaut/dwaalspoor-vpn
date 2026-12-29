package osnet

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"dwaalspoor-vpn/internal/vnet"
)

// The official signed driver library. It is loaded from the directory of our
// own program only: searching the PATH would let anyone plant a fake one.
var (
	wintun     *windows.LazyDLL
	wintunOnce sync.Once
)

func proc(name string) *windows.LazyProc {
	wintunOnce.Do(func() {
		exe, _ := os.Executable()
		wintun = windows.NewLazyDLL(filepath.Join(filepath.Dir(exe), "wintun.dll"))
	})
	return wintun.NewProc(name)
}

var physical atomic.Uint32 // interface index our own sockets are tied to (0: no preference)

const ipUnicastIf = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF

func Control(network, address string, c syscall.RawConn) error {
	idx := physical.Load()
	if idx == 0 {
		return nil
	}
	return c.Control(func(fd uintptr) {
		windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(int32(bits.ReverseBytes32(idx)))) // network byte order
		windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipUnicastIf, int(idx))
	})
}

func OnRemote(netip.Addr, bool) {}

// findPhysical looks for the interface with a gateway and the lowest metric.
func findPhysical(not string) uint32 {
	size := uint32(32 << 10)
	for range 4 {
		b := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&b[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return 0
		}
		best, metric := uint32(0), ^uint32(0)
		for a := first; a != nil; a = a.Next {
			if a.OperStatus == windows.IfOperStatusUp && a.FirstGatewayAddress != nil && windows.UTF16PtrToString(a.FriendlyName) != not && a.Ipv4Metric < metric {
				best, metric = a.IfIndex, a.Ipv4Metric
			}
		}
		return best
	}
	return 0
}

type device struct {
	adapter, session uintptr
	wait             windows.Handle
	quit             windows.Handle
	mu               sync.RWMutex
	closed           bool
}

func (d *device) Read(b []byte) (int, error) {
	for {
		d.mu.RLock()
		if d.closed {
			d.mu.RUnlock()
			return 0, os.ErrClosed
		}
		var n uint32
		p, _, err := proc("WintunReceivePacket").Call(d.session, uintptr(unsafe.Pointer(&n)))
		if p != 0 {
			k := copy(b, unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&p))), n))
			proc("WintunReleaseReceivePacket").Call(d.session, p)
			d.mu.RUnlock()
			return k, nil
		}
		d.mu.RUnlock()
		if err != windows.ERROR_NO_MORE_ITEMS {
			return 0, err
		}
		windows.WaitForMultipleObjects([]windows.Handle{d.wait, d.quit}, false, windows.INFINITE)
	}
}

func (d *device) Write(b []byte) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return 0, os.ErrClosed
	}
	p, _, err := proc("WintunAllocateSendPacket").Call(d.session, uintptr(len(b)))
	if p == 0 {
		if err == windows.ERROR_BUFFER_OVERFLOW {
			return len(b), nil // ring is full: drop, like any router
		}
		return 0, err
	}
	copy(unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&p))), len(b)), b)
	proc("WintunSendPacket").Call(d.session, p)
	return len(b), nil
}

func (d *device) Close() error {
	windows.SetEvent(d.quit)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	proc("WintunEndSession").Call(d.session)
	proc("WintunCloseAdapter").Call(d.adapter)
	return nil
}

func Up(s Setup) (*Interface, error) {
	physical.Store(findPhysical(s.Name))
	if err := Driver(); err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(s.Name)
	if err != nil {
		return nil, err
	}
	typ, _ := windows.UTF16PtrFromString("Dwaalspoor")
	// A fixed GUID keeps Windows from collecting "Network 2", "Network 3", ...
	guid := windows.GUID{Data1: 0xd7aa1500, Data2: 0x4e1d, Data3: 0x4c0a, Data4: [8]byte{0x9a, 0x5a, 0xfd, 0x5a, 0x11, 0x22, 0x33, 0x44}}
	a, _, err := proc("WintunCreateAdapter").Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(typ)), uintptr(unsafe.Pointer(&guid)))
	if a == 0 {
		return nil, fmt.Errorf("cannot create the interface (administrator rights needed): %w", err)
	}
	ses, _, err := proc("WintunStartSession").Call(a, 0x800000) // 8 MiB ring
	if ses == 0 {
		proc("WintunCloseAdapter").Call(a)
		return nil, fmt.Errorf("wintun session: %w", err)
	}
	w, _, _ := proc("WintunGetReadWaitEvent").Call(ses)
	quit, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	i := &Interface{Device: &device{adapter: a, session: ses, wait: windows.Handle(w), quit: quit}}
	fail := func(err error) (*Interface, error) { i.Close(); return nil, err }
	if s.Full && s.KillSwitch { // first the wall, then the road through it
		var luid uint64
		proc("WintunGetAdapterLUID").Call(a, uintptr(unsafe.Pointer(&luid)))
		if err := wallUp(luid); err != nil {
			return fail(fmt.Errorf("kill switch: %w", err))
		}
		i.Guarded = true
		i.onClose(func() {
			if !i.Hold {
				wallDown()
			}
		})
	}
	cmds := [][]string{
		{netsh, "interface", "ipv4", "set", "address", "name=" + s.Name, "static", vnet.TUN4.String(), "255.254.0.0", "store=active"},
		{netsh, "interface", "ipv4", "set", "subinterface", s.Name, fmt.Sprintf("mtu=%d", MTU), "store=active"},
	}
	i.NoIPv6 = run(netsh, "interface", "ipv6", "add", "address", "interface="+s.Name, s.Addr6.String()+"/16", "store=active") != nil
	if !i.NoIPv6 {
		cmds = append(cmds, []string{netsh, "interface", "ipv6", "set", "subinterface", s.Name, fmt.Sprintf("mtu=%d", MTU), "store=active"})
	}
	if s.Full {
		cmds = append(cmds,
			[]string{netsh, "interface", "ipv4", "add", "route", "0.0.0.0/1", s.Name, "metric=0", "store=active"},
			[]string{netsh, "interface", "ipv4", "add", "route", "128.0.0.0/1", s.Name, "metric=0", "store=active"})
	}
	if s.Full && !i.NoIPv6 {
		cmds = append(cmds,
			[]string{netsh, "interface", "ipv6", "add", "route", "::/1", s.Name, "metric=0", "store=active"},
			[]string{netsh, "interface", "ipv6", "add", "route", "8000::/1", s.Name, "metric=0", "store=active"})
	}
	for _, p := range s.Reach {
		// A high metric: when we are in that network ourselves, the direct way wins.
		if fam := map[bool]string{true: "ipv4", false: "ipv6"}[p.Addr().Is4()]; fam == "ipv4" || !i.NoIPv6 {
			cmds = append(cmds, []string{netsh, "interface", fam, "add", "route", p.String(), s.Name, "metric=5000", "store=active"})
		}
	}
	for _, c := range cmds {
		if err := run(c[0], c[1:]...); err != nil {
			return fail(err)
		}
	}
	if s.ManageDNS {
		ns := []string{".dwaalspoor"}
		if s.Full {
			ns = append(ns, ".") // all names, also when other interfaces have a DNS server
		}
		if err := addNRPT(vnet.DNS4, ns...); err != nil {
			return fail(err)
		}
		i.onClose(func() { dropNRPT() })
	}
	return i, nil
}

// system32 is where the programs of Windows itself are. It does not ask the
// environment, because that is of whoever started us.
func system32(name string) string {
	d, _ := windows.GetSystemDirectory()
	return filepath.Join(d, name)
}

var netsh = system32("netsh.exe")

func powershell(cmd string) error {
	return run(system32(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", strings.TrimSpace(cmd)+"; Clear-DnsClientCache")
}

func dropNRPT() error {
	return powershell("Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'dwaalspoor-vpn' } | Remove-DnsClientNrptRule -Force")
}

func Cleanup(name string) error { return errors.Join(dropNRPT(), wallDown()) }

// Refresh finds the new physical interface after a network change.
func Refresh(name string) { physical.Store(findPhysical(name)) }

// Driver reports whether wintun.dll is there.
func Driver() error {
	if proc("WintunCreateAdapter").Find() != nil {
		return errors.New("wintun.dll not found next to dwaalspoor-vpn.exe: run get-wintun.ps1 or download it from https://www.wintun.net")
	}
	return nil
}

// CanForward: is there a gateway mode on this system?
const CanForward = false

// Ready tells what is missing for a network interface, or nil.
func Ready() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return ErrRights
	}
	return Driver()
}

func addNRPT(server netip.Addr, names ...string) error {
	dropNRPT()
	for _, n := range names {
		if err := powershell(fmt.Sprintf("Add-DnsClientNrptRule -Namespace '%s' -NameServers '%s' -Comment 'dwaalspoor-vpn'", n, server)); err != nil {
			return err
		}
	}
	return nil
}

// LoopbackDNS sends questions about .dwaalspoor to the DNS server of loopback
// mode. Windows has this built in; it needs administrator rights, no driver.
func LoopbackDNS() ([]netip.AddrPort, func(), error) {
	return nil, func() { dropNRPT() }, addNRPT(vnet.LoopDNS, ".dwaalspoor")
}

// Marks tells whether Control takes a socket out of the tunnel. On BSD a route
// for each address does that, for all programs.
const Marks = true
