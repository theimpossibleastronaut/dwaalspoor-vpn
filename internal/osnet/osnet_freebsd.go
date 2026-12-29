package osnet

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tunSIFHEAD = 0x80047460 // packets with an address family header
	tunSIFMODE = 0x8004745e
)

func openTUN(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/"+name, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open /dev/%s: %w", name, err)
	}
	head, mode := int32(1), int32(unix.IFF_BROADCAST|unix.IFF_MULTICAST)
	for _, c := range []struct {
		req uintptr
		p   *int32
	}{{tunSIFHEAD, &head}, {tunSIFMODE, &mode}} {
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), c.req, uintptr(unsafe.Pointer(c.p))); e != 0 {
			unix.Close(fd)
			return nil, fmt.Errorf("tun mode: %w", e)
		}
	}
	return os.NewFile(uintptr(fd), name), nil
}
