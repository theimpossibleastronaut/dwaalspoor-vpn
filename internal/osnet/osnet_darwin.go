package osnet

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// openTUN makes the interface. It exists as long as the file is open.
func openTUN(name string) (*os.File, error) {
	n, err := strconv.ParseUint(strings.TrimPrefix(name, "utun"), 10, 16)
	if err != nil {
		return nil, fmt.Errorf("%q is not utun and a number", name)
	}
	const control = 2 // SYSPROTO_CONTROL
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, control)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	i := &unix.CtlInfo{}
	copy(i.Name[:], "com.apple.net.utun_control")
	if err = unix.IoctlCtlInfo(fd, i); err == nil {
		if err = unix.Connect(fd, &unix.SockaddrCtl{ID: i.Id, Unit: uint32(n) + 1}); err == nil {
			err = unix.SetNonblock(fd, true)
		}
	}
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("cannot make %s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}
