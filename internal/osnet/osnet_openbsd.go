package osnet

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openTUN(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/"+name, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open /dev/%s (run \"cd /dev && sh MAKEDEV %s\" once): %w", name, name, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}
