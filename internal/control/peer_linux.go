package control

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// sameUser tells whether a connection from this computer was made by a user, or by
// root, who can do everything anyway. The kernel keeps a list of connections with
// their owner.
func sameUser(from, to string, uid int) bool {
	a, err := netip.ParseAddrPort(from)
	b, err2 := netip.ParseAddrPort(to)
	if err != nil || err2 != nil {
		return false
	}
	for range 3 { // the list can change while we read it
		found := false
		for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			t, err := os.ReadFile(f)
			if err != nil && f == "/proc/net/tcp" {
				return true // no list here, then this check does not exist
			}
			if who, ok := socketUser(t, a, b); ok {
				if who == nobody || who != uid && who != 0 {
					return false
				}
				found = true
			}
		}
		if found {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Every connection of this computer is in the list. In WSL a browser on Windows
	// can come in from outside.
	v, _ := os.ReadFile("/proc/version")
	return bytes.Contains(bytes.ToLower(v), []byte("microsoft"))
}

// nobody owns a connection that its program closed. The kernel lists those with
// user 0, but without the number of a file.
const nobody = -1

func socketUser(table []byte, from, to netip.AddrPort) (uid int, ok bool) {
	for s := bufio.NewScanner(bytes.NewReader(table)); s.Scan(); {
		f := strings.Fields(s.Text())
		if len(f) > 9 && procAddr(f[1]) == plain(from) && procAddr(f[2]) == plain(to) {
			if f[9] == "0" {
				return nobody, true
			}
			uid, err := strconv.Atoi(f[7])
			return uid, err == nil
		}
	}
	return 0, false
}

func plain(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }

// procAddr reads "0100007F:1DE9". The kernel prints numbers of four bytes, in the
// order of this machine.
func procAddr(s string) (out netip.AddrPort) {
	h, p, _ := strings.Cut(s, ":")
	b, err := hex.DecodeString(h)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if err != nil || err2 != nil || len(b)%4 != 0 {
		return
	}
	if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
		for i := 0; i < len(b); i += 4 {
			slices.Reverse(b[i : i+4])
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(port))
}
