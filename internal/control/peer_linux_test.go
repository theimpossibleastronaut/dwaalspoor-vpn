package control

import (
	"net"
	"os"
	"testing"
)

func TestSameUser(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	from, to := c.LocalAddr().String(), l.Addr().String()
	if !sameUser(from, to, os.Getuid()) {
		t.Error("not recognised")
	}
	if os.Getuid() != 0 && sameUser(from, to, os.Getuid()+1) {
		t.Error("somebody else is let in")
	}
	c.Close() // the kernel still lists it, now with user 0
	if sameUser(from, to, os.Getuid()) {
		t.Error("a closed connection belongs to nobody, and not to root")
	}
	for s, want := range map[string]string{"0100007F:1DE9": "127.0.0.1:7657", "0000000000000000FFFF00000100007F:1DE9": "127.0.0.1:7657", "00000000000000000000000001000000:0050": "[::1]:80"} {
		if got := procAddr(s).String(); got != want {
			t.Error(s, got)
		}
	}
}
