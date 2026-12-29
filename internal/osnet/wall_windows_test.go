package osnet

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The numbers come from fwpmtypes.h, printed by a C compiler for Windows x64.
// WireGuard for Windows uses the same ones.
func TestWallLayout(t *testing.T) {
	var f fwFilter
	var s fwSublayer
	var c fwCondition
	for name, x := range map[string][2]uintptr{
		"value": {unsafe.Sizeof(fwValue{}), 16}, "value.v": {unsafe.Offsetof(fwValue{}.v), 8}, "blob": {unsafe.Sizeof(fwBlob{}), 16},
		"net4": {unsafe.Sizeof(fwNet4{}), 8}, "net6": {unsafe.Sizeof(fwNet6{}), 17},
		"condition": {unsafe.Sizeof(c), 40}, "condition.match": {unsafe.Offsetof(c.match), 16}, "condition.value": {unsafe.Offsetof(c.value), 24},
		"sublayer": {unsafe.Sizeof(s), 72}, "sublayer.name": {unsafe.Offsetof(s.name), 16}, "sublayer.flags": {unsafe.Offsetof(s.flags), 32},
		"sublayer.provider": {unsafe.Offsetof(s.provider), 40}, "sublayer.dataSize": {unsafe.Offsetof(s.dataSize), 48}, "sublayer.weight": {unsafe.Offsetof(s.weight), 64},
		"filter": {unsafe.Sizeof(f), 200}, "filter.name": {unsafe.Offsetof(f.name), 16}, "filter.flags": {unsafe.Offsetof(f.flags), 32}, "filter.provider": {unsafe.Offsetof(f.provider), 40},
		"filter.dataSize": {unsafe.Offsetof(f.dataSize), 48}, "filter.layer": {unsafe.Offsetof(f.layer), 64}, "filter.sub": {unsafe.Offsetof(f.sub), 80}, "filter.weight": {unsafe.Offsetof(f.weight), 96},
		"filter.count": {unsafe.Offsetof(f.count), 112}, "filter.conditions": {unsafe.Offsetof(f.conditions), 120}, "filter.action": {unsafe.Offsetof(f.action), 128},
		"filter.context": {unsafe.Offsetof(f.context), 152}, "filter.reserved": {unsafe.Offsetof(f.reserved), 168}, "filter.id": {unsafe.Offsetof(f.id), 176}, "filter.effective": {unsafe.Offsetof(f.effective), 184},
	} {
		if x[0] != x[1] {
			t.Errorf("%s: %d, Windows has %d", name, x[0], x[1])
		}
	}
	if s := wallLayer.String(); s != "{D7AA1600-4E1D-4C0A-9A5A-FD5A11223344}" || wallKey(0) == wallLayer || layerOut4.String() != "{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}" {
		t.Error("GUID", s, layerOut4)
	}
}

func TestWallConditions(t *testing.T) {
	luid, apps := uint64(77), []*fwBlob{{}, {}}
	for _, r := range wallRules() {
		c, keep := wallConditions(r, apps, &luid)
		want := len(r.nets)
		if r.self {
			want += len(apps)
		}
		for _, b := range []bool{r.loop, r.tun, r.proto != 0, r.local != 0, r.remote != 0} {
			if b {
				want++
			}
		}
		if len(c) != want {
			t.Errorf("%s: %d conditions, want %d", r.name, len(c), want)
		}
		if r.weight == 0 && len(c) != 0 {
			t.Error("the last rule must match everything")
		}
		for i, p := range r.nets {
			if n, ok := keep[i].(*fwNet4); ok && p.String() == "192.168.0.0/16" && (n.addr != 0xc0a80000 || n.mask != 0xffff0000) {
				t.Errorf("%x %x", n.addr, n.mask)
			}
		}
	}
}

// Started as C:\Users\RUNNER~1\..., the kill switch must know the full name too.
func TestOwnNames(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "a folder with a long name", "x.exe")
	os.Mkdir(filepath.Dir(exe), 0o700)
	if err := os.WriteFile(exe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := windows.UTF16PtrFromString(exe)
	b := make([]uint16, 1024)
	if _, err := windows.GetShortPathName(p, &b[0], uint32(len(b))); err != nil {
		t.Fatal(err)
	}
	short := windows.UTF16ToString(b)
	if strings.Contains(short, "a folder with a long name") {
		t.Skip("this disk has no short names")
	}
	if l := ownNames(short); len(l) != 2 || l[0] != short || !strings.HasSuffix(l[1], `\a folder with a long name\x.exe`) || strings.Contains(l[1], "~") {
		t.Error(l)
	}
	if l := ownNames(ownNames(short)[1]); len(l) != 1 {
		t.Error("the same name twice", l)
	}
}

// TestWallReal closes the internet for a moment, on a real Windows with
// administrator rights. The release workflow runs it, and so can you:
//
//	$env:DWAALSPOOR_TEST_WALL=1; go test -run TestWallReal -v ./internal/osnet
func TestWallReal(t *testing.T) {
	if os.Getenv("DWAALSPOOR_TEST_WALL") == "" {
		t.Skip("only on request")
	}
	// curl.exe is part of Windows. Our own program may pass, so we need another one.
	web := func() bool {
		return exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"), "-s", "-m", "8", "-o", "NUL", "http://1.1.1.1/").Run() == nil
	}
	if !web() {
		t.Skip("no internet here")
	}
	defer wallDown()
	for round := range 2 { // the second time replaces the rules of the first
		if err := wallUp(0); err != nil {
			t.Fatal(round, err)
		}
		if web() {
			t.Fatal("another program still reaches the internet")
		}
		if c, err := net.DialTimeout("tcp", "1.1.1.1:80", 8*time.Second); err != nil {
			t.Error("our own program is blocked too:", err)
		} else {
			c.Close()
		}
	}
	if err := wallDown(); err != nil {
		t.Fatal(err)
	}
	if !web() {
		t.Fatal("the internet stays closed after wallDown")
	}
}
