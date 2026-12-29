//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSafeToRun(t *testing.T) {
	old := dir
	defer func() { dir = old }()
	dir = "/var/lib/dwaalspoor-vpn"
	p := filepath.Join(t.TempDir(), "dwaalspoor-vpn")
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if safeToRun(p) == nil {
		t.Error("a program that a user can replace") // /tmp is for everyone, also when root runs this test
	}
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip(err)
	}
	if err := safeToRun(sh); err != nil {
		t.Error("a program of the system:", err)
	}
	for _, d := range []string{"/var/lib/a b", "/x;reboot", "/x\nUser=root", "relative", "/%n", "/$HOME"} {
		if dir = d; safeToRun(sh) == nil {
			t.Errorf("%q goes into a script", d)
		}
	}
}
