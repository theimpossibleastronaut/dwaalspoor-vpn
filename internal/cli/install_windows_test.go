package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSecureDir(t *testing.T) {
	d := filepath.Join(t.TempDir(), "data")
	if err := secureDir(d); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "x"), nil, 0o600); err != nil {
		t.Fatal("we cannot use it ourselves:", err)
	}
	// Somebody gives themselves a way in. The next start removes it.
	if out, err := exec.Command("icacls", d, "/grant", "*S-1-1-0:(OI)(CI)F").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if ok, err := onlyAdmins(d, canChange); ok || err != nil {
		t.Fatal("everyone can write, and nobody notices", err)
	}
	if err := secureDir(d); err != nil {
		t.Fatal(err)
	}
	const guest = "S-1-5-21-1-2-3-1001"
	if err := secureDir(d, guest); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{d, filepath.Join(d, "x")} {
		if sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, security); err != nil || !strings.Contains(sd.String(), ";0x1200a9;;;"+guest+")") {
			t.Error("a guest can only read:", p, sd, err)
		}
	}
	if secureDir(d, "S-1-5-21-1)(A;;FA;;;WD") == nil {
		t.Error("a user that is no user")
	}
	if err := secureDir(d); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{d, filepath.Join(d, "x")} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, security)
		if err != nil {
			t.Fatal(err)
		}
		if s := sd.String(); strings.Contains(s, ";WD)") || strings.Contains(s, ";BU)") || strings.Contains(s, guest) {
			t.Error("others still have rights:", p, s)
		}
	}
}

func TestOnlyAdmins(t *testing.T) {
	if ok, err := onlyAdmins(filepath.Join(os.Getenv("SystemRoot"), "System32"), canChange); !ok || err != nil {
		t.Error("System32", ok, err)
	}
	exe := filepath.Join(t.TempDir(), "x.exe")
	os.WriteFile(exe, nil, 0o700)
	if ok, err := onlyAdmins(exe, canChange); ok || err != nil {
		t.Error("a program in a directory of a user", ok, err)
	}
}

func TestSafeToRun(t *testing.T) {
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	if err := safeToRun(filepath.Join(sys, "cmd.exe")); err != nil {
		t.Error(err)
	}
	// The program and its directory are fine, but a user can replace what is above.
	link := filepath.Join(t.TempDir(), "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, sys).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	defer os.Remove(link) // only the link
	if safeToRun(filepath.Join(link, "drivers", "etc", "hosts")) == nil {
		t.Error("a user can put another directory in the place of this one")
	}
}
