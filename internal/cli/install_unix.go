//go:build !windows

package cli

import (
	"context"
	"embed"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"dwaalspoor-vpn/internal/control"
)

// secureDir makes the data directory, for the owner only. Root does not work in a
// directory of somebody else: that user could put links in it, and root would
// write to wherever they point.
func secureDir(d string, _ ...string) error {
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	i, err := os.Stat(d)
	if err != nil {
		return err
	}
	if s, ok := i.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 && int(s.Uid) != 0 && int(s.Uid) != person() {
		return errors.New(T("msg.foreigndir", d))
	}
	if i.Mode().Perm()&0o027 != 0 {
		return os.Chmod(d, 0o700)
	}
	return nil
}

// safeToRun refuses to install a service that somebody else can replace: the
// system runs it as root, at every start.
func safeToRun(exe string) error {
	for _, p := range []string{exe, dir} {
		if !plainPath.MatchString(p) { // it goes into a script, and into a file of systemd
			return errors.New(T("msg.badpath", p))
		}
	}
	for p := exe; ; p = filepath.Dir(p) {
		i, err := os.Stat(p)
		if err != nil {
			return err
		}
		s, ok := i.Sys().(*syscall.Stat_t)
		group := i.Mode().Perm()&0o020 != 0 && ok && s.Gid != 0
		if g, err := user.LookupGroup("staff"); group && err == nil && runtime.GOOS == "linux" && g.Gid == strconv.Itoa(int(s.Gid)) {
			group = false // Debian gives /usr/local to this group, for administrators
		}
		if ok && s.Uid != 0 || i.Mode().Perm()&0o002 != 0 || group {
			good := "/usr/local/bin"
			if runtime.GOOS == "darwin" { // Homebrew gives that one to a user
				good = "/Library/dwaalspoor-vpn"
			}
			return errors.New(T("msg.unsafe", p, good))
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

var plainPath = regexp.MustCompile(`^/[A-Za-z0-9/._+@-]*$`)

// shareWithGroup lets members of the group "dwaalspoor" use the CLI and GUI of
// a system service without sudo. They can do everything that the owner can. That
// includes a backup, with all keys in it: the files are root only, but that does
// not protect them against this group.
func shareWithGroup(d string) {
	g, err := user.LookupGroup("dwaalspoor")
	if err != nil || os.Geteuid() != 0 {
		return
	}
	gid, _ := strconv.Atoi(g.Gid)
	os.Chown(d, 0, gid)
	os.Chmod(d, 0o710)
	for _, f := range []string{control.AdminFile, control.AgentFile, "config.toml"} {
		p := filepath.Join(d, f)
		os.Chown(p, 0, gid)
		os.Chmod(p, 0o640)
	}
}

func asWindowsService(func(context.Context) error) (bool, error) { return false, nil }

const unitPath = "/etc/systemd/system/dwaalspoor-vpn.service"

// The service files are separate, so packages can use the same ones.
//
//go:embed units
var units embed.FS

func servicePath() (path, tpl, start string, mode os.FileMode, err error) {
	switch runtime.GOOS {
	case "linux":
		if _, err := os.Stat("/run/systemd/system"); err != nil {
			return "", "", "", 0, errors.New("systemd is not running here; start \"dwaalspoor-vpn run\" with your own init system")
		}
		return unitPath, "systemd.service", "sudo systemctl enable --now dwaalspoor-vpn", 0o644, nil
	case "freebsd":
		return "/usr/local/etc/rc.d/dwaalspoor_vpn", "freebsd.rc", "sysrc dwaalspoor_vpn_enable=YES && service dwaalspoor_vpn start", 0o755, nil
	case "openbsd":
		return "/etc/rc.d/dwaalspoor_vpn", "openbsd.rc", "rcctl enable dwaalspoor_vpn && rcctl start dwaalspoor_vpn", 0o755, nil
	case "darwin":
		p := "/Library/LaunchDaemons/dwaalspoor-vpn.plist"
		return p, "launchd.plist", "sudo launchctl bootstrap system " + p, 0o644, nil
	}
	return "", "", "", 0, errors.New("not supported on this system yet")
}

func install(exe, dir string, _ bool) (string, error) {
	p, t, start, mode, err := servicePath()
	if err != nil {
		return "", err
	}
	b, err := units.ReadFile("units/" + t)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, []byte(strings.NewReplacer("@BIN@", exe, "@DIR@", dir).Replace(string(b))), mode); err != nil {
		return "", err
	}
	if runtime.GOOS == "linux" {
		exec.Command("systemctl", "daemon-reload").Run()
	}
	return start, nil
}

func uninstall() error {
	p, _, _, _, err := servicePath()
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "linux":
		exec.Command("systemctl", "disable", "--now", "dwaalspoor-vpn").Run()
	case "freebsd":
		exec.Command("service", "dwaalspoor_vpn", "stop").Run()
	case "openbsd":
		exec.Command("rcctl", "stop", "dwaalspoor_vpn").Run()
	case "darwin":
		exec.Command("launchctl", "bootout", "system/dwaalspoor-vpn").Run()
	}
	return os.Remove(p)
}
