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
	"runtime"
	"strconv"
	"strings"

	"dwaalspoor-vpn/internal/control"
)

func secureDir(d string) error {
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	if i, err := os.Stat(d); err == nil && i.Mode().Perm()&0o027 != 0 {
		return os.Chmod(d, 0o700)
	}
	return nil
}

// shareWithGroup lets members of the group "dwaalspoor" use the CLI and GUI of
// a system service without sudo. The keys and the database stay root only.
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
	}
	return "", "", "", 0, errors.New("not supported on this system yet")
}

func install(exe, dir string) (string, error) {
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
	}
	return os.Remove(p)
}
