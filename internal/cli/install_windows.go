package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "dwaalspoor-vpn"

// secureDir removes inherited rights: by default every user may read ProgramData.
func secureDir(d string) error {
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	a := []string{d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"}
	if u, err := user.Current(); err == nil {
		a = append(a, "*"+u.Uid+":(OI)(CI)F")
	}
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe"), a...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("cannot protect %s: %s", d, out)
	}
	return nil
}

func shareWithGroup(string) {}

type handler struct{ f func(context.Context) error }

func (h handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.f(ctx) }()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
			}
		}
	}
}

func asWindowsService(f func(context.Context) error) (bool, error) {
	if in, err := svc.IsWindowsService(); err != nil || !in {
		return false, nil
	}
	return true, svc.Run(serviceName, handler{f})
}

func install(exe, dir string) (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := m.CreateService(serviceName, exe, mgr.Config{DisplayName: "Dwaalspoor VPN", StartType: mgr.StartAutomatic, DelayedAutoStart: true}, "run", "--dir", dir)
	if err != nil {
		return "", err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 3600)
	return "sc start " + serviceName, nil
}

func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	s.Control(svc.Stop)
	return s.Delete()
}
