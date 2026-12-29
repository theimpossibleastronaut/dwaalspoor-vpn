package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "dwaalspoor-vpn"

const (
	sidSystem = "S-1-5-18"
	sidAdmins = "S-1-5-32-544"
	// TrustedInstaller owns Windows itself.
	sidInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

const security = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION

// secureDir makes the data directory, for the system, the administrators and the
// current user only. By default every user may read ProgramData, and make
// directories in it: whoever made ours before us would own it, and with that all
// that comes in it. The guests are people without administrator rights who may use
// the node. They can only read: the service runs as the system, and whoever can put
// a link in its directory can let it write anywhere.
func secureDir(d string, guests ...string) error {
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	if i, err := os.Lstat(d); err != nil {
		return err
	} else if i.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return errors.New(T("msg.foreigndir", d))
	}
	me, err := user.Current()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, security)
	if err != nil {
		return err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return err
	}
	owner, admin := o.String(), windows.GetCurrentProcessToken().IsElevated()
	if owner != sidSystem && owner != sidAdmins && owner != me.Uid {
		return errors.New(T("msg.foreigndir", d))
	}
	who := []string{sidSystem, sidAdmins}
	if me.Uid == sidSystem {
		// The service leaves the rights as "install" made them: with those, the user
		// who did that can use the CLI without being administrator.
		if c, _, err := sd.Control(); err == nil && c&windows.SE_DACL_PROTECTED != 0 {
			return nil
		}
	} else {
		who = append(who, me.Uid)
	}
	acl := "D:P"
	for _, s := range who {
		acl += "(A;OICI;FA;;;" + s + ")"
	}
	for _, g := range guests {
		if g == "" || slices.Contains(who, g) {
			continue
		}
		s, err := windows.StringToSid(g)
		if err != nil {
			return fmt.Errorf("--user %q: %w", g, err)
		}
		acl += "(A;OICI;FRFX;;;" + s.String() + ")"
	}
	n, err := windows.SecurityDescriptorFromString(acl)
	if err != nil {
		return err
	}
	list, _, err := n.DACL()
	if err != nil {
		return err
	}
	what, to := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION), (*windows.SID)(nil)
	if admin && owner == me.Uid && me.Uid != sidSystem { // then the service recognises it as well
		if to, err = windows.StringToSid(sidAdmins); err != nil {
			return err
		}
		what |= windows.OWNER_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, what, to, nil, list, nil); err != nil {
		return fmt.Errorf("cannot protect %s: %w", d, err)
	}
	return nil
}

// safeToRun refuses to install a service that somebody else can replace: Windows
// runs it as the system, at every start. The driver library is loaded from the
// same directory.
func safeToRun(exe string) error {
	what := uint32(canChange)
	if dll := filepath.Join(filepath.Dir(exe), "wintun.dll"); filepath.Base(exe) != "wintun.dll" {
		if _, err := os.Lstat(dll); err == nil {
			if err := safeToRun(dll); err != nil {
				return err
			}
		}
	}
	for p := exe; ; p = filepath.Dir(p) {
		if p != exe && p != filepath.Dir(exe) {
			what = canReplace // from here on new files do no harm: every user may make directories in C:\
		}
		i, err := os.Lstat(p)
		if err != nil {
			return err
		}
		ok, err := onlyAdmins(p, what)
		if err != nil {
			return err
		}
		if !ok || i.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 { // a link can lead somewhere else tomorrow
			return errors.New(T("msg.unsafe", p, `C:\Program Files\dwaalspoor-vpn`))
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// Rights with which somebody can put something else in the place of a file or
// directory, and those with which they can change what is in it.
const (
	deleteChild = 0x40
	canReplace  = windows.GENERIC_ALL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | deleteChild
	canChange   = canReplace | windows.GENERIC_WRITE | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA
)

// onlyAdmins tells whether only administrators have any of these rights.
func onlyAdmins(p string, what uint32) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, security)
	if err != nil {
		return false, err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	trusted := []string{sidSystem, sidAdmins, sidInstaller}
	if !slices.Contains(trusted, o.String()) {
		return false, nil
	}
	list, _, err := sd.DACL()
	if err != nil || list == nil { // no list: everyone may do everything
		return false, err
	}
	for i := range uint32(list.AceCount) {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &a); err != nil {
			return false, err
		}
		if a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || a.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || uint32(a.Mask)&what == 0 {
			continue
		}
		if s := (*windows.SID)(unsafe.Pointer(&a.SidStart)).String(); !slices.Contains(trusted, s) {
			return false, nil
		}
	}
	return true, nil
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

func install(exe, dir string, manual bool) (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	c := mgr.Config{DisplayName: "Dwaalspoor VPN", StartType: mgr.StartAutomatic, DelayedAutoStart: true}
	if manual {
		c.StartType, c.DelayedAutoStart = mgr.StartManual, false
	}
	s, err := m.CreateService(serviceName, exe, c, "run", "--dir", dir)
	if errors.Is(err, windows.ERROR_SERVICE_EXISTS) { // it stays, and gets the settings of now
		if s, err = m.OpenService(serviceName); err != nil {
			return "", err
		}
		defer s.Close()
		now, err := s.Config()
		if err != nil {
			return "", err
		}
		now.BinaryPathName, now.StartType, now.DelayedAutoStart = windows.ComposeCommandLine([]string{exe, "run", "--dir", dir}), c.StartType, c.DelayedAutoStart
		return "sc start " + serviceName, s.UpdateConfig(now)
	} else if err != nil {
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
