// Command dwaalspoor-setup is for people on Windows who do not use a terminal. It is
// one small program with three tasks:
//
//   - With a zip file behind it, put there by tools/build, it is the installer.
//   - The installer puts it next to dwaalspoor-vpn.exe as Dwaalspoor.exe. The start
//     menu opens that one: it shows the GUI, without a black window.
//   - With -uninstall it takes everything away again. Windows starts that from its
//     list of installed programs.
//
// The questions need no rights, the work does. So after the questions it starts
// itself again as administrator, and the browser never gets those rights.
package main

import (
	"archive/zip"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"dwaalspoor-vpn/internal/i18n"
)

var (
	version = "dev" // set by the build tool
	T       = i18n.T
)

const (
	title   = "Dwaalspoor VPN"
	service = "dwaalspoor-vpn" // as in internal/cli
	entry   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\dwaalspoor-vpn`
)

type options struct {
	update                     bool // only new files, everything else stays
	auto, menu, desktop, relay bool
	user                       string // who sits at the computer: the administrator can be somebody else
}

func (o options) args() []string {
	return []string{"-install", fmt.Sprint("-update=", o.update), fmt.Sprint("-auto=", o.auto), fmt.Sprint("-menu=", o.menu), fmt.Sprint("-desktop=", o.desktop), fmt.Sprint("-relay=", o.relay), "-user=" + o.user}
}

func main() {
	runtime.LockOSThread() // a window belongs to a thread
	i18n.Use(i18n.Detect(""))
	var o options
	flag.BoolVar(&o.update, "update", false, "with -install: keep all choices of last time")
	flag.BoolVar(&o.auto, "auto", false, "with -install: start together with Windows")
	flag.BoolVar(&o.menu, "menu", false, "with -install: show it in the start menu")
	flag.BoolVar(&o.desktop, "desktop", false, "with -install: make a shortcut on the desktop")
	flag.BoolVar(&o.relay, "relay", false, "with -install: forward traffic of others, and open the firewall for that")
	flag.StringVar(&o.user, "user", "", "with -install: SID of somebody without administrator rights who may use it")
	put := flag.Bool("install", false, "install without questions, as administrator")
	ask := flag.Bool("uninstall", false, "ask, and then remove the program")
	drop := flag.Bool("remove", false, "remove the program without questions, as administrator")
	purge := flag.Bool("purge", false, "with -remove: delete the keys and settings too")
	quiet := flag.Bool("quiet", false, "write errors to the standard error output, and show no window")
	flag.Parse()
	var err error
	switch {
	case *put:
		err = install(o)
	case *drop:
		if err = remove(*purge); err == nil && !*quiet {
			message(T("inst.removed"), windows.MB_ICONINFORMATION)
		}
	case *ask:
		err = uninstall()
	default:
		var z *zip.ReadCloser
		if z, err = payload(); err == nil {
			z.Close()
			err = wizard()
		} else if errors.Is(err, zip.ErrFormat) {
			err = open(10 * time.Second)
		}
	}
	if err != nil {
		if *quiet {
			fmt.Fprintln(os.Stderr, "dwaalspoor-setup:", err)
		} else {
			message(err.Error(), windows.MB_ICONERROR)
		}
		os.Exit(1)
	}
}

func message(s string, kind uint32) int32 {
	text, _ := windows.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	caption, _ := windows.UTF16PtrFromString(title)
	r, _ := windows.MessageBox(0, text, caption, kind|windows.MB_SETFOREGROUND)
	return r
}

// payload is the zip file behind this program.
func payload() (*zip.ReadCloser, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return zip.OpenReader(self)
}

// places are where the program and its data are. Windows itself tells: an
// administrator should not believe the environment of somebody else.
func places() (dir, data string, err error) {
	p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	d, e := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	return filepath.Join(p, "dwaalspoor-vpn"), filepath.Join(d, "dwaalspoor-vpn"), cmp.Or(err, e)
}

func shortcuts() (menu, desktop string, err error) {
	m, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	d, e := windows.KnownFolderPath(windows.FOLDERID_PublicDesktop, 0)
	return filepath.Join(m, "Dwaalspoor.lnk"), filepath.Join(d, "Dwaalspoor.lnk"), cmp.Or(err, e)
}

// hidden runs a program without a window. What it says is the error when it fails.
func hidden(exe string, args ...string) error {
	c := exec.Command(exe, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := c.CombinedOutput()
	if s := strings.TrimSpace(string(out)); err != nil && s != "" {
		return errors.New(s)
	}
	return err
}

func cli(dir string, args ...string) error {
	return hidden(filepath.Join(dir, "dwaalspoor-vpn.exe"), append(args, "--lang", i18n.Current())...)
}

// ----------------------------------------------------------------- the GUI

// open shows the GUI, and starts the service when it is not running. Right after a
// start it takes a moment before the node answers.
func open(patience time.Duration) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if _, up := state(); !up {
		sys, err := windows.GetSystemDirectory()
		if err != nil {
			return err
		}
		p, err := elevated(0, filepath.Join(sys, "sc.exe"), "start", service)
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return nil
		} else if err != nil {
			return err
		}
		if err := finish(p); err != nil {
			return errors.New(T("inst.nostart"))
		}
		patience = time.Minute
	}
	return show(filepath.Dir(self), patience)
}

func show(dir string, patience time.Duration) error {
	_, data, err := places()
	if err != nil {
		return err
	}
	for end := time.Now().Add(patience); ; time.Sleep(500 * time.Millisecond) {
		if err := cli(dir, "gui", "--dir", data); err == nil || time.Now().After(end) {
			return err
		}
	}
}

// state tells whether the service is there, and whether it runs. Everybody may ask.
func state() (there, up bool) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(m)
	n, _ := windows.UTF16PtrFromString(service)
	s, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS
	return true, windows.QueryServiceStatus(s, &st) == nil && st.CurrentState != windows.SERVICE_STOPPED
}

// --------------------------------------------------------- as administrator

// with does something with the service, when it exists.
func with(f func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(service)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	} else if err != nil {
		return err
	}
	defer s.Close()
	return f(s)
}

// stop waits until the service has gone. was tells whether it was running.
func stop() (was bool, err error) {
	return was, with(func(s *mgr.Service) error {
		for range 120 {
			st, err := s.Query()
			if err != nil || st.State == svc.Stopped {
				return err
			}
			was = true
			s.Control(svc.Stop) // again and again: it does not listen while it starts
			time.Sleep(500 * time.Millisecond)
		}
		return errors.New(T("inst.nostop"))
	})
}

func start() error {
	return with(func(s *mgr.Service) error {
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
		return nil
	})
}

// discard removes a file. One that is in use gets another name, and disappears when
// the computer restarts.
func discard(file string) error {
	err := os.Remove(file)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	aside := file + "." + strconv.FormatInt(time.Now().UnixNano(), 36) + ".old"
	if os.Rename(file, aside) != nil {
		return err
	}
	return atRestart(aside)
}

func atRestart(file string) error {
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

// asAdministrators lets the group own what this program makes from now on, and the
// programs that it starts. Without UAC, Windows takes the user instead, and an owner
// has all rights in Program Files: then every program of theirs could replace the
// service, and "install" refuses that.
func asAdministrators() error {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	var t windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_DEFAULT, &t); err != nil {
		return err
	}
	defer t.Close()
	owner := struct{ sid *windows.SID }{admins} // TOKEN_OWNER
	return windows.SetTokenInformation(t, windows.TokenOwner, (*byte)(unsafe.Pointer(&owner)), uint32(unsafe.Sizeof(owner)))
}

func install(o options) (err error) {
	if err := asAdministrators(); err != nil {
		return err
	}
	z, err := payload()
	if err != nil {
		return err
	}
	defer z.Close()
	dir, data, err := places()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// First everything on the disk, then the switch. A full disk does no harm then.
	var names []string
	size := uint64(0)
	defer func() {
		for _, n := range names {
			os.Remove(filepath.Join(dir, n+".new"))
		}
	}()
	for _, f := range z.File {
		n := filepath.Base(f.Name)
		names, size = append(names, n), size+f.UncompressedSize64
		if err := unpack(f, filepath.Join(dir, n+".new")); err != nil {
			return err
		}
	}
	was, err := stop()
	if err != nil {
		return err
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := discard(p); err != nil {
			return err
		}
		if err := os.Rename(p+".new", p); err != nil {
			return err
		}
	}
	if !o.update {
		if err := settle(o, dir, data); err != nil {
			return err
		}
	}
	if err := register(dir, names, size); err != nil {
		return err
	}
	if o.update && !was {
		return nil
	}
	return start()
}

func unpack(f *zip.File, to string) error {
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	w, err := os.Create(to)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r) // checks the checksum too
	return cmp.Or(err, w.Close())
}

// settle does what somebody chose in the window.
func settle(o options, dir, data string) error {
	_, err := os.Stat(filepath.Join(data, "config.toml"))
	fresh := errors.Is(err, os.ErrNotExist)
	a := []string{"install", "--dir", data}
	if o.user != "" {
		a = append(a, "--user", o.user)
	}
	if !o.auto {
		a = append(a, "--manual")
	}
	if err := cli(dir, a...); err != nil {
		return err
	}
	if err := cli(dir, "config", "set", "participate.enabled", strconv.FormatBool(o.relay), "--dir", data); err != nil {
		return err
	}
	if fresh { // a browser knows the language of its user, a service does not
		if err := cli(dir, "config", "set", "node.language", "auto", "--dir", data); err != nil {
			return err
		}
	}
	if err := firewall(dir, o.relay); err != nil {
		return err
	}
	menu, desktop, err := shortcuts()
	if err != nil {
		return err
	}
	for at, on := range map[string]bool{menu: o.menu, desktop: o.desktop} {
		if err := discard(at); err != nil {
			return err
		}
		if on {
			if err := shortcut(at, filepath.Join(dir, "Dwaalspoor.exe"), T("app.short")); err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
		}
	}
	return nil
}

// firewall lets others reach the node, or no longer. Without a rule Windows drops
// them, and it does not ask anything for a service.
func firewall(dir string, on bool) error {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	netsh, rule := filepath.Join(sys, "netsh.exe"), "name="+title
	hidden(netsh, "advfirewall", "firewall", "delete", "rule", rule) // fails when there is none
	if !on {
		return nil
	}
	return hidden(netsh, "advfirewall", "firewall", "add", "rule", rule, "dir=in", "action=allow", "protocol=UDP", "program="+filepath.Join(dir, "dwaalspoor-vpn.exe"))
}

// register puts the program in the list of installed programs. The names of the files
// are there too: whatever else is in the directory, like a backup, is not ours to remove.
func register(dir string, files []string, size uint64) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, entry, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	exe := filepath.Join(dir, "Dwaalspoor.exe")
	for n, v := range map[string]string{"DisplayName": title, "DisplayVersion": version, "DisplayIcon": exe, "Publisher": "The Impossible Astronaut", "InstallLocation": dir, "URLInfoAbout": "https://github.com/theimpossibleastronaut/dwaalspoor-vpn",
		"UninstallString": `"` + exe + `" -uninstall`, "QuietUninstallString": `"` + exe + `" -remove -quiet`} {
		err = cmp.Or(err, k.SetStringValue(n, v))
	}
	for n, v := range map[string]uint32{"NoModify": 1, "NoRepair": 1, "EstimatedSize": uint32(size / 1024)} {
		err = cmp.Or(err, k.SetDWordValue(n, v))
	}
	return cmp.Or(err, k.SetStringsValue("Files", files))
}

// installed is the version that the installer put here before, or "".
func installed() (v string, files []string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, entry, registry.QUERY_VALUE)
	if err != nil {
		return "", nil
	}
	defer k.Close()
	v, _, _ = k.GetStringValue("DisplayVersion")
	files, _, _ = k.GetStringsValue("Files")
	return v, files
}

func uninstall() error {
	if message(T("inst.remove"), windows.MB_OKCANCEL|windows.MB_ICONQUESTION) != 1 { // IDOK
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	_, data, err := places()
	if err != nil {
		return err
	}
	args := []string{"-remove"}
	if message(T("inst.remove.data", data), windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2) == 6 { // IDYES
		args = append(args, "-purge")
	}
	if _, err = elevated(0, self, args...); errors.Is(err, windows.ERROR_CANCELLED) {
		return nil
	}
	return err // the other one tells how it went
}

func remove(purge bool) error {
	dir, data, err := places()
	if err != nil {
		return err
	}
	if _, err := stop(); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "dwaalspoor-vpn.exe")); err == nil {
		if err := cli(dir, "cleanup", "--dir", data); err != nil { // the rules of the kill switch
			return err
		}
		if err := with(func(*mgr.Service) error { return cli(dir, "uninstall", "--dir", data) }); err != nil {
			return err
		}
	}
	if err := firewall(dir, false); err != nil {
		return err
	}
	menu, desktop, err := shortcuts()
	if err != nil {
		return err
	}
	_, files := installed()
	for i, f := range files {
		files[i] = filepath.Join(dir, filepath.Base(f))
	}
	for _, f := range append(files, menu, desktop) {
		if err := discard(f); err != nil {
			return err
		}
	}
	if os.Remove(dir) != nil {
		atRestart(dir) // only when nothing else is in it
	}
	if purge {
		if err := os.RemoveAll(data); err != nil {
			return err
		}
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, entry); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}
