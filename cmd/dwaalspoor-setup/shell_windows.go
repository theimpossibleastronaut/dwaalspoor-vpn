package main

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32          = windows.NewLazySystemDLL("shell32.dll")
	ole32            = windows.NewLazySystemDLL("ole32.dll")
	shellExecuteEx   = shell32.NewProc("ShellExecuteExW")
	coCreateInstance = ole32.NewProc("CoCreateInstance")
)

type shellExecuteInfo struct {
	size, mask              uint32
	window                  windows.Handle
	verb, file, params, dir *uint16
	show                    int32
	instance                windows.Handle
	list                    uintptr
	class                   *uint16
	key                     windows.Handle
	hotKey                  uint32
	icon, process           windows.Handle
}

// elevated starts a program as administrator. Windows asks the user first, and the
// error is ERROR_CANCELLED when they say no.
func elevated(window windows.Handle, exe string, args ...string) (process windows.Handle, err error) {
	i := shellExecuteInfo{mask: 0x40, window: window} // SEE_MASK_NOCLOSEPROCESS
	i.size = uint32(unsafe.Sizeof(i))
	if args != nil {
		if i.params, err = windows.UTF16PtrFromString(windows.ComposeCommandLine(args)); err != nil {
			return 0, err
		}
	}
	if i.file, err = windows.UTF16PtrFromString(exe); err != nil {
		return 0, err
	}
	i.verb, _ = windows.UTF16PtrFromString("runas")
	if r, _, err := shellExecuteEx.Call(uintptr(unsafe.Pointer(&i))); r == 0 {
		return 0, err
	}
	return i.process, nil
}

// finish waits for a program, and tells whether it went well.
func finish(p windows.Handle) error {
	defer windows.CloseHandle(p)
	if _, err := windows.WaitForSingleObject(p, windows.INFINITE); err != nil {
		return err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("exit code %d", code)
	}
	return nil
}

// object is something of COM: a list of functions, called by their number.
type object struct{ methods *[32]uintptr }

//go:uintptrescapes
func (o *object) call(method int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.methods[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return failed(r)
}

func failed(r uintptr) error {
	if int32(r) < 0 {
		return syscall.Errno(uint32(r))
	}
	return nil
}

func (o *object) release() { o.call(2) }

// shortcut makes a .lnk file. Only Windows itself writes those well.
func shortcut(at, exe, about string) error {
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil {
		defer windows.CoUninitialize()
	}
	class := windows.GUID{Data1: 0x00021401, Data4: [8]byte{0xc0, 7: 0x46}}
	shellLink := windows.GUID{Data1: 0x000214f9, Data4: [8]byte{0xc0, 7: 0x46}}
	persistFile := windows.GUID{Data1: 0x0000010b, Data4: [8]byte{0xc0, 7: 0x46}}
	var link, file *object
	if r, _, _ := coCreateInstance.Call(uintptr(unsafe.Pointer(&class)), 0, 1, uintptr(unsafe.Pointer(&shellLink)), uintptr(unsafe.Pointer(&link))); failed(r) != nil {
		return failed(r)
	}
	defer link.release()
	for method, s := range map[int]string{20: exe, 7: about} { // SetPath, SetDescription
		p, err := windows.UTF16PtrFromString(s)
		if err != nil {
			return err
		}
		if err := link.call(method, uintptr(unsafe.Pointer(p))); err != nil {
			return err
		}
	}
	if err := link.call(0, uintptr(unsafe.Pointer(&persistFile)), uintptr(unsafe.Pointer(&file))); err != nil { // QueryInterface
		return err
	}
	defer file.release()
	p, err := windows.UTF16PtrFromString(at)
	if err != nil {
		return err
	}
	return file.call(6, uintptr(unsafe.Pointer(p)), 1) // Save
}
