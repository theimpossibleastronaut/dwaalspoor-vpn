package main

import (
	"encoding/binary"
	"errors"
	"os"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32        = windows.NewLazySystemDLL("user32.dll")
	dialogBox     = user32.NewProc("DialogBoxIndirectParamW")
	endDialog     = user32.NewProc("EndDialog")
	sendItem      = user32.NewProc("SendDlgItemMessageW")
	setItemText   = user32.NewProc("SetDlgItemTextW")
	getItem       = user32.NewProc("GetDlgItem")
	enableWindow  = user32.NewProc("EnableWindow")
	postMessage   = user32.NewProc("PostMessageW")
	sendMessage   = user32.NewProc("SendMessageW")
	loadIcon      = user32.NewProc("LoadIconW")
	getModule     = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW")
	initControls  = windows.NewLazySystemDLL("comctl32.dll").NewProc("InitCommonControls")
	checkboxStyle = uint32(0x5001_2003) // child, visible, tab stop, multiline, automatic
)

const (
	wmInitDialog = 0x110
	wmCommand    = 0x111
	wmSetIcon    = 0x80
	wmDone       = 0x8001
	bmGetCheck   = 0xf0
	bmSetCheck   = 0xf1

	idOK, idCancel, idText                    = 1, 2, 10
	idAuto, idMenu, idDesktop, idRelay        = 20, 21, 22, 23
	classButton, classStatic           uint16 = 0x80, 0x82
)

type control struct {
	class      uint16
	style      uint32
	x, y, w, h int16
	id         uint16
	text       string
}

// window describes the dialog. The sizes are in units of the font, so Windows makes
// it fit on every screen. update is the version that is already there, or "".
func window(update, dir string) (caption string, w, h int16, items []control) {
	text, button := T("inst.intro", dir), T("inst.go")
	caption = T("inst.title", version)
	y := int16(48)
	if update != "" {
		text, button = T("inst.update", update, version), T("inst.update.go")
	} else {
		for i, k := range []string{"inst.auto", "inst.menu", "inst.desktop", "inst.relay"} {
			c := control{classButton, checkboxStyle, 12, y, 246, 12, uint16(idAuto + i), T(k)}
			if y += 16; k == "inst.relay" {
				c.style, c.h = c.style|0x400, 34 // the box next to the first line
				y += 24
			}
			items = append(items, c)
		}
	}
	items = append([]control{{classStatic, 0x5000_0080, 12, 12, 246, 34, idText, text}}, items...) // no & for a shortcut key
	y += 4
	items = append(items, control{classButton, 0x5001_0001, 124, y, 65, 15, idOK, button}, control{classButton, 0x5001_0000, 193, y, 65, 15, idCancel, T("ui.cancel")})
	return caption, 270, y + 25, items
}

// template writes it down the way Windows reads it: DLGTEMPLATE and DLGITEMTEMPLATE.
func template(caption string, w, h int16, items []control) []byte {
	var b []byte
	put := func(v ...any) {
		for _, x := range v {
			if s, ok := x.(string); ok {
				x = append(utf16.Encode([]rune(s)), 0)
			}
			b, _ = binary.Append(b, binary.LittleEndian, x)
		}
	}
	// popup, caption, close button; with a font, in the middle of the screen
	put(uint32(0x80c8_0000|0x40|0x800|0x80), uint32(0), uint16(len(items)), int16(0), int16(0), w, h, uint16(0), uint16(0), caption, uint16(9), "Segoe UI")
	for _, c := range items {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		put(c.style, uint32(0), c.x, c.y, c.w, c.h, c.id, uint16(0xffff), c.class, c.text, uint16(0))
	}
	return b
}

// wizard asks what somebody wants, and lets it happen.
func wizard() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dir, _, err := places()
	if err != nil {
		return err
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	old, _ := installed()
	if there, _ := state(); !there { // somebody removed the service: then all of it again
		old = ""
	}
	busy := false
	initControls.Call()
	module, _, _ := getModule.Call(0)
	item := func(w uintptr, id int, message, wp uintptr) uintptr {
		r, _, _ := sendItem.Call(w, uintptr(id), message, wp, 0)
		return r
	}
	enable := func(w uintptr, on uintptr) {
		for _, id := range []int{idAuto, idMenu, idDesktop, idRelay, idOK, idCancel} {
			if c, _, _ := getItem.Call(w, uintptr(id)); c != 0 {
				enableWindow.Call(c, on)
			}
		}
		busy = on == 0
	}
	proc := func(w, msg, wp, lp uintptr) uintptr {
		switch msg {
		case wmInitDialog:
			icon, _, _ := loadIcon.Call(module, 1)
			for size := range uintptr(2) {
				sendMessage.Call(w, wmSetIcon, size, icon)
			}
			for _, id := range []int{idAuto, idMenu, idDesktop, idRelay} {
				item(w, id, bmSetCheck, 1)
			}
			return 1
		case wmDone:
			if wp == 0 {
				endDialog.Call(w, idOK)
			} else { // the other one told what is wrong
				enable(w, 1)
			}
			return 1
		case wmCommand:
			switch id := int(wp & 0xffff); {
			case busy:
			case id == idCancel:
				endDialog.Call(w, idCancel)
			case id == idOK:
				on := func(id int) bool { return item(w, id, bmGetCheck, 0) == 1 }
				o := options{update: old != "", auto: on(idAuto), menu: on(idMenu), desktop: on(idDesktop), relay: on(idRelay), user: me.User.Sid.String()}
				p, err := elevated(windows.Handle(w), self, o.args()...)
				if errors.Is(err, windows.ERROR_CANCELLED) {
					return 1
				} else if err != nil {
					message(err.Error(), windows.MB_ICONERROR)
					return 1
				}
				enable(w, 0)
				s, _ := windows.UTF16PtrFromString(T("inst.busy"))
				setItemText.Call(w, idText, uintptr(unsafe.Pointer(s)))
				go func() {
					bad := uintptr(0)
					if finish(p) != nil {
						bad = 1
					}
					postMessage.Call(w, wmDone, bad, 0)
				}()
			}
			return 1
		}
		return 0
	}
	t := template(window(old, dir))
	r, _, err := dialogBox.Call(module, uintptr(unsafe.Pointer(&t[0])), 0, windows.NewCallback(proc), 0)
	if int32(r) <= 0 {
		return err
	}
	if r != idOK {
		return nil
	}
	return show(dir, time.Minute)
}
