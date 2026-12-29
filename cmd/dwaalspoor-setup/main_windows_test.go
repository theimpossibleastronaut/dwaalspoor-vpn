package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"dwaalspoor-vpn/internal/i18n"
)

// Every text must fit in its place, in every language. The window is made for real, but
// never shown.
func TestTextsFit(t *testing.T) {
	create, destroy := user32.NewProc("CreateDialogIndirectParamW"), user32.NewProc("DestroyWindow")
	rect, dc, sel, draw := user32.NewProc("GetClientRect"), user32.NewProc("GetDC"), windows.NewLazySystemDLL("gdi32.dll").NewProc("SelectObject"), user32.NewProc("DrawTextW")
	module, _, _ := getModule.Call(0)
	nothing := windows.NewCallback(func(w, msg, wp, lp uintptr) uintptr { return 0 })
	defer i18n.Use(i18n.Current())
	for _, l := range i18n.Languages {
		i18n.Use(l)
		for _, old := range []string{"", "10.20.30"} {
			caption, w, h, items := window(old, `C:\Program Files\dwaalspoor-vpn`)
			d := template(caption, w, h, items)
			box, _, err := create.Call(module, uintptr(unsafe.Pointer(&d[0])), 0, nothing, 0)
			if box == 0 {
				t.Fatal(l, err)
			}
			for _, c := range items {
				at, _, _ := getItem.Call(box, uintptr(c.id))
				var have windows.Rect
				rect.Call(at, uintptr(unsafe.Pointer(&have)))
				need := have
				if c.class == classButton {
					need.Right -= 20 // the box, or the border
				}
				wide := need.Right
				paper, _, _ := dc.Call(at)
				font, _, _ := sendMessage.Call(at, 0x31, 0, 0) // WM_GETFONT
				sel.Call(paper, font)
				s, _ := windows.UTF16FromString(c.text)
				draw.Call(paper, uintptr(unsafe.Pointer(&s[0])), ^uintptr(0), uintptr(unsafe.Pointer(&need)), 0x410) // calculate, break lines
				if need.Bottom > have.Bottom || need.Right > wide || have.Bottom == 0 {
					t.Errorf("%s: %q needs %dx%d and has %dx%d", l, c.text, need.Right, need.Bottom, wide, have.Bottom)
				}
			}
			destroy.Call(box)
		}
	}
}

func TestShortcut(t *testing.T) {
	at, exe := filepath.Join(t.TempDir(), "Dwaalspoor.lnk"), filepath.Join(os.Getenv("SystemRoot"), "explorer.exe")
	if err := shortcut(at, exe, "é"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(at); err != nil || !strings.Contains(strings.ToLower(string(b)), strings.ToLower(exe)) || b[0] != 0x4c {
		t.Fatal(err, len(b))
	}
}

// A file that is in use can be replaced at once, and an ordinary one just goes.
func TestAsAdministrators(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		if asAdministrators() == nil {
			t.Error("without rights, the group cannot own anything")
		}
		return
	}
	if err := asAdministrators(); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(t.TempDir(), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if o, _, err := sd.Owner(); err != nil || !o.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Error("the owner is", o, err)
	}
}

func TestDiscard(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "x")
	if err := discard(p); err != nil {
		t.Fatal("a file that is not there:", err)
	}
	os.WriteFile(p, nil, 0o600)
	if err := discard(p); err != nil {
		t.Fatal(err)
	}
	if l, _ := os.ReadDir(d); len(l) != 0 {
		t.Fatal(l)
	}
}
