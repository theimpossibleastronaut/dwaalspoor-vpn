package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/store"
)

const pass = "correct horse battery"

func open(t *testing.T, dir string) *store.Store {
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func fill(t *testing.T, name string) (string, *store.Store, *ident.Keys) {
	dir := t.TempDir()
	st := open(t, dir)
	k := ident.NewDest()
	st.Put("key-service", k.Seed())
	st.Put("key-router", ident.NewRouter().Seed())
	st.Put("pow", []byte{1, 2, 3})
	st.Put("tokens", []byte("secret of this machine: "+name))
	st.BookSet(store.BookEntry{Name: "friend", Hash: k.Hash.String(), Source: "manual", Added: time.Now()})
	c, _ := config.Load(dir)
	c.Node.Hostname, c.Network.PSK = name, "very-secret-psk"
	c.Services = []config.Service{{Name: "web", Port: 80, Target: "127.0.0.1:8080"}}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	return dir, st, k
}

func TestBackup(t *testing.T) {
	dir, st, k := fill(t, "marty")
	a, err := Make(st, dir, "0.3.0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := a.Seal(pass)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"marty", "very-secret-psk", "hostname", k.Hash.String()} {
		if bytes.Contains(b, []byte(s)) {
			t.Fatal("readable in the file:", s)
		}
	}
	if x, _ := a.Seal(pass); bytes.Equal(x[len(magic):], b[len(magic):]) {
		t.Fatal("the same backup twice is the same file")
	}
	if _, err := Open(b, "correct horse batterz"); !errors.Is(err, ErrPass) {
		t.Fatal(err)
	}
	for _, i := range []int{len(magic) + 1, len(magic) + saltSize + 1, head + 5, len(b) - 1} {
		c := bytes.Clone(b)
		c[i] ^= 1
		if _, err := Open(c, pass); !errors.Is(err, ErrPass) {
			t.Fatal("changed byte", i, err)
		}
	}
	for _, c := range [][]byte{nil, []byte("hello"), []byte(magic), b[:head-1], append([]byte("dwaalspoor backup 2\n"), b[len(magic):]...)} {
		if _, err := Open(c, pass); !errors.Is(err, ErrFormat) {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"", "short", "aaaaaaaaaaaaaaaa", "           a "} {
		if _, err := a.Seal(p); !errors.Is(err, ErrWeak) {
			t.Fatalf("%q is accepted", p)
		}
	}
	got, err := Open(b, " "+pass+"\n") // copied with a space or a line end
	if err != nil {
		t.Fatal(err)
	}
	if i := got.Info(); i.Name != "marty.dwaalspoor" || i.Address != k.Hash.String()+".dwaalspoor" || i.Services != 1 || i.Names != 1 {
		t.Fatal(i)
	}

	// On another computer, that already has an identity of its own.
	dir2, st2, k2 := fill(t, "old")
	st2.Put("key-exit", ident.NewDest().Seed())
	if err := Undo(st2); !errors.Is(err, ErrNoUndo) {
		t.Fatal(err)
	}
	if err := Stage(st2, got); err != nil {
		t.Fatal(err)
	}
	if v, _ := st2.Get("key-service"); !bytes.Equal(v, k2.Seed()) {
		t.Fatal("changed below the feet of a running node")
	}
	is := func(name string, k *ident.Keys, exit bool) {
		t.Helper()
		if ok, err := Apply(st2, dir2, "x"); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if ok, err := Apply(st2, dir2, "x"); ok || err != nil {
			t.Fatal("applied twice", err)
		}
		v, _ := st2.Get("key-service")
		_, e := st2.Get("key-exit")
		c, err := config.Load(dir2)
		if !bytes.Equal(v, k.Seed()) || e != exit || err != nil || c.Node.Hostname != name || c.Network.PSK != "very-secret-psk" {
			t.Fatal("not restored:", name, e, err)
		}
		if l, _ := st2.Book(); len(l) != 1 || l[0].Hash != k.Hash.String() {
			t.Fatal("address book", l)
		}
		if v, _ := st2.Get("tokens"); string(v) != "secret of this machine: old" {
			t.Fatal("agent tokens belong to the computer")
		}
	}
	is("marty", k, false)
	if err := Undo(st2); err != nil {
		t.Fatal(err)
	}
	is("old", k2, true)
	if err := Undo(st2); err != nil {
		t.Fatal(err)
	}
	is("marty", k, false)

	// The power fails after the database changed and before the file did.
	Undo(st2)
	tmp := filepath.Join(dir2, "config.toml.tmp")
	os.MkdirAll(filepath.Join(tmp, "x"), 0o700)
	if _, err := Apply(st2, dir2, "x"); err == nil {
		t.Fatal("the test does not interrupt")
	}
	os.RemoveAll(tmp)
	if v, _ := st2.Get("key-service"); !bytes.Equal(v, k2.Seed()) {
		t.Fatal("the database was not first")
	}
	if ok, err := Apply(st2, dir2, "x"); !ok || err != nil {
		t.Fatal("not finished", ok, err)
	}
	if c, _ := config.Load(dir2); c.Node.Hostname != "old" {
		t.Fatal("settings and keys do not belong together", c.Node.Hostname)
	}
	Undo(st2)
	is("marty", k, false)
}

// An old backup does not give agents back what the owner took away since then.
func TestCareful(t *testing.T) {
	text := func(scopes string, dev bool) string {
		c := config.Default()
		c.Node.Hostname, c.Dev.AllowPrivate = "marty", dev
		if err := c.Set("mcp.scopes", scopes); err != nil {
			t.Fatal(err)
		}
		b, err := c.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	old, dir := text("status,manage", true), t.TempDir()
	if s, err := careful(old, dir); s != old || err != nil {
		t.Fatal("a new computer gets what was in the backup", err)
	}
	os.WriteFile(filepath.Join(dir, "config.toml"), []byte(text("status,fetch", false)), 0o600)
	s, err := careful(old, dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(s))
	if err != nil || c.Text("mcp.scopes") != "status" || c.Dev.AllowPrivate || c.Node.Hostname != "marty" {
		t.Fatal(c.Text("mcp.scopes"), c.Dev.AllowPrivate, err)
	}
}

func TestStrangeContent(t *testing.T) {
	dir, st, _ := fill(t, "marty")
	for what, f := range map[string]func(a *Archive){
		"damaged key":    func(a *Archive) { a.Values["key-router"] = []byte{1} },
		"unknown key":    func(a *Archive) { a.Values["key-other"] = []byte{1} },
		"admin tokens":   func(a *Archive) { a.Values["tokens"] = []byte("[]") },
		"wrong settings": func(a *Archive) { a.Config = "[vpn]\nmode = \"all\"\n" },
		"open control":   func(a *Archive) { a.Config = "[control]\nlisten = \"0.0.0.0:7657\"\n" },
		"wrong hash":     func(a *Archive) { a.Book[0].Hash = "x" },
	} {
		a, _ := Make(st, dir, "x")
		f(a)
		b, err := a.Seal(pass)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(b, pass); err == nil {
			t.Error("accepted:", what)
		}
	}
}

func TestNewPassphrase(t *testing.T) {
	a, b := NewPassphrase(), NewPassphrase()
	if a == b || len(a) != 23 || strings.Count(a, "-") != 3 || Good(a) != nil {
		t.Fatal(a, b)
	}
}
