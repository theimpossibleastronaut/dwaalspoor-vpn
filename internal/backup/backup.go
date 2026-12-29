// Package backup puts everything that makes a node yours in one encrypted file:
// its keys, its name, the address book and the settings.
//
// Not in it: logs, statistics, known routers (they are found again) and agent
// tokens (make new ones).
//
// The file is locked with a passphrase. Anyone may copy it, so it must hold
// against guessing on fast hardware: Argon2id makes every guess cost 128 MiB of
// memory, and XChaCha20-Poly1305 notices every changed byte.
package backup

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/store"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	magic    = "dwaalspoor backup 1\n"
	saltSize = 32
	head     = len(magic) + saltSize + chacha20poly1305.NonceSizeX
	MaxSize  = 8 << 20
	MinPass  = 12
)

var (
	ErrPass   = errors.New("wrong passphrase, or the file is damaged")
	ErrFormat = errors.New("this is not a dwaalspoor backup")
	ErrWeak   = errors.New("the passphrase needs at least 12 characters")
	ErrNoUndo = errors.New("there is no restore to undo")
)

// Archive is the content of a backup.
type Archive struct {
	Created time.Time         `json:"created"`
	Version string            `json:"version"`
	Config  string            `json:"config"` // config.toml as it was
	Values  map[string][]byte `json:"values"`
	Book    []store.BookEntry `json:"book"`
}

// values are what we take from the database, next to every key.
var values = []string{"pow", "name-record", "port"}

const (
	keys = "key-"
	last = "backup-at"
)

// Last is the time of the last backup, or 0.
func Last(st *store.Store) int64 {
	b, _ := st.Get(last)
	t, err := time.Parse(time.RFC3339, string(b))
	if err != nil {
		return 0
	}
	return t.Unix()
}

// loaders knows every key, so that a damaged one is found before it is used.
var loaders = map[string]func([]byte) (*ident.Keys, error){"key-router": ident.RouterFromSeed, "key-service": ident.DestFromSeed, "key-client": ident.DestFromSeed, "key-exit": ident.DestFromSeed}

// Make collects a backup from a data directory.
func Make(st *store.Store, dir, version string) (*Archive, error) {
	a := &Archive{Created: time.Now().UTC().Truncate(time.Second), Version: version, Values: map[string][]byte{}}
	b, err := os.ReadFile(filepath.Join(dir, "config.toml"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	a.Config = string(b)
	names, err := mine(st)
	if err != nil {
		return nil, err
	}
	for _, k := range names {
		if v, ok := st.Get(k); ok {
			a.Values[k] = v
		}
	}
	a.Book, err = st.Book()
	return a, err
}

func mine(st *store.Store) ([]string, error) {
	k, err := st.Keys(keys)
	return append(k, values...), err
}

func lock(pass string, salt []byte) []byte {
	return argon2.IDKey([]byte(strings.TrimSpace(pass)), salt, 4, 128<<10, 2, chacha20poly1305.KeySize)
}

// Good checks a new passphrase.
func Good(pass string) error {
	if p := strings.TrimSpace(pass); utf8.RuneCountInString(p) < MinPass || strings.Count(p, string([]rune(p)[:1])) == utf8.RuneCountInString(p) {
		return ErrWeak
	}
	return nil
}

// NewPassphrase makes one that cannot be guessed: 100 random bits, in groups
// that are easy to copy by hand.
func NewPassphrase() string {
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(cryptox.Random(13)))
	return s[:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:20]
}

// Seal encrypts the archive.
func (a *Archive) Seal(pass string) ([]byte, error) {
	if err := Good(pass); err != nil {
		return nil, err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	out := append([]byte(magic), cryptox.Random(head-len(magic))...)
	c, err := chacha20poly1305.NewX(lock(pass, out[len(magic):len(magic)+saltSize]))
	if err != nil {
		return nil, err
	}
	return c.Seal(out, out[len(magic)+saltSize:head], b, out[:head]), nil
}

// Create makes a backup file, writes that down in the audit log, and remembers
// when it was.
func Create(st *store.Store, dir, version, who, pass string) (b []byte, err error) {
	err = st.Audited(1, who, "backup", struct{}{}, func() error {
		a, err := Make(st, dir, version)
		if err != nil {
			return err
		}
		if b, err = a.Seal(pass); err != nil {
			return err
		}
		return st.Put(last, []byte(a.Created.Format(time.RFC3339)))
	})
	return
}

// FileName is the usual name for a backup of today. It says nothing about whose
// it is.
func FileName() string { return "dwaalspoor-" + time.Now().Format("2006-01-02") + ".backup" }

// Open decrypts a backup and checks everything in it.
func Open(b []byte, pass string) (*Archive, error) {
	if len(b) > MaxSize || len(b) < head || !bytes.HasPrefix(b, []byte(magic)) {
		return nil, ErrFormat
	}
	c, err := chacha20poly1305.NewX(lock(pass, b[len(magic):len(magic)+saltSize]))
	if err != nil {
		return nil, err
	}
	p, err := c.Open(nil, b[len(magic)+saltSize:head], b[head:], b[:head])
	if err != nil {
		return nil, ErrPass
	}
	a := &Archive{}
	if err := json.Unmarshal(p, a); err != nil {
		return nil, ErrFormat
	}
	return a, a.check()
}

func (a *Archive) check() error {
	if _, err := config.Parse([]byte(a.Config)); err != nil {
		return err
	}
	for k, v := range a.Values {
		if f := loaders[k]; f != nil {
			if _, err := f(v); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		} else if strings.HasPrefix(k, keys) || !slices.Contains(values, k) {
			return fmt.Errorf("this backup holds something unknown (%s): it was made by a newer version", k)
		}
	}
	for _, e := range a.Book {
		if _, err := ident.CleanName(e.Name); err != nil {
			return err
		}
		if _, err := ident.ParseHash(e.Hash); err != nil {
			return err
		}
	}
	return nil
}

// Info is what an owner needs to recognise a backup. No secrets.
type Info struct {
	Created  time.Time `json:"created"`
	Version  string    `json:"version"`
	Address  string    `json:"address"` // hash.dwaalspoor, empty when there was no key yet
	Name     string    `json:"name"`
	Services int       `json:"services"`
	Names    int       `json:"names"` // in the address book
}

func (a *Archive) Info() Info {
	i := Info{Created: a.Created, Version: a.Version, Names: len(a.Book)}
	if c, err := config.Parse([]byte(a.Config)); err == nil {
		i.Services = len(c.Services)
		if c.Node.Hostname != "" {
			i.Name = c.Node.Hostname + "." + ident.TLD
		}
	}
	if k, err := ident.DestFromSeed(a.Values["key-service"]); err == nil {
		i.Address = k.Hash.String() + "." + ident.TLD
	}
	return i
}

// ---------------------------------------------------------------- restoring
//
// A node uses its keys all the time, so they cannot change below its feet. A
// restore is put aside in the encrypted database, and takes its place at the
// next start. What was there before is kept in the same way, for Undo.

const (
	waiting  = "restore-next"
	settings = "restore-config" // config.toml, not in its file yet
	previous = "restore-undo"
)

func Stage(st *store.Store, a *Archive) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	// What is restored here is safe in that file, also on a new computer.
	return st.Swap(nil, map[string][]byte{waiting: b, last: []byte(a.Created.Format(time.RFC3339))}, nil)
}

// careful keeps an old backup from quietly giving agents rights that they no longer
// have, or from switching on a setting for tests. What the owner took away here
// since then stays away.
func careful(old, dir string) (string, error) {
	if old == "" {
		return "", nil
	}
	c, err := config.Parse([]byte(old))
	if err != nil {
		return "", err
	}
	now := c
	if _, err := os.Stat(filepath.Join(dir, "config.toml")); err == nil {
		if now, err = config.Load(dir); err != nil {
			return "", err
		}
	}
	scopes := slices.DeleteFunc(slices.Clone(c.MCP.Scopes), func(s string) bool { return !slices.Contains(now.MCP.Scopes, s) })
	on, dev := c.MCP.Enabled && now.MCP.Enabled, c.Dev.AllowPrivate && now.Dev.AllowPrivate
	if len(scopes) == len(c.MCP.Scopes) && on == c.MCP.Enabled && dev == c.Dev.AllowPrivate {
		return old, nil
	}
	c.MCP.Scopes, c.MCP.Enabled, c.Dev.AllowPrivate = scopes, on, dev
	b, err := c.Bytes()
	return string(b), err
}

// Undo stages what was there before the last restore.
func Undo(st *store.Store) error {
	b, ok := st.Get(previous)
	if !ok {
		return ErrNoUndo
	}
	return st.Put(waiting, b)
}

// Apply puts a staged restore in its place. Call it before the node starts.
//
// Two places change, the database and config.toml, and the power can fail in
// between. So the database changes first, in one step, and holds the settings
// until they are in the file.
func Apply(st *store.Store, dir, version string) (bool, error) {
	b, ok := st.Get(waiting)
	if ok {
		a := &Archive{}
		if err := json.Unmarshal(b, a); err != nil {
			return false, err
		}
		old, err := Make(st, dir, version)
		if err != nil {
			return false, err
		}
		o, err := json.Marshal(old)
		if err != nil {
			return false, err
		}
		drop, err := mine(st)
		if err != nil {
			return false, err
		}
		put := maps.Clone(a.Values)
		if put == nil {
			put = map[string][]byte{}
		}
		if a.Config, err = careful(a.Config, dir); err != nil {
			return false, err
		}
		put[previous], put[settings] = o, []byte(a.Config)
		if a.Book == nil {
			a.Book = []store.BookEntry{} // empty is not the same as "leave it"
		}
		if err := st.Swap(append(drop, waiting), put, a.Book); err != nil {
			return false, err
		}
	}
	c, half := st.Get(settings)
	if !half {
		return false, nil
	}
	p := filepath.Join(dir, "config.toml")
	if len(c) == 0 {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	} else if err := config.WriteFile(p, c, 0o600); err != nil {
		return false, err
	}
	return true, st.Swap([]string{settings}, nil, nil)
}
