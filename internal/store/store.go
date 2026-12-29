// Package store keeps node data in one encrypted SQLite file.
//
// The whole file is encrypted with AES-256-XTS, including table names and
// indexes. Without storage.key (or the passphrase) it is random noise.
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/vfs/xts" // encrypted file layer
	"golang.org/x/crypto/argon2"
)

type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS meta    (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS routers (hash BLOB PRIMARY KEY, info BLOB NOT NULL, rep BLOB NOT NULL, seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS names   (name TEXT PRIMARY KEY, record BLOB NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS book    (name TEXT PRIMARY KEY, hash TEXT NOT NULL, source TEXT NOT NULL, added INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS logs    (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, level INTEGER NOT NULL, area TEXT NOT NULL, msg TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS metrics (ts INTEGER PRIMARY KEY, up INTEGER NOT NULL, down INTEGER NOT NULL, relay INTEGER NOT NULL, peers INTEGER NOT NULL, tunnels INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS logs_ts ON logs(ts);
`

// secret loads or creates the database key.
func secret(dir string) ([]byte, error) {
	if pass := os.Getenv("DWAALSPOOR_PASSPHRASE"); pass != "" {
		p := filepath.Join(dir, "storage.salt")
		salt, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			salt = make([]byte, 32)
			rand.Read(salt)
			err = os.WriteFile(p, salt, 0o600)
		}
		if err != nil {
			return nil, err
		}
		return argon2.IDKey([]byte(pass), salt, 3, 64*1024, 2, 64), nil
	}
	p := filepath.Join(dir, "storage.key")
	k, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		k = make([]byte, 64)
		rand.Read(k)
		err = os.WriteFile(p, k, 0o600)
	}
	if err == nil && len(k) != 64 {
		err = fmt.Errorf("%s is damaged", p)
	}
	return k, err
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := secret(dir)
	if err != nil {
		return nil, err
	}
	name := "file:" + filepath.ToSlash(filepath.Join(dir, "node.db")) + "?vfs=xts"
	db, err := driver.Open(name, func(c *sqlite3.Conn) error {
		return c.Exec("PRAGMA hexkey='" + hex.EncodeToString(key) + "';" +
			// One process owns the file, so no shared memory is needed (works on every OS).
			"PRAGMA busy_timeout=1500; PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON;")
	})
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer, one file handle
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if _, err = db.Exec(schema + auditSchema); err != nil {
		db.Close()
		if strings.Contains(err.Error(), "not a database") {
			return nil, errors.New("cannot open node.db: wrong passphrase or storage.key")
		}
		if strings.Contains(err.Error(), "locked") {
			return nil, errors.New("node.db is in use: dwaalspoor-vpn is already running with this data directory")
		}
		return nil, err
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Get(k string) ([]byte, bool) {
	var v []byte
	err := s.db.QueryRow("SELECT v FROM meta WHERE k=?", k).Scan(&v)
	return v, err == nil
}
func (s *Store) Put(k string, v []byte) error {
	_, err := s.db.Exec("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, v)
	return err
}

// Swap replaces a set of values in one go: everything in drop disappears, and
// everything in put is stored. It happens completely or not at all.
func (s *Store) Swap(drop []string, put map[string][]byte, book []BookEntry) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, k := range drop {
		if _, err := tx.Exec("DELETE FROM meta WHERE k=?", k); err != nil {
			return err
		}
	}
	for k, v := range put {
		if _, err := tx.Exec("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, v); err != nil {
			return err
		}
	}
	if book != nil {
		if _, err := tx.Exec("DELETE FROM book"); err != nil {
			return err
		}
	}
	for _, e := range book {
		if _, err := tx.Exec("INSERT INTO book VALUES(?,?,?,?)", e.Name, e.Hash, e.Source, e.Added.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Keys lists the names of stored values that start with prefix.
func (s *Store) Keys(prefix string) ([]string, error) {
	rows, err := s.db.Query("SELECT k FROM meta WHERE substr(k,1,?)=? ORDER BY k", len(prefix), prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

type RouterRow struct {
	Hash, Info, Rep []byte
	Seen            time.Time
}

func (s *Store) SaveRouters(rows []RouterRow, drop [][]byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range rows {
		if _, err := tx.Exec("INSERT INTO routers VALUES(?,?,?,?) ON CONFLICT(hash) DO UPDATE SET info=excluded.info,rep=excluded.rep,seen=excluded.seen",
			r.Hash, r.Info, r.Rep, r.Seen.Unix()); err != nil {
			return err
		}
	}
	for _, h := range drop {
		if _, err := tx.Exec("DELETE FROM routers WHERE hash=?", h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Routers(f func(RouterRow)) error {
	rows, err := s.db.Query("SELECT hash,info,rep,seen FROM routers")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r RouterRow
		var t int64
		if err := rows.Scan(&r.Hash, &r.Info, &r.Rep, &t); err != nil {
			return err
		}
		r.Seen = time.Unix(t, 0)
		f(r)
	}
	return rows.Err()
}

func (s *Store) SaveName(name string, rec []byte, exp time.Time) error {
	_, err := s.db.Exec("INSERT INTO names VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET record=excluded.record,expires=excluded.expires", name, rec, exp.Unix())
	return err
}
func (s *Store) DropName(name string) error {
	_, err := s.db.Exec("DELETE FROM names WHERE name=?", name)
	return err
}
func (s *Store) Names(f func([]byte)) error {
	s.db.Exec("DELETE FROM names WHERE expires<?", time.Now().Unix())
	rows, err := s.db.Query("SELECT record FROM names")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return err
		}
		f(b)
	}
	return rows.Err()
}

// Book is the local address book: the first answer for a name is pinned.
type BookEntry struct {
	Name   string    `json:"name"`
	Hash   string    `json:"hash"`
	Source string    `json:"source"` // "manual" or "network"
	Added  time.Time `json:"added"`
}

func (s *Store) BookSet(e BookEntry) error {
	_, err := s.db.Exec("INSERT INTO book VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET hash=excluded.hash,source=excluded.source,added=excluded.added", e.Name, e.Hash, e.Source, e.Added.Unix())
	return err
}
func (s *Store) BookDelete(name string) error {
	_, err := s.db.Exec("DELETE FROM book WHERE name=?", name)
	return err
}
func (s *Store) Book() ([]BookEntry, error) {
	rows, err := s.db.Query("SELECT name,hash,source,added FROM book ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BookEntry{}
	for rows.Next() {
		var e BookEntry
		var t int64
		if err := rows.Scan(&e.Name, &e.Hash, &e.Source, &t); err != nil {
			return nil, err
		}
		e.Added = time.Unix(t, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

type LogRow struct {
	ID    int64     `json:"id"`
	Time  time.Time `json:"time"`
	Level int       `json:"level"`
	Area  string    `json:"area"`
	Msg   string    `json:"msg"`
}

func (s *Store) AddLogs(rows []LogRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range rows {
		if _, err := tx.Exec("INSERT INTO logs(ts,level,area,msg) VALUES(?,?,?,?)", r.Time.UnixMilli(), r.Level, r.Area, r.Msg); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Logs(minLevel, limit int, before int64) ([]LogRow, error) {
	if before <= 0 {
		before = 1<<62 - 1
	}
	rows, err := s.db.Query("SELECT id,ts,level,area,msg FROM logs WHERE level>=? AND id<? ORDER BY id DESC LIMIT ?", minLevel, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogRow{}
	for rows.Next() {
		var r LogRow
		var t int64
		if err := rows.Scan(&r.ID, &t, &r.Level, &r.Area, &r.Msg); err != nil {
			return nil, err
		}
		r.Time = time.UnixMilli(t)
		out = append(out, r)
	}
	return out, rows.Err()
}

type Metric struct {
	TS      int64 `json:"ts"`
	Up      int64 `json:"up"`   // bytes per second
	Down    int64 `json:"down"` // bytes per second
	Relay   int64 `json:"relay"`
	Peers   int   `json:"peers"`
	Tunnels int   `json:"tunnels"`
}

func (s *Store) AddMetric(m Metric) error {
	_, err := s.db.Exec("INSERT OR REPLACE INTO metrics VALUES(?,?,?,?,?,?)", m.TS, m.Up, m.Down, m.Relay, m.Peers, m.Tunnels)
	return err
}

// Metrics returns at most points rows by averaging, so the chart stays fast.
func (s *Store) Metrics(since int64, points int) ([]Metric, error) {
	span := max(1, (time.Now().Unix()-since)/int64(max(1, points)))
	rows, err := s.db.Query(`SELECT (ts/?)*?, CAST(AVG(up) AS INT), CAST(AVG(down) AS INT), CAST(AVG(relay) AS INT), MAX(peers), MAX(tunnels)
		FROM metrics WHERE ts>=? GROUP BY ts/? ORDER BY 1`, span, span, since, span)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Metric{}
	for rows.Next() {
		var m Metric
		if err := rows.Scan(&m.TS, &m.Up, &m.Down, &m.Relay, &m.Peers, &m.Tunnels); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Prune deletes by age or by row count, whichever limit is hit first.
func (s *Store) Prune(days, keep int) error {
	var errs []error
	run := func(q string, a ...any) {
		if _, err := s.db.Exec(q, a...); err != nil {
			errs = append(errs, err)
		}
	}
	if days > 0 {
		cut := time.Now().AddDate(0, 0, -days)
		run("DELETE FROM logs WHERE ts<?", cut.UnixMilli())
		run("DELETE FROM metrics WHERE ts<?", cut.Unix())
	}
	if keep > 0 {
		run("DELETE FROM logs WHERE id<=(SELECT id FROM logs ORDER BY id DESC LIMIT 1 OFFSET ?)", keep)
		run("DELETE FROM metrics WHERE ts<=(SELECT ts FROM metrics ORDER BY ts DESC LIMIT 1 OFFSET ?)", keep)
	}
	return errors.Join(errs...)
}
