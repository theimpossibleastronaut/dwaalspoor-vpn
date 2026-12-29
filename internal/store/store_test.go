package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEncryptedAndPruned(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Put("geheim", []byte("heel-herkenbare-waarde"))
	now := time.Now().Add(-time.Second) // the clock of Windows can stand still for 15 ms
	var rows []LogRow
	for i := range 100 {
		rows = append(rows, LogRow{Time: now.AddDate(0, 0, -i/10), Level: 1, Area: "t", Msg: fmt.Sprint("regel", i)})
	}
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	s.AddLogs(rows)
	s.Prune(5, 0) // age first
	if l, _ := s.Logs(0, 1000, 0); len(l) != 50 {
		t.Fatal("age limit", len(l))
	}
	s.Prune(5, 20) // then count
	l, _ := s.Logs(0, 1000, 0)
	if len(l) != 20 || l[0].Msg != "regel0" {
		t.Fatal("row limit", len(l), l[0].Msg)
	}
	for i := range 100 {
		s.AddMetric(Metric{TS: now.Unix() - int64(i), Up: 10})
	}
	if m, err := s.Metrics(now.Unix()-99, 10); err != nil || len(m) > 12 || len(m) < 9 {
		t.Fatal("metrics", len(m), err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("second process could open the database")
	}
	s.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "node.db*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, needle := range []string{"heel-herkenbare", "SQLite format", "CREATE TABLE", "regel0"} {
			if bytes.Contains(b, []byte(needle)) {
				t.Fatal(f, "contains plaintext", needle)
			}
		}
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	if v, ok := s.Get("geheim"); !ok || string(v) != "heel-herkenbare-waarde" {
		t.Fatal("value lost after reopening")
	}
	s.Close()
	os.WriteFile(filepath.Join(dir, "storage.key"), make([]byte, 64), 0o600)
	if _, err := Open(dir); err == nil {
		t.Fatal("opened with the wrong key")
	}
}

func TestAudit(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	act := func(who, action string, f func() error) error {
		return s.Audited(1, who, action, map[string]string{"key": "a"}, f)
	}
	ran := false
	act("agent:x", "setting", func() error {
		ran = true
		if l, _ := s.Audit("", 10, 0); len(l) != 1 || l[0].Result != "" {
			t.Error("the action started before it was recorded", l)
		}
		return nil
	})
	if err := act("owner:gui", "stop", func() error { return errors.New("no luck") }); err == nil || !ran {
		t.Fatal("the error got lost")
	}
	l, err := s.Audit("", 10, 0)
	if err != nil || len(l) != 2 || l[1].Result != "ok" || l[0].Result != "failed" || l[0].Error != "no luck" || string(l[1].Detail) != `{"key":"a"}` {
		t.Fatal(l, err)
	}
	if l, _ := s.Audit("agent:", 10, 0); len(l) != 1 || s.AuditSince("agent:", time.Now().Add(-time.Hour)) != 1 {
		t.Fatal("filter", l)
	}
	if n, err := s.AuditCheck(); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	// The limits of the normal log have no hold on it.
	if s.Prune(1, 1); s.AuditSince("", time.Time{}) != 2 {
		t.Fatal("the normal cleanup touches the audit log")
	}
	// Old rows go, and the rest still fits together.
	s.db.Exec("UPDATE audit SET ts=ts-86400000*10 WHERE id<=2")
	rebuild(t, s)
	if err := s.PruneAudit(5); err != nil {
		t.Fatal(err)
	}
	if n, err := s.AuditCheck(); n != 2 || err != nil {
		t.Fatal("after cleaning up", n, err)
	}
	if act("node", "restart", func() error { return nil }); s.PruneAudit(0) != nil {
		t.Fatal("pruning")
	}
	if n, err := s.AuditCheck(); n != 4 || err != nil {
		t.Fatal("chain goes on after cleaning up", n, err)
	}
	// Everything that can be done to a row shows.
	for _, q := range []string{"UPDATE audit SET who='owner:gui' WHERE id=5", "DELETE FROM audit WHERE id=4", "DELETE FROM audit WHERE id=3", "DELETE FROM audit WHERE id=6", "DELETE FROM audit",
		"UPDATE audit SET detail='{}' WHERE id=3", "UPDATE audit SET ref=0 WHERE id=6"} {
		s.db.Exec("CREATE TEMP TABLE keep AS SELECT * FROM audit")
		s.db.Exec(q)
		if _, err := s.AuditCheck(); err == nil {
			t.Error("not noticed:", q)
		}
		s.db.Exec("DELETE FROM audit")
		s.db.Exec("INSERT INTO audit SELECT * FROM keep")
		s.db.Exec("DROP TABLE keep")
		if _, err := s.AuditCheck(); err != nil {
			t.Fatal("test does not restore", err)
		}
	}
	// No line in the audit log, no action.
	s.db.Exec("DROP TABLE audit")
	ran = false
	if err := act("agent:x", "setting", func() error { ran = true; return nil }); !errors.Is(err, ErrNoAudit) || ran {
		t.Fatal("an action without a record", err, ran)
	}
}

// rebuild makes the chain fit again after the test changed the dates.
func rebuild(t *testing.T, s *Store) {
	at := mark{hash: make([]byte, 32)}
	for id := int64(1); id <= 4; id++ {
		var ref, ts int64
		var level int
		var who, action, detail string
		if err := s.db.QueryRow("SELECT ref,ts,level,who,action,detail FROM audit WHERE id=?", id).Scan(&ref, &ts, &level, &who, &action, &detail); err != nil {
			t.Fatal(err)
		}
		at = mark{id, link(at.hash, id, ref, ts, level, who, action, detail)}
		s.db.Exec("UPDATE audit SET hash=? WHERE id=?", at.hash, id)
	}
	s.Put("audit-head", at.encode())
}
