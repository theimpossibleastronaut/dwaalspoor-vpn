package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// The audit log tells who did what. It is not the normal log: rows are only
// added, no level or row limit removes them, and an agent cannot reach its
// settings.
//
// A row is written before the action starts. When that fails, the action does
// not happen. The outcome is a second row that points back with ref.
//
// Every row carries a hash over itself and the row before it. A row that was
// changed or removed breaks the chain, and that shows. It does not stop someone
// who holds storage.key and rewrites everything after it: nothing on the same
// computer can.

const auditSchema = `
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ref INTEGER NOT NULL, ts INTEGER NOT NULL, level INTEGER NOT NULL, who TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL, hash BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS audit_ref ON audit(ref);
`

// ErrNoAudit means that an action was refused because it could not be recorded.
var ErrNoAudit = errors.New("the audit log cannot be written, so nothing was changed")

// AuditRow is one action with its outcome.
type AuditRow struct {
	ID     int64           `json:"id"`
	Time   time.Time       `json:"time"`
	Level  int             `json:"level"` // 1, or 2 for actions that can harm anonymity or open something up
	Who    string          `json:"who"`   // "owner:gui", "owner:cli", "agent:<token>" or "node"
	Action string          `json:"action"`
	Detail json.RawMessage `json:"detail"`
	Result string          `json:"result"` // ok, failed, or empty when it never finished
	Error  string          `json:"error,omitempty"`
}

// mark is the place of one row in the chain.
type mark struct {
	id   int64
	hash []byte
}

func (m mark) encode() []byte {
	return append(binary.BigEndian.AppendUint64(nil, uint64(m.id)), m.hash...)
}

type querier interface {
	QueryRow(string, ...any) *sql.Row
}

func readMark(q querier, k string) (mark, error) {
	var b []byte
	err := q.QueryRow("SELECT v FROM meta WHERE k=?", k).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return mark{hash: make([]byte, 32)}, nil
	}
	if err == nil && len(b) != 40 {
		err = errors.New("damaged audit mark")
	}
	if err != nil {
		return mark{}, err
	}
	return mark{int64(binary.BigEndian.Uint64(b)), b[8:]}, nil
}

func link(prev []byte, id, ref, ts int64, level int, who, action, detail string) []byte {
	h := sha256.New()
	h.Write(prev)
	for _, v := range []int64{id, ref, ts, int64(level)} {
		binary.Write(h, binary.BigEndian, v)
	}
	for _, s := range []string{who, action, detail} { // with lengths, so that text cannot move between fields
		binary.Write(h, binary.BigEndian, uint64(len(s)))
		h.Write([]byte(s))
	}
	return h.Sum(nil)
}

func (s *Store) auditAdd(ref int64, level int, who, action, detail string) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	head, err := readMark(tx, "audit-head")
	if err != nil {
		return 0, err
	}
	id, ts := head.id+1, time.Now().UnixMilli()
	head = mark{id, link(head.hash, id, ref, ts, level, who, action, detail)}
	if _, err := tx.Exec("INSERT INTO audit VALUES(?,?,?,?,?,?,?,?)", id, ref, ts, level, who, action, detail, head.hash); err != nil {
		return 0, err
	}
	if _, err := tx.Exec("INSERT INTO meta(k,v) VALUES('audit-head',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", head.encode()); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// Audited records what was asked, runs f, and records how it went.
func (s *Store) Audited(level int, who, action string, detail any, f func() error) error {
	b, err := json.Marshal(detail)
	if err == nil && len(b) > 64<<10 {
		err = errors.New("too much text for one action")
	}
	if err != nil {
		return err
	}
	id, err := s.auditAdd(0, level, who, action, string(b))
	if err != nil {
		return errors.Join(ErrNoAudit, err)
	}
	if err = f(); err != nil {
		msg := err.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		s.auditAdd(id, level, who, "failed", msg)
		return err
	}
	s.auditAdd(id, level, who, "ok", "")
	return nil
}

// Audit lists actions, newest first. who filters on the start of the name.
func (s *Store) Audit(who string, limit int, before int64) ([]AuditRow, error) {
	if before <= 0 {
		before = 1<<62 - 1
	}
	return s.audit("a.id<? AND substr(a.who,1,?)=? ORDER BY a.id DESC LIMIT ?", before, len(who), who, limit)
}

// AuditGet returns one action.
func (s *Store) AuditGet(id int64) (AuditRow, error) {
	l, err := s.audit("a.id=?", id)
	if err == nil && len(l) == 0 {
		err = errors.New("no such action in the audit log")
	}
	if err != nil {
		return AuditRow{}, err
	}
	return l[0], nil
}

func (s *Store) audit(where string, a ...any) ([]AuditRow, error) {
	rows, err := s.db.Query("SELECT a.id,a.ts,a.level,a.who,a.action,a.detail,COALESCE(r.action,''),COALESCE(r.detail,'') FROM audit a LEFT JOIN audit r ON r.ref=a.id WHERE a.ref=0 AND "+where, a...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditRow{}
	for rows.Next() {
		var r AuditRow
		var t int64
		var d string
		if err := rows.Scan(&r.ID, &t, &r.Level, &r.Who, &r.Action, &d, &r.Result, &r.Error); err != nil {
			return nil, err
		}
		r.Time, r.Detail = time.UnixMilli(t), json.RawMessage(d)
		out = append(out, r)
	}
	return out, rows.Err()
}

// AuditSince counts what agents did after t.
func (s *Store) AuditSince(who string, t time.Time) (n int) {
	s.db.QueryRow("SELECT COUNT(*) FROM audit WHERE ref=0 AND ts>=? AND substr(who,1,?)=?", t.UnixMilli(), len(who), who).Scan(&n)
	return
}

// AuditCheck walks the whole chain. It returns the number of rows, and an error
// that names the first row that does not fit.
func (s *Store) AuditCheck() (int, error) {
	at, err := readMark(s.db, "audit-start")
	if err != nil {
		return 0, err
	}
	head, err := readMark(s.db, "audit-head")
	if err != nil {
		return 0, err
	}
	rows, err := s.db.Query("SELECT id,ref,ts,level,who,action,detail,hash FROM audit ORDER BY id")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, ref, ts int64
		var level int
		var who, action, detail string
		var h []byte
		if err := rows.Scan(&id, &ref, &ts, &level, &who, &action, &detail, &h); err != nil {
			return n, err
		}
		if want := link(at.hash, id, ref, ts, level, who, action, detail); id != at.id+1 || string(want) != string(h) {
			return n, fmt.Errorf("the audit log was changed at row %d", id)
		}
		at = mark{id, h}
		n++
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	if at.id < head.id || string(at.hash) != string(head.hash) {
		return n, fmt.Errorf("the audit log was changed at row %d", at.id+1)
	}
	return n, nil
}

// PruneAudit removes rows older than days, always from the start of the chain.
// 0 keeps everything.
func (s *Store) PruneAudit(days int) error {
	if days <= 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var m mark
	err = tx.QueryRow("SELECT id,hash FROM audit WHERE id<COALESCE((SELECT MIN(id) FROM audit WHERE ts>=?),1<<62) ORDER BY id DESC LIMIT 1", time.Now().AddDate(0, 0, -days).UnixMilli()).Scan(&m.id, &m.hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM audit WHERE id<=?", m.id); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO meta(k,v) VALUES('audit-start',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", m.encode()); err != nil {
		return err
	}
	return tx.Commit()
}
