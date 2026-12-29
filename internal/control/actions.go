package control

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"dwaalspoor-vpn/internal/backup"
	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/node"
	"dwaalspoor-vpn/internal/osnet"
	"dwaalspoor-vpn/internal/store"
)

// Everything that changes something is in this file. The CLI, the GUI and the
// agents all end up here, so there is no way around the audit log: every action
// is a line in it before it happens (see store.Audited).

const (
	normal = 1
	risky  = 2 // can cost anonymity, or opens something to others
)

const (
	byGUI = "owner:gui"
	byCLI = "owner:cli"
	agent = "agent:"
)

func (s *Server) act(level int, who, action string, detail any, f func() error) error {
	return s.n.St.Audited(level, who, action, detail, f)
}

type settingChange struct {
	Key string `json:"key"`
	Old string `json:"old"`
	New string `json:"new"`
}

func (s *Server) setSetting(who, key, val string) (old string, restart bool, err error) {
	disk, err := config.Load(s.dir)
	if err != nil {
		return "", false, err
	}
	if _, err := disk.Get(key); err != nil {
		return "", false, err
	}
	old = disk.Text(key)
	c := settingChange{key, old, val}
	if config.Secret(key) {
		c.Old, c.New = config.Hidden, config.Hidden
	}
	level := normal
	if config.Risky(key) {
		level = risky
	}
	err = s.act(level, who, "setting", c, func() (err error) {
		if strings.HasPrefix(who, agent) && config.Locked(key) { // recorded, because an owner wants to know that it tried
			return errors.New("only the owner can change this setting")
		}
		restart, err = s.n.SetConfig(key, val)
		return
	})
	return old, restart, err
}

// setMode chooses what goes through the tunnel, with everything that belongs to
// it, and restarts when that is needed. An empty exit leaves the exit alone.
func (s *Server) setMode(who, mode, exit string) (restart bool, err error) {
	disk, err := config.Load(s.dir)
	if err != nil {
		return false, err
	}
	type change struct{ key, val string }
	var todo []change
	if mode == "full" && s.n.Seed {
		return false, errors.New("a seed server has no tunnel of its own")
	}
	if mode == "full" && disk.VPN.Mode != "full" {
		if err := osnet.Ready(); err != nil { // say it now, not after a restart
			return false, err
		}
		if disk.VPN.Adapter != "auto" && disk.VPN.Adapter != "interface" {
			todo = append(todo, change{"vpn.adapter", "auto"})
		}
	}
	if exit != "" && exit != disk.VPN.Exit {
		todo = append(todo, change{"vpn.exit", exit})
	}
	if mode != "" && mode != disk.VPN.Mode {
		todo = append(todo, change{"vpn.mode", mode})
	}
	for _, c := range todo {
		_, r, err := s.setSetting(who, c.key, c.val)
		if err != nil {
			return false, err
		}
		restart = restart || r
	}
	if restart {
		err = s.leave(who, true)
	}
	return restart, err
}

type serviceChange struct {
	config.Service
	Replaced *config.Service `json:"replaced,omitempty"`
}

func (s *Server) service(name string) *config.Service {
	l := s.n.Services()
	if i := slices.IndexFunc(l, func(x config.Service) bool { return x.Name == name }); i >= 0 {
		return &l[i]
	}
	return nil
}

func (s *Server) addService(who string, c config.Service) error {
	c.Validate() // fills in what is standard; AddService reports what is wrong
	level := normal
	if len(c.Allow) == 0 { // everyone on the network can connect
		level = risky
	}
	return s.act(level, who, "service_add", serviceChange{c, s.service(c.Name)}, func() error { return s.n.AddService(c) })
}

func (s *Server) removeService(who, name string) error {
	c := serviceChange{Service: config.Service{Name: name}}
	if x := s.service(name); x != nil {
		c.Service = *x
	}
	return s.act(normal, who, "service_remove", c, func() error { return s.n.RemoveService(name) })
}

type nameChange struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
	Old  string `json:"old,omitempty"`
}

func (s *Server) known(name string) string {
	name, err := ident.CleanName(name)
	if err != nil {
		return ""
	}
	l, _ := s.n.St.Book()
	for _, e := range l {
		if e.Name == name {
			return e.Hash
		}
	}
	return ""
}

func (s *Server) addName(who, name, hash string) error {
	// A name in the address book decides where the owner ends up. Pointing a known
	// name to another place is how someone would lead the owner astray.
	old := s.known(name)
	level := normal
	if old != "" && old != hash {
		level = risky
	}
	return s.act(level, who, "name_add", nameChange{name, hash, old}, func() error { return s.n.BookAdd(name, hash) })
}

func (s *Server) removeName(who, name string) error {
	old := s.known(name)
	return s.act(normal, who, "name_remove", nameChange{Name: name, Old: old}, func() error {
		if old == "" {
			return errors.New("this name is not in the address book")
		}
		clean, err := ident.CleanName(name)
		if err != nil {
			return err
		}
		return s.n.St.BookDelete(clean)
	})
}

// leave stops or restarts the node, a moment later: the answer goes first.
func (s *Server) leave(who string, restart bool) error {
	return s.act(normal, who, map[bool]string{false: "stop", true: "restart"}[restart], struct{}{}, func() error {
		time.AfterFunc(300*time.Millisecond, func() { s.stop(restart) })
		return nil
	})
}

var errNoUndo = errors.New("this action cannot be undone")

// undo puts back what one action changed.
func (s *Server) undo(who string, id int64) error {
	r, err := s.n.St.AuditGet(id)
	if err != nil {
		return err
	}
	if r.Result != "ok" {
		return errNoUndo
	}
	// The undo is an action like any other, with a line of its own.
	switch r.Action {
	case "setting":
		var c settingChange
		if err := json.Unmarshal(r.Detail, &c); err != nil {
			return err
		}
		if config.Secret(c.Key) {
			return errNoUndo
		}
		_, _, err = s.setSetting(who, c.Key, c.Old)
	case "service_add", "service_remove":
		var c serviceChange
		if err := json.Unmarshal(r.Detail, &c); err != nil {
			return err
		}
		switch {
		case r.Action == "service_remove":
			err = s.addService(who, c.Service)
		case c.Replaced != nil:
			err = s.addService(who, *c.Replaced)
		default:
			err = s.removeService(who, c.Name)
		}
	case "name_add", "name_remove":
		var c nameChange
		if err := json.Unmarshal(r.Detail, &c); err != nil {
			return err
		}
		if c.Old != "" {
			err = s.addName(who, c.Name, c.Old)
		} else {
			err = s.removeName(who, c.Name)
		}
	default:
		err = errNoUndo
	}
	return err
}

// ---------------------------------------------------------- backup, owner only

func (s *Server) backup(who, pass string) (any, error) {
	b, err := backup.Create(s.n.St, s.dir, node.Version, who, pass)
	return map[string]string{"name": backup.FileName(), "data": base64.StdEncoding.EncodeToString(b)}, err
}

// restore reads a backup. Without apply it only tells what is inside.
func (s *Server) restore(who, pass, data string, apply bool) (any, error) {
	b, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, backup.ErrFormat
	}
	a, err := backup.Open(b, pass)
	if err != nil {
		return nil, err
	}
	i := a.Info()
	if apply {
		err = s.act(risky, who, "restore", i, func() error { return s.waits(backup.Stage(s.n.St, a)) })
	}
	return i, err
}

func (s *Server) undoRestore(who string) error {
	return s.act(risky, who, "restore_undo", struct{}{}, func() error { return s.waits(backup.Undo(s.n.St)) })
}

// waits tells the node that something is ready for the next start.
func (s *Server) waits(err error) error {
	if err == nil {
		s.n.Waiting.Store(true)
	}
	return err
}

// AuditLine is one action in the audit log, ready to read.
type AuditLine struct {
	store.AuditRow
	About    string `json:"about"`
	Everyone bool   `json:"open_to_everyone,omitempty"` // a service without a list of who may connect
	Undo     bool   `json:"can_undo"`
}

// auditPage is the audit log for the GUI, the CLI and for agents.
func (s *Server) auditPage(who string, limit int, before int64) ([]AuditLine, error) {
	l, err := s.n.St.Audit(who, min(max(limit, 1), 500), before)
	out := []AuditLine{}
	for _, r := range l {
		out = append(out, readable(r))
	}
	return out, err
}

func readable(r store.AuditRow) AuditLine {
	var d struct {
		Key, Old, New, Name, Hash, Tool, URL, Target, Proto, Address string
		Port                                                         int
		Allow, Scopes                                                []string
		Created                                                      time.Time
	}
	json.Unmarshal(r.Detail, &d)
	l := AuditLine{AuditRow: r}
	done := r.Result == "ok"
	val := func(s string) string {
		if s == "" {
			return `""`
		}
		return s
	}
	switch r.Action {
	case "setting":
		l.About, l.Undo = d.Key+": "+val(d.Old)+" → "+val(d.New), done && !config.Secret(d.Key)
	case "service_add", "service_remove":
		l.About, l.Undo = d.Name, done
		if d.Port > 0 {
			l.About += fmt.Sprintf(": %s %d → %s", d.Proto, d.Port, d.Target)
		}
		if l.Everyone = d.Port > 0 && len(d.Allow) == 0; !l.Everyone && d.Port > 0 {
			l.About += " (" + strings.Join(d.Allow, ", ") + ")"
		}
	case "name_add", "name_remove":
		if d.Hash == "" {
			d.Hash = d.Old
		}
		l.About, l.Undo = d.Name+" → "+d.Hash, done
	case "token_add":
		l.About = d.Name + ": " + strings.Join(d.Scopes, ", ")
	case "restore":
		l.About = d.Created.Format("2006-01-02") + " " + d.Name
	default:
		l.About = d.Name + d.Tool + d.URL + d.Target
	}
	return l
}
