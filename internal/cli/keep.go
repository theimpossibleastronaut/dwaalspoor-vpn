package cli

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"dwaalspoor-vpn/internal/backup"
	"dwaalspoor-vpn/internal/control"
	"dwaalspoor-vpn/internal/i18n"
	"dwaalspoor-vpn/internal/node"
	"dwaalspoor-vpn/internal/store"
)

// This file is about keeping what is yours: backup, restore, and the log of
// everything that was changed.

const me = "owner:cli"

func translated(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(i18n.Error(i18n.Current(), err.Error()))
}

// secretLine reads a passphrase without showing it. From a pipe it reads one
// line, for scripts. It is never an argument or a variable: other programs can
// read those.
func secretLine(question string) (string, bool, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		s, err := bufio.NewReader(io.LimitReader(os.Stdin, 4096)).ReadString('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return strings.TrimSpace(s), false, err
	}
	fmt.Fprint(os.Stderr, question+" ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return strings.TrimSpace(string(b)), true, err
}

func newPassphrase() (string, error) {
	fmt.Fprintln(os.Stderr, T("backup.pass.d"))
	for {
		p, person, err := secretLine(T("backup.pass"))
		if err != nil || !person {
			return p, err
		}
		if p == "" {
			p = backup.NewPassphrase()
			fmt.Fprintf(os.Stderr, "\n  %s\n\n%s\n", p, T("backup.made"))
			return p, nil
		}
		if err := backup.Good(p); err != nil {
			fmt.Fprintln(os.Stderr, "! "+translated(err).Error())
			continue
		}
		q, _, err := secretLine(T("backup.pass.again"))
		if err != nil {
			return "", err
		}
		if p == q {
			return p, nil
		}
		fmt.Fprintln(os.Stderr, "! "+T("backup.pass.differ"))
	}
}

func cmdBackup() *cobra.Command {
	var force bool
	c := &cobra.Command{Use: "backup [file]", Short: T("cmd.backup"), Args: cobra.MaximumNArgs(1),
		Example: "  dwaalspoor-vpn backup\n  dwaalspoor-vpn backup --force /mnt/usb/node.backup < passphrase.txt",
		RunE: func(c *cobra.Command, a []string) error {
			file := backup.FileName()
			if len(a) > 0 {
				file = a[0]
			}
			if _, err := os.Stat(file); err == nil && !force {
				return errors.New(T("backup.exists", file))
			}
			pass, err := newPassphrase()
			if err != nil {
				return err
			}
			var r struct{ Name, Data string }
			cl, err := connect(dir)
			if err == nil {
				err = cl.do("POST", "/api/backup", map[string]string{"passphrase": pass}, &r)
			}
			var b []byte
			if errors.As(err, new(down)) { // then the data is ours to read
				var st *store.Store
				if st, err = existing(); err == nil {
					defer st.Close()
					b, err = backup.Create(st, dir, node.Version, me, pass)
				}
			} else if err == nil {
				b, err = base64.StdEncoding.DecodeString(r.Data)
			}
			if err != nil {
				return translated(err)
			}
			// First beside it, then in its place: a full disk does not destroy the old one.
			tmp := file + ".tmp"
			if err := os.WriteFile(tmp, b, 0o600); err != nil {
				os.Remove(tmp)
				return err
			}
			if err := os.Rename(tmp, file); err != nil {
				return err
			}
			fmt.Println(T("backup.done", file))
			fmt.Println(T("backup.keep"))
			return nil
		}}
	c.Flags().BoolVar(&force, "force", false, T("flag.force"))
	return c
}

// existing opens the data of a node that does not run, and refuses to make an
// empty one: a backup of nothing would look like a backup.
func existing() (*store.Store, error) {
	if _, err := os.Stat(filepath.Join(dir, "node.db")); err != nil {
		return nil, errors.New(T("backup.nothing", dir))
	}
	return store.Open(dir)
}

func cmdRestore() *cobra.Command {
	var yes, undo bool
	c := &cobra.Command{Use: "restore <file>", Short: T("cmd.restore"), Args: cobra.MaximumNArgs(1),
		Example: "  dwaalspoor-vpn restore dwaalspoor-2026-12-28.backup\n  dwaalspoor-vpn restore --undo",
		RunE: func(c *cobra.Command, a []string) error {
			if undo == (len(a) == 1) {
				return c.Usage()
			}
			if undo {
				cl, err := connect(dir)
				if err == nil {
					err = cl.do("POST", "/api/restore/undo", nil, nil)
				}
				return finish(cl, err, "restore_undo", struct{}{}, backup.Undo)
			}
			f, err := os.Open(a[0])
			if err != nil {
				return err
			}
			b, err := io.ReadAll(io.LimitReader(f, backup.MaxSize+1))
			f.Close()
			if err != nil {
				return err
			}
			pass, person, err := secretLine(T("backup.pass.open"))
			if err != nil {
				return err
			}
			x, err := backup.Open(b, pass)
			if err != nil {
				return translated(err)
			}
			i := x.Info()
			if i.Name == "" {
				i.Name = "-"
			}
			table(os.Stdout, [][]string{{T("backup.from"), i.Created.Local().Format("2006-01-02 15:04") + " (" + i.Version + ")"}, {T("st.address"), i.Address}, {T("st.name"), i.Name},
				{T("st.services"), strconv.Itoa(i.Services)}, {T("backup.names"), strconv.Itoa(i.Names)}})
			fmt.Println("\n" + T("restore.warn"))
			if !yes {
				if !person {
					return errors.New(T("restore.needyes"))
				}
				if yes, err = (&wizard{bufio.NewReader(os.Stdin), os.Stdout}).yes(T("restore.sure"), "", false); err != nil || !yes {
					return err
				}
			}
			cl, err := connect(dir)
			if err == nil {
				err = cl.do("POST", "/api/restore", map[string]any{"passphrase": pass, "data": base64.StdEncoding.EncodeToString(b), "apply": true}, nil)
			}
			return finish(cl, err, "restore", i, func(st *store.Store) error { return backup.Stage(st, x) })
		}}
	c.Flags().BoolVarP(&yes, "yes", "y", false, T("flag.yes"))
	c.Flags().BoolVar(&undo, "undo", false, T("flag.undo"))
	return c
}

// finish completes a restore: with a restart of the running node, or, when none
// runs, in its data directory.
func finish(cl *client, err error, action string, detail any, stage func(*store.Store) error) error {
	if err == nil {
		if err = cl.do("POST", "/api/restart", nil, nil); err == nil {
			fmt.Println(T("restore.restarting"))
		}
		return err
	}
	if !errors.As(err, new(down)) {
		return translated(err)
	}
	if err := secureDir(dir); err != nil {
		return err
	}
	st, err := store.Open(dir)
	if err != nil {
		return translated(err)
	}
	defer st.Close()
	err = st.Audited(2, me, action, detail, func() error {
		if err := stage(st); err != nil {
			return err
		}
		_, err := backup.Apply(st, dir, node.Version)
		return err
	})
	if err == nil {
		fmt.Println(T("restore.done"))
	}
	return translated(err)
}

func cmdRestart() *cobra.Command {
	return &cobra.Command{Use: "restart", Short: T("cmd.restart"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err == nil {
			err = cl.do("POST", "/api/restart", nil, nil)
		}
		if err == nil {
			fmt.Println(T("msg.restarting"))
		}
		return err
	}}
}

func who(s string) string {
	if n, ok := strings.CutPrefix(s, "agent:"); ok {
		return T("audit.agent", n)
	}
	return T("audit.by." + strings.TrimPrefix(s, "owner:"))
}

func cmdAudit() *cobra.Command {
	var lines int
	var agents bool
	c := &cobra.Command{Use: "audit", Short: T("cmd.audit"), Args: cobra.NoArgs, Example: "  dwaalspoor-vpn audit --agents\n  dwaalspoor-vpn audit undo 12", RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		filter := ""
		if agents {
			filter = "agent:"
		}
		var l []control.AuditLine
		if err := cl.do("GET", fmt.Sprintf("/api/audit?who=%s&limit=%d", filter, lines), nil, &l); err != nil {
			return err
		}
		if asJSON {
			return emit(l)
		}
		rows := [][]string{}
		for i := len(l) - 1; i >= 0; i-- { // the newest at the bottom, like other logs
			r := l[i]
			res := T("audit.r." + map[string]string{"ok": "ok", "failed": "failed"}[r.Result])
			if r.Result == "" {
				res = T("audit.r.open")
			}
			if r.Error != "" {
				res += ": " + i18n.Error(i18n.Current(), r.Error)
			}
			if r.Everyone {
				r.About += " (" + T("col.everyone") + ")"
			}
			rows = append(rows, []string{strconv.FormatInt(r.ID, 10), r.Time.Local().Format("2006-01-02 15:04:05"), who(r.Who), T("audit.a." + r.Action), r.About, res})
		}
		table(os.Stdout, rows)
		var k struct {
			Rows  int
			Error string
		}
		if err := cl.do("POST", "/api/audit/check", nil, &k); err != nil {
			return err
		}
		if k.Error != "" {
			return errors.New(T("audit.broken") + " " + k.Error)
		}
		fmt.Println("\n" + T("audit.whole", k.Rows))
		return nil
	}}
	c.Flags().IntVarP(&lines, "lines", "n", 30, T("flag.lines"))
	c.Flags().BoolVar(&agents, "agents", false, T("flag.agents"))
	c.AddCommand(&cobra.Command{Use: "undo <id>", Short: T("cmd.audit.undo"), Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, a []string) error {
		id, err := strconv.ParseInt(a[0], 10, 64)
		if err != nil {
			return err
		}
		cl, err := connect(dir)
		if err == nil {
			err = cl.do("POST", fmt.Sprintf("/api/audit/%d/undo", id), nil, nil)
		}
		if err == nil {
			fmt.Println(T("msg.saved"))
		}
		return err
	}})
	return c
}

func cmdIntegrity() *cobra.Command {
	return &cobra.Command{Use: "integrity", Short: T("cmd.integrity"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var i node.Integrity
		if err := cl.do("GET", "/api/integrity", nil, &i); err != nil {
			return err
		}
		if asJSON {
			return emit(i)
		}
		verdict := T("integ.v." + i.Verdict)
		if i.Reason != "" {
			verdict += ": " + T("integ.why."+i.Reason)
		}
		tests := T("integ.none")
		if n := i.TestsOK + i.TestsLost; n > 0 {
			tests = T("integ.testsv", fmt.Sprintf("%.1f%%", 100*float64(i.TestsOK)/float64(n)), n)
		}
		last := T("backup.never")
		if i.Backup > 0 {
			last = time.Unix(i.Backup, 0).Format("2006-01-02 15:04")
		}
		audit := T("audit.whole", i.AuditRows)
		if i.AuditError != "" {
			audit = T("audit.broken") + " " + i.AuditError
		}
		foul := []string{}
		for k, v := range map[string]uint64{"banned": uint64(i.Banned), "forged": i.Forged, "names": i.Conflicts} {
			if v > 0 {
				foul = append(foul, T("integ."+k, v))
			}
		}
		if slices.Sort(foul); len(foul) == 0 {
			foul = []string{T("integ.clean")}
		}
		table(os.Stdout, [][]string{{T("integ.title"), verdict}, {T("integ.tests"), tests}, {T("integ.spread"), T("integ.spreadv", i.Nodes, i.Networks, i.Largest)},
			{T("integ.trust"), T("integ.trustv", i.Trusted, i.New, i.Low)}, {T("integ.foul"), strings.Join(foul, ", ")},
			{T("integ.agents"), strconv.Itoa(i.AgentToday)}, {T("audit.title"), audit}, {T("backup.last"), last}})
		return nil
	}}
}
