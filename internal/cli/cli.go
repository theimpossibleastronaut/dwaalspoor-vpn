// Package cli is the command line interface.
package cli

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"dwaalspoor-vpn/internal/backup"
	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/control"
	"dwaalspoor-vpn/internal/i18n"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/node"
	"dwaalspoor-vpn/internal/osnet"
	"dwaalspoor-vpn/internal/store"
)

var (
	dir    string
	asJSON bool
	T      = i18n.T
)

// early reads a global flag before cobra runs: the help text itself needs it.
func early(name string) string {
	for i, a := range os.Args {
		if v, ok := strings.CutPrefix(a, "--"+name+"="); ok {
			return v
		}
		if a == "--"+name && i+1 < len(os.Args) {
			return os.Args[i+1]
		}
	}
	return ""
}

// findDir prefers our own directory, and falls back to the one of the system
// service, so "dwaalspoor-vpn status" works for a service too.
func findDir() string {
	d := config.DefaultDir()
	if _, err := os.Stat(filepath.Join(d, "config.toml")); err != nil {
		for _, s := range []string{"/var/lib/dwaalspoor-vpn", "/var/db/dwaalspoor-vpn"} {
			if _, err := os.Stat(filepath.Join(s, "config.toml")); err == nil || errors.Is(err, os.ErrPermission) {
				return s
			}
		}
	}
	return d
}

// macApp is the program in /Applications on macOS: the same one, and it only shows the GUI.
const macApp = ".app/Contents/MacOS/"

func Main() int {
	if runtime.GOOS == "darwin" && len(os.Args) == 1 && strings.Contains(os.Args[0], macApp) {
		os.Args = append(os.Args, "gui")
	}
	dir = early("dir")
	if dir == "" {
		dir = findDir()
	}
	lang := cmp.Or(early("lang"), os.Getenv("DWAALSPOOR_LANG"))
	if lang == "" {
		lang = "en" // also when the settings of a system service are not ours to read
		if c, err := config.Load(dir); err == nil {
			lang = c.Node.Language
		}
	}
	i18n.Use(i18n.Detect(lang))
	root := build()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "dwaalspoor-vpn:", err)
		return 1
	}
	return 0
}

const usage = `{{t "help.usage"}}{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [command]{{end}}{{if .HasExample}}

{{t "help.examples"}}
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}

{{t "help.commands"}}{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

{{t "help.flags"}}
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

{{t "help.global"}}
{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableSubCommands}}

{{more .CommandPath}}{{end}}
`

func build() *cobra.Command {
	cobra.AddTemplateFunc("t", func(k string) string { return T(k) })
	cobra.AddTemplateFunc("more", func(p string) string { return T("help.more", p) })
	root := &cobra.Command{Use: "dwaalspoor-vpn", Short: T("app.short"), Long: T("app.long"), SilenceUsage: true, SilenceErrors: true, Version: node.Version}
	root.SetUsageTemplate(usage)
	root.PersistentFlags().StringVar(&dir, "dir", dir, T("flag.dir"))
	root.PersistentFlags().String("lang", "", T("flag.lang"))
	root.PersistentFlags().BoolVar(&asJSON, "json", false, T("flag.json"))
	root.PersistentFlags().BoolP("help", "h", false, T("help.flag"))
	root.RegisterFlagCompletionFunc("lang", cobra.FixedCompletions(i18n.Languages, cobra.ShellCompDirectiveNoFileComp))
	root.AddCommand(cmdSetup(), cmdReseed(), cmdInit(), cmdRun(false), cmdRun(true), cmdStatus(), cmdPort(), cmdPeers(), cmdPing(), cmdTrace(), cmdResolve(), cmdService(), cmdName(),
		cmdConfig(), cmdLogs(), cmdAudit(), cmdIntegrity(), cmdBackup(), cmdRestore(), cmdRestart(), cmdMode(), cmdLeak(), cmdLAN(), cmdGateway(), cmdGUI(), cmdMCP(), cmdToken(), cmdInstall(), cmdUninstall(),
		&cobra.Command{Use: "cleanup", Short: T("cmd.cleanup"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
			// systemd also calls this after a crash. Then the kill switch must
			// stay, until the restarted node takes over.
			if r := os.Getenv("SERVICE_RESULT"); r != "" && r != "success" {
				return nil
			}
			cfg, err := config.Load(dir)
			if err != nil {
				return err
			}
			if err := osnet.Cleanup(cfg.VPN.Interface); err != nil {
				return err
			}
			fmt.Println(T("msg.cleaned"))
			return nil
		}},
		cmdVersion())
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	for _, c := range root.Commands() {
		switch c.Name() {
		case "help":
			c.Short = T("help.help")
		case "completion":
			c.Short = T("cmd.completion")
			c.Long = c.Short + "\n\n  bash        source <(dwaalspoor-vpn completion bash)\n  zsh         dwaalspoor-vpn completion zsh > \"${fpath[1]}/_dwaalspoor-vpn\"\n  fish        dwaalspoor-vpn completion fish > ~/.config/fish/completions/dwaalspoor-vpn.fish\n  powershell  dwaalspoor-vpn completion powershell | Out-String | Invoke-Expression"
			for _, s := range c.Commands() {
				s.Short, s.Long = s.Name(), ""
			}
		}
	}
	return root
}

func cmdVersion() *cobra.Command {
	var check bool
	c := &cobra.Command{Use: "version", Short: T("cmd.version"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		fmt.Printf("dwaalspoor-vpn %s (%s, %s/%s)\n", node.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		if !check {
			return nil
		}
		v, err := node.Latest(c.Context(), nil)
		if err != nil {
			return err
		}
		if node.Newer(v, node.Version) {
			fmt.Println(T("update.new", v) + ": " + node.Home + "/releases/latest")
		} else {
			fmt.Println(T("update.none", v))
		}
		return nil
	}}
	c.Flags().BoolVar(&check, "check", false, T("flag.update"))
	return c
}

func emit(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// ----------------------------------------------------------------- init, run

type overrides struct {
	seeds                []string
	name                 string
	noPart, noTUN, full  bool
	bw                   float64
	hops, port           int
	announce             string
	reseed, family, bind string
	minNodes             int
}

func (o *overrides) flags(c *cobra.Command) {
	f := c.Flags()
	f.StringArrayVar(&o.seeds, "seed", nil, T("flag.seed"))
	f.StringVar(&o.name, "name", "", T("flag.name"))
	f.BoolVar(&o.noPart, "no-participate", false, T("flag.nopart"))
	f.Float64Var(&o.bw, "bandwidth", 0, T("flag.bw"))
	f.IntVar(&o.hops, "hops", -1, T("flag.hops"))
	f.BoolVar(&o.noTUN, "no-tun", false, T("flag.notun"))
	f.BoolVar(&o.full, "full", false, T("flag.full"))
	f.IntVar(&o.port, "port", -1, T("flag.port"))
	f.StringVar(&o.announce, "announce", "", T("flag.announce"))
	f.StringVar(&o.reseed, "reseed", "", T("flag.reseed"))
	f.StringVar(&o.family, "family", "", T("flag.family"))
	f.StringVar(&o.bind, "bind", "", T("flag.bind"))
	f.IntVar(&o.minNodes, "min-nodes", 0, T("flag.minnodes"))
	c.RegisterFlagCompletionFunc("family", cobra.FixedCompletions(config.Families, cobra.ShellCompDirectiveNoFileComp))
}

func (o *overrides) apply(c *config.Config) error {
	for _, s := range o.seeds {
		at, h, _ := strings.Cut(s, "#")
		if _, err := ident.ParseHash(h); err != nil || !strings.Contains(at, ":") {
			return fmt.Errorf("--seed %s: %s", s, T("flag.seed"))
		}
		if !slices.Contains(c.Network.Seeds, s) {
			c.Network.Seeds = append(c.Network.Seeds, s)
		}
	}
	if o.name != "" {
		n, err := ident.CleanName(o.name)
		if err != nil {
			return err
		}
		c.Node.Hostname = n
	}
	if o.noPart {
		c.Participate.Enabled = false
	}
	if o.bw > 0 {
		c.Participate.Bandwidth = o.bw
	}
	if o.hops >= 0 {
		c.Tunnels.InHops, c.Tunnels.OutHops = o.hops, o.hops
	}
	if o.noTUN {
		c.VPN.Adapter = "none"
	}
	if o.full {
		c.VPN.Mode = "full"
	}
	if o.port >= 0 {
		c.Listen.Port = o.port
	}
	if o.reseed != "" {
		h, err := node.CleanReseed(o.reseed)
		if err != nil {
			return err
		}
		c.Network.Reseed = h
	}
	if o.family != "" {
		c.Listen.Family = o.family
	}
	if o.minNodes > 0 {
		c.Network.MinNodes = o.minNodes
	}
	if o.bind != "" {
		c.Listen.Bind = o.bind
	}
	if o.announce != "" {
		c.Listen.Announce = []string{o.announce}
	}
	return c.Validate()
}

func cmdInit() *cobra.Command {
	var o overrides
	c := &cobra.Command{Use: "init", Short: T("cmd.init"), Args: cobra.NoArgs,
		Example: "  dwaalspoor-vpn init --seed seed.example.org:4567#<hash> --name marty\n  dwaalspoor-vpn init --no-tun --hops 2",
		RunE: func(c *cobra.Command, a []string) error {
			cfg, err := config.Load(dir)
			if err != nil {
				return err
			}
			if _, err := os.Stat(cfg.Path()); err == nil {
				return errors.New(T("msg.exists", cfg.Path()))
			}
			if err := o.apply(cfg); err != nil {
				return err
			}
			if err := secureDir(dir); err != nil {
				return err
			}
			if err := cfg.Save(); err != nil {
				return err
			}
			fmt.Println(T("msg.created", cfg.Path()))
			if len(cfg.Network.Seeds) == 0 && cfg.Network.Reseed == "" {
				fmt.Println(T("msg.noseeds"))
			}
			return nil
		}}
	o.flags(c)
	return c
}

func cmdRun(seed bool) *cobra.Command {
	var o overrides
	c := &cobra.Command{Use: "run", Short: T("cmd.run"), Args: cobra.NoArgs, Example: "  sudo dwaalspoor-vpn run\n  dwaalspoor-vpn run --no-tun\n  sudo dwaalspoor-vpn run --full"}
	if seed {
		c = &cobra.Command{Use: "seed", Short: T("cmd.seed"), Args: cobra.NoArgs, Example: "  dwaalspoor-vpn seed --port 4567 --announce 203.0.113.5:4567"}
	}
	o.flags(c)
	c.RunE = func(c *cobra.Command, a []string) error {
		f := func(ctx context.Context) error { return run(ctx, seed, &o) }
		if done, err := asWindowsService(f); done {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return f(ctx)
	}
	return c
}

// run keeps a node going. It starts again when the owner or an agent asks for
// it, in the same process: that works the same on every system, with or without
// a service manager.
func run(ctx context.Context, seed bool, o *overrides) error {
	l := life{seed: seed, o: o}
	for {
		again, err := l.once(ctx)
		if err != nil && l.failed == nil && l.door != nil && ctx.Err() == nil {
			// New settings or a restored backup do not work. Being offline because
			// of that is worse than running with the old ones.
			fmt.Fprintln(os.Stderr, "! "+T("msg.fallback", err))
			l.failed = err
			continue
		}
		if err != nil || !again {
			return err
		}
		fmt.Fprintln(os.Stderr, T("msg.restarting"))
	}
}

// life is what a node remembers over a restart.
type life struct {
	seed     bool
	o        *overrides
	door     *control.Server   // whoever is logged in stays logged in
	changed  map[string]string // settings that were new at this restart, with their old values
	restored bool              // this start uses a restored backup
	held     bool              // the kill switch is still there
	failed   error             // why the last start did not work
}

// prepare puts a restored backup in place, or takes back what did not work.
func (l *life) prepare(st *store.Store) (err error) {
	if l.failed == nil {
		l.restored, err = backup.Apply(st, dir, node.Version)
		return err
	}
	return st.Audited(2, "node", "fallback", map[string]string{"name": l.failed.Error()}, func() error {
		if l.restored {
			if err := backup.Undo(st); err != nil {
				return err
			}
			_, err := backup.Apply(st, dir, node.Version)
			return err
		}
		c, err := config.Load(dir)
		if err != nil {
			return err
		}
		for k, v := range l.changed {
			if err := c.Set(k, v); err != nil {
				return err
			}
		}
		return c.Save()
	})
}

// memoryLimit is half of the memory, from /proc/meminfo. Without a limit a node grows
// to about 120 MB, too much for a router with 128 MB. A limit makes Go clean up sooner.
//
// ponytail: this does not see the limit of a container. There, set GOMEMLIMIT.
func memoryLimit(meminfo string) int64 {
	var kb int64
	if _, err := fmt.Sscanf(meminfo, "MemTotal: %d kB", &kb); err != nil || kb <= 0 {
		return math.MaxInt64 // no limit
	}
	return kb * 1024 / 2
}

func (l *life) once(ctx context.Context) (again bool, err error) {
	if err := secureDir(dir); err != nil {
		return false, err
	}
	st, err := store.Open(dir)
	if err != nil {
		return false, err
	}
	defer st.Close()
	if err := l.prepare(st); err != nil {
		return false, err
	}
	cfg, err := config.Load(dir)
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(cfg.Path()); err != nil {
		if err := cfg.Save(); err != nil {
			return false, err
		}
	}
	if err := l.o.apply(cfg); err != nil {
		return false, err
	}
	if l.seed {
		cfg.VPN.Adapter, cfg.VPN.Mode, cfg.Socks.Enabled, cfg.Participate.Enabled, cfg.Node.Publish = "none", "split", false, true, false
	}
	log := logx.New(os.Stderr, logx.ParseLevel(cfg.Node.LogLevel), cfg.Node.Redact)
	if cfg.Exit.Enabled {
		fmt.Fprintln(os.Stderr, "! "+T("msg.exitwarn"))
	}
	if len(cfg.Network.Seeds) == 0 && cfg.Network.Reseed == "" && !l.seed && !cfg.Network.LANDiscovery {
		fmt.Fprintln(os.Stderr, "! "+T("msg.noseeds"))
	}
	if l.held && (cfg.VPN.Mode != "full" || !cfg.VPN.KillSwitch) {
		osnet.Cleanup(cfg.VPN.Interface) // the owner no longer wants it
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	// While it starts, Ctrl+C stops the node. After that it stops by itself, in
	// Close: with a dead context its tunnels would be gone before the goodbye.
	alive, kill := context.WithCancel(context.Background())
	defer kill()
	started := context.AfterFunc(ctx, kill)
	if b, err := os.ReadFile("/proc/meminfo"); err == nil && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memoryLimit(string(b)))
	}
	n, err := node.Start(alive, cfg, st, log, l.seed)
	started()
	if err != nil {
		return false, err
	}
	defer n.Close()
	restart := make(chan struct{}, 1)
	s, err := control.Serve(n, dir, func(r bool) {
		if r {
			restart <- struct{}{}
		}
		stop()
	}, l.door)
	if err != nil {
		return false, err
	}
	defer s.Close()
	shareWithGroup(dir)
	if l.seed {
		at := fmt.Sprintf("<ip>:%d", n.Link.Port())
		if len(cfg.Listen.Announce) > 0 {
			at = cfg.Listen.Announce[0]
		}
		fmt.Printf("%s\n  %s#%s\n", T("msg.seedline"), at, n.Status().Router)
	}
	l.failed, l.door = nil, s
	<-ctx.Done()
	select {
	case <-restart:
		l.changed, l.held = n.Changed(), true
		n.Hold()
		return true, nil
	default:
	}
	fmt.Fprintln(os.Stderr, T("msg.stopping"))
	return false, nil
}

// -------------------------------------------------------------- information

func problem(s node.Status) string {
	switch s.Problem {
	case "few_nodes", "searching":
		return T("problem."+s.Problem, s.Available, s.Needed)
	case "few_networks":
		return T("problem."+s.Problem, s.Networks, s.NeedNets)
	case "reseed":
		return T("problem."+s.Problem, s.Reseed)
	}
	return T("problem." + s.Problem)
}

func cmdStatus() *cobra.Command {
	return &cobra.Command{Use: "status", Short: T("cmd.status"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var s node.Status
		if err := cl.do("GET", "/api/status", nil, &s); err != nil {
			return err
		}
		if asJSON {
			emit(s)
			if s.State == "error" {
				return errors.New(problem(s))
			}
			return nil
		}
		state := T("st." + s.State)
		if s.Problem != "" {
			state += ": " + problem(s)
		}
		name := "-"
		if s.Name.Name != "" {
			name = s.Name.Name + "." + ident.TLD + " (" + T("st.name."+s.Name.Status) + ")"
		}
		rows := [][]string{
			{T("st.state"), state}, {T("st.address"), s.Address}, {"", s.IPv6}, {T("st.name"), name},
			{T("st.reach"), T("st.reach." + s.Reachable)},
			{T("st.routers"), T("st.connected", s.Peers, s.Known)}, {T("st.tunnels"), T("st.tunnelsv", s.Tunnels, s.Relayed)},
			{T("st.hops"), T("st.hopsv", s.InHops, s.OutHops)},
			{T("st.traffic"), fmt.Sprintf("↓ %s/s  ↑ %s/s", bytesText(s.Rate.Down), bytesText(s.Rate.Up))},
			{T("st.mode"), T("st.mode." + s.Mode)}, {T("st.services"), strconv.Itoa(s.Services)},
			{T("st.uptime"), (time.Duration(s.Uptime) * time.Second).String()}}
		if s.Socks != "" {
			rows = append(rows, []string{"SOCKS5", s.Socks})
		}
		table(os.Stdout, rows)
		if s.IsExit {
			fmt.Println("! " + T("msg.exitwarn"))
		}
		if s.Update != "" {
			fmt.Println("! " + T("update.new", s.Update) + ": " + node.Home + "/releases/latest")
		}
		if s.Small && s.State != "error" {
			fmt.Println("! " + T("small.title", s.Available) + ". " + T("small.d", s.InHops, s.OutHops))
		}
		if s.State == "error" { // scripts see it too
			return errors.New(problem(s))
		}
		return nil
	}}
}

func cmdPeers() *cobra.Command {
	return &cobra.Command{Use: "peers", Short: T("cmd.peers"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var l []node.Peer
		if err := cl.do("GET", "/api/peers", nil, &l); err != nil {
			return err
		}
		if asJSON {
			return emit(l)
		}
		rows := [][]string{{T("col.router"), T("col.score"), T("col.reach"), T("col.age"), T("col.rtt"), T("col.network"), T("col.caps")}}
		for _, p := range l {
			rtt := "-"
			if p.Connected {
				rtt = fmt.Sprintf("%.0f ms", p.RTT)
			}
			rows = append(rows, []string{p.Hash[:10], fmt.Sprintf("%.0f", p.Score), fmt.Sprintf("%.0f%%", p.Reach*100), fmt.Sprintf("%.1f d", p.Days), rtt, p.Network, p.Caps})
		}
		table(os.Stdout, rows)
		return nil
	}}
}

func names(c *cobra.Command, a []string, s string) ([]string, cobra.ShellCompDirective) {
	var out []string
	if cl, err := connect(dir); err == nil && len(a) == 0 {
		var l []store.BookEntry
		cl.do("GET", "/api/names", nil, &l)
		for _, e := range l {
			out = append(out, e.Name+"."+ident.TLD)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func rttText(l []float64) string {
	var p []string
	for _, v := range l {
		if v < 0 {
			p = append(p, "*")
		} else {
			p = append(p, fmt.Sprintf("%.1f ms", v))
		}
	}
	return strings.Join(p, "  ")
}

// cmdPort shows what to forward in the home router, and can test it.
func cmdPort() *cobra.Command {
	var check bool
	c := &cobra.Command{Use: "port", Short: T("cmd.port"), Args: cobra.NoArgs, Example: "  dwaalspoor-vpn port --check", RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		if check {
			var r node.PortCheck
			if err := cl.do("POST", "/api/port/check", nil, &r); err != nil {
				return err
			}
		}
		var p node.PortInfo
		if err := cl.do("GET", "/api/port", nil, &p); err != nil {
			return err
		}
		closed := errors.New(T("port.closed", p.Port))
		if asJSON {
			emit(p)
			if check && !p.Check.OK {
				return closed
			}
			return nil
		}
		if p.Port != p.Open {
			return errors.New(T("port.taken", p.Port) + ". " + T("port.taken.d"))
		}
		if check && p.Check.OK {
			fmt.Println(T("port.open", p.Port) + ": " + T("port.votes", p.Check.Yes, p.Check.Asked))
			return nil
		}
		if p.Forward {
			table(os.Stdout, [][]string{{T("port.proto"), "UDP"}, {T("port.outside"), strconv.Itoa(p.Port)}, {T("port.ip"), p.Local}, {T("port.inside"), strconv.Itoa(p.Port)}})
		}
		if p.IPv6 != "" && p.Family != "ipv4" {
			fmt.Println(T("port.v6") + ". " + T("port.v6.d"))
			table(os.Stdout, [][]string{{T("port.proto"), "UDP"}, {T("port.ip"), p.IPv6}, {T("port.inside"), strconv.Itoa(p.Port)}})
		}
		fmt.Printf("%s:\n  %s\n", T("port.firewall"), p.Firewall)
		if p.LocalWas != "" {
			fmt.Println("! " + T("port.moved.d", p.LocalWas, p.Local))
		}
		switch {
		case p.Check != nil:
			fmt.Println(T("port.votes", p.Check.Yes, p.Check.Asked))
			if !p.Check.OK {
				fmt.Println(T("port.help"))
				for _, k := range []string{T("port.help.udp"), T("port.help.ip", p.Local), T("port.help.cgnat", p.Public), T("port.help.firewall"), T("port.help.none")} {
					fmt.Println("  - " + k)
				}
				return closed
			}
			fmt.Println(T("port.open", p.Port))
		case p.Reachable == "yes":
			fmt.Println(T("port.open", p.Port))
		default:
			fmt.Println(T("port.unknown.d"))
		}
		return nil
	}}
	c.Flags().BoolVar(&check, "check", false, T("flag.check"))
	return c
}

func cmdPing() *cobra.Command {
	var count int
	c := &cobra.Command{Use: "ping <name|hash>", Short: T("cmd.ping"), Args: cobra.ExactArgs(1), ValidArgsFunction: names, Example: "  dwaalspoor-vpn ping marty.dwaalspoor", RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var r node.PingResult
		if err := cl.do("POST", "/api/ping", map[string]any{"target": a[0], "count": count}, &r); err != nil {
			return err
		}
		if asJSON {
			return emit(r)
		}
		fmt.Printf("%s  %s\n%s; %s\n", a[0], r.Hash[:16]+"…", T("msg.setup", r.Setup), T("msg.pingvia", r.Relays))
		got, sum := 0, 0.0
		for i, v := range r.RTT {
			if v < 0 {
				fmt.Printf("  %2d  %s\n", i+1, T("msg.lost"))
				continue
			}
			got++
			sum += v
			fmt.Printf("  %2d  %.1f ms\n", i+1, v)
		}
		fmt.Println(T("msg.summary", len(r.RTT), got, sum/float64(max(got, 1))))
		if got == 0 {
			return errors.New(T("msg.lost"))
		}
		return nil
	}}
	c.Flags().IntVarP(&count, "count", "c", 4, T("flag.count"))
	return c
}

func cmdTrace() *cobra.Command {
	return &cobra.Command{Use: "trace <name|hash>", Aliases: []string{"traceroute"}, Short: T("cmd.trace"), Args: cobra.ExactArgs(1), ValidArgsFunction: names, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var r node.TraceResult
		if err := cl.do("POST", "/api/trace", map[string]any{"target": a[0]}, &r); err != nil {
			return err
		}
		if asJSON {
			return emit(r)
		}
		rows := [][]string{{" 0", T("msg.traceyou"), "", "", ""}}
		for _, h := range r.Hops {
			rows = append(rows, []string{fmt.Sprintf("%2d", h.N), h.Router, h.Network, fmt.Sprintf("%.0f", h.Score), rttText(h.RTT)})
		}
		table(os.Stdout, rows)
		fmt.Printf(" ·  (%s)\n", T("msg.tracehidden"))
		fmt.Printf(" ◎  %s  %s\n", a[0], rttText(r.End))
		return nil
	}}
}

func cmdResolve() *cobra.Command {
	return &cobra.Command{Use: "resolve <name>", Short: T("cmd.resolve"), Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var r node.Resolved
		if err := cl.do("POST", "/api/resolve", map[string]any{"target": a[0]}, &r); err != nil {
			return err
		}
		if asJSON {
			return emit(r)
		}
		fmt.Printf("%s\n%s\n", r.Hash, r.IPv6)
		return nil
	}}
}

func cmdLogs() *cobra.Command {
	var level string
	var lines int
	var follow bool
	c := &cobra.Command{Use: "logs", Short: T("cmd.logs"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		last := int64(0)
		for first := true; first || follow; first = false {
			var l []store.LogRow
			if err := cl.do("GET", fmt.Sprintf("/api/logs?level=%d&limit=%d", logx.ParseLevel(level), lines), nil, &l); err != nil {
				return err
			}
			slices.Reverse(l)
			for _, r := range l {
				if r.ID <= last {
					continue
				}
				last = r.ID
				if asJSON {
					json.NewEncoder(os.Stdout).Encode(r)
				} else {
					fmt.Printf("%s  %-5s %-8s %s\n", r.Time.Format("2006-01-02 15:04:05"), []string{"debug", "info", "warn", "error"}[r.Level&3], r.Area, r.Msg)
				}
			}
			if follow {
				time.Sleep(time.Second)
			}
		}
		return nil
	}}
	c.Flags().StringVar(&level, "level", "info", T("flag.level"))
	c.Flags().IntVarP(&lines, "lines", "n", 50, T("flag.lines"))
	c.Flags().BoolVarP(&follow, "follow", "f", false, T("flag.follow"))
	c.RegisterFlagCompletionFunc("level", cobra.FixedCompletions([]string{"debug", "info", "warn", "error"}, cobra.ShellCompDirectiveNoFileComp))
	return c
}

// ---------------------------------------------------------------- management

func group(use, key string, subs ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{Use: use, Short: T(key), Args: cobra.NoArgs}
	c.AddCommand(subs...)
	return c
}

func cmdService() *cobra.Command {
	var s config.Service
	add := &cobra.Command{Use: "add <name> <port> <target>", Short: T("cmd.service.add"), Args: cobra.ExactArgs(3), ValidArgsFunction: cobra.NoFileCompletions,
		Example: "  dwaalspoor-vpn service add web 80 127.0.0.1:8080\n  dwaalspoor-vpn service add irc 6667 127.0.0.1:6667 --proxy-protocol\n  dwaalspoor-vpn service add ssh 22 127.0.0.1:22 --allow laptop.dwaalspoor",
		RunE: func(c *cobra.Command, a []string) error {
			cl, err := connect(dir)
			if err != nil {
				return err
			}
			if s.Port, err = strconv.Atoi(a[1]); err != nil {
				return err
			}
			s.Name, s.Target = a[0], a[2]
			if err := cl.do("POST", "/api/services", s, nil); err != nil {
				return err
			}
			var st node.Status
			if err := cl.do("GET", "/api/status", nil, &st); err != nil {
				return err
			}
			at := st.Address
			if st.Name.Name != "" {
				at = st.Name.Name + "." + ident.TLD
			}
			fmt.Println(T("msg.exposed", s.Name, fmt.Sprintf("%s:%d", at, s.Port)))
			if len(s.Allow) == 0 {
				fmt.Println(T("msg.exposedall"))
			}
			return nil
		}}
	add.Flags().StringVar(&s.Proto, "proto", "tcp", T("flag.sproto"))
	add.Flags().StringArrayVar(&s.Allow, "allow", nil, T("flag.allow"))
	add.Flags().BoolVar(&s.ProxyProtocol, "proxy-protocol", false, T("flag.proxyproto"))
	add.RegisterFlagCompletionFunc("proto", cobra.FixedCompletions([]string{"tcp", "udp"}, cobra.ShellCompDirectiveNoFileComp))
	add.RegisterFlagCompletionFunc("allow", names)
	get := func() (l []config.Service, err error) {
		cl, err := connect(dir)
		if err == nil {
			err = cl.do("GET", "/api/services", nil, &l)
		}
		return
	}
	list := &cobra.Command{Use: "list", Short: T("cmd.service.list"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		l, err := get()
		if err != nil {
			return err
		}
		if asJSON {
			return emit(l)
		}
		if len(l) == 0 {
			fmt.Println(T("msg.none"))
			return nil
		}
		rows := [][]string{{T("col.name"), T("col.port"), T("col.target"), T("col.allow")}}
		for _, s := range l {
			who := T("col.everyone")
			if len(s.Allow) > 0 {
				who = strings.Join(s.Allow, ", ")
			}
			rows = append(rows, []string{s.Name, fmt.Sprintf("%d/%s", s.Port, s.Proto), s.Target, who})
		}
		table(os.Stdout, rows)
		return nil
	}}
	rm := &cobra.Command{Use: "remove <name>", Short: T("cmd.service.remove"), Args: cobra.ExactArgs(1),
		ValidArgsFunction: func(c *cobra.Command, a []string, _ string) (out []string, _ cobra.ShellCompDirective) {
			if l, err := get(); err == nil && len(a) == 0 {
				for _, s := range l {
					out = append(out, s.Name)
				}
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		}, RunE: simple("DELETE", "/api/services/", "msg.removed")}
	return group("service", "cmd.service", add, list, rm)
}

func simple(method, path, msg string) func(*cobra.Command, []string) error {
	return func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		if err := cl.do(method, path+url.PathEscape(a[0]), nil, nil); err != nil {
			return err
		}
		fmt.Println(T(msg))
		return nil
	}
}

func cmdName() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: T("cmd.name.list"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var l []store.BookEntry
		if err := cl.do("GET", "/api/names", nil, &l); err != nil {
			return err
		}
		if asJSON {
			return emit(l)
		}
		if len(l) == 0 {
			fmt.Println(T("msg.none"))
			return nil
		}
		rows := [][]string{{T("col.name"), T("col.source"), T("col.hash")}}
		for _, e := range l {
			rows = append(rows, []string{e.Name + "." + ident.TLD, T("ui.names." + e.Source), e.Hash})
		}
		table(os.Stdout, rows)
		return nil
	}}
	add := &cobra.Command{Use: "add <name> <hash>", Short: T("cmd.name.add"), Args: cobra.ExactArgs(2), RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		if err := cl.do("POST", "/api/names", map[string]string{"name": a[0], "hash": a[1]}, nil); err != nil {
			return err
		}
		fmt.Println(T("msg.saved"))
		return nil
	}}
	forget := &cobra.Command{Use: "forget <name>", Short: T("cmd.name.forget"), Args: cobra.ExactArgs(1), ValidArgsFunction: names, RunE: func(c *cobra.Command, a []string) error {
		n, err := ident.CleanName(a[0])
		if err != nil {
			return err
		}
		return simple("DELETE", "/api/names/", "msg.removed")(c, []string{n})
	}}
	return group("name", "cmd.name", list, add, forget)
}

// setKey stores a setting. A running node applies it right away when it can.
func setKey(key, val string) (restart bool, err error) {
	cl, err := connect(dir)
	if err == nil {
		var r struct{ Restart bool }
		err = cl.do("POST", "/api/config", map[string]string{"key": key, "value": val}, &r)
		restart = r.Restart
	}
	if !errors.As(err, new(down)) {
		return
	}
	cfg, err := config.Load(dir)
	if err != nil {
		return false, err
	}
	if err := cfg.Set(key, val); err != nil {
		return false, err
	}
	return false, cfg.Save()
}

func cmdConfig() *cobra.Command {
	keys := func(c *cobra.Command, a []string, _ string) ([]string, cobra.ShellCompDirective) {
		if len(a) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return config.Default().Keys(), cobra.ShellCompDirectiveNoFileComp
	}
	get := &cobra.Command{Use: "get [section.key]", Short: T("cmd.config.get"), Args: cobra.MaximumNArgs(1), ValidArgsFunction: keys, RunE: func(c *cobra.Command, a []string) error {
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		if len(a) == 0 {
			a = cfg.Keys()
		}
		m := map[string]any{}
		for _, k := range a {
			v, err := cfg.Get(k)
			if err != nil {
				return err
			}
			m[k] = v
			if !asJSON {
				if len(a) == 1 {
					fmt.Println(v)
				} else {
					fmt.Printf("%s = %v\n", k, v)
				}
			}
		}
		if asJSON {
			return emit(m)
		}
		return nil
	}}
	set := &cobra.Command{Use: "set <section.key> <value>", Short: T("cmd.config.set"), Args: cobra.ExactArgs(2), ValidArgsFunction: keys,
		Example: "  dwaalspoor-vpn config set participate.bandwidth_mbit 25\n  dwaalspoor-vpn config set participate.enabled false\n  dwaalspoor-vpn config set tunnels.outbound_hops 2",
		RunE: func(c *cobra.Command, a []string) error {
			restart, err := setKey(a[0], a[1])
			if err != nil {
				return err
			}
			if restart {
				fmt.Println(T("msg.restart"))
			} else {
				fmt.Println(T("msg.saved"))
			}
			return nil
		}}
	path := &cobra.Command{Use: "path", Short: T("cmd.config.path"), Args: cobra.NoArgs, Run: func(c *cobra.Command, a []string) { fmt.Println(filepath.Join(dir, "config.toml")) }}
	return group("config", "cmd.config", get, set, path)
}

func cmdToken() *cobra.Command {
	var scopes []string
	create := &cobra.Command{Use: "create <name>", Short: T("cmd.token.create"), Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var r struct{ Token string }
		if err := cl.do("POST", "/api/tokens", map[string]any{"name": a[0], "scopes": scopes}, &r); err != nil {
			return err
		}
		fmt.Printf("%s\n%s\n", T("msg.token"), r.Token)
		return nil
	}}
	create.Flags().StringSliceVar(&scopes, "scope", []string{"status", "diagnostics"}, T("flag.scope"))
	create.RegisterFlagCompletionFunc("scope", cobra.FixedCompletions(config.Scopes, cobra.ShellCompDirectiveNoFileComp))
	list := &cobra.Command{Use: "list", Short: T("cmd.token.list"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var l []control.Token
		if err := cl.do("GET", "/api/tokens", nil, &l); err != nil {
			return err
		}
		rows := [][]string{{T("col.name"), T("col.scopes"), T("col.created")}}
		for _, t := range l {
			rows = append(rows, []string{t.Name, strings.Join(t.Scopes, ","), t.Created.Format("2006-01-02")})
		}
		table(os.Stdout, rows)
		return nil
	}}
	return group("token", "cmd.token", create, list, &cobra.Command{Use: "revoke <name>", Short: T("cmd.token.revoke"), Args: cobra.ExactArgs(1), RunE: simple("DELETE", "/api/tokens/", "msg.removed")})
}

// ------------------------------------------------------------------ GUI, MCP

func cmdGUI() *cobra.Command {
	var only bool
	c := &cobra.Command{Use: "gui", Short: T("cmd.gui"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		u, err := loginURL()
		menu := !only && desktop() && !term.IsTerminal(int(os.Stdin.Fd())) // from the menu of a desktop: nobody sees what we print
		if menu && errors.Is(err, os.ErrPermission) {
			u, err = askRoot()
		}
		if err != nil {
			if menu {
				tell(err.Error())
			}
			return err
		}
		if only || !openBrowser(u) {
			fmt.Printf("%s\n%s\n", T("msg.open"), u)
		}
		return nil
	}}
	c.Flags().BoolVar(&only, "print", false, T("flag.browser"))
	return c
}

func loginURL() (string, error) {
	cl, err := connect(dir)
	if err != nil {
		return "", err
	}
	var r struct{ URL string }
	return r.URL, cl.do("POST", "/api/login-code", map[string]int{"uid": person()}, &r)
}

// desktop tells whether there is a screen, on systems that also work without one.
func desktop() bool {
	return runtime.GOOS == "darwin" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// askRoot gets the address of the GUI from a system service. The desktop asks for the
// password of an administrator. The browser stays the one of the user.
func askRoot() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	c := exec.Command("pkexec", exe, "gui", "--print", "--dir", dir)
	if runtime.GOOS == "darwin" {
		// Not the one in /Applications: every administrator can replace that without a password.
		c = appleScript(`do shell script (quoted form of item 1 of a) & " gui --print --dir " & (quoted form of item 2 of a) with administrator privileges`, "/Library/dwaalspoor-vpn/dwaalspoor-vpn", dir)
	}
	out, err := c.Output()
	if err != nil {
		return "", errors.New(T("msg.nogroup"))
	}
	l := strings.Fields(string(out))
	if len(l) == 0 || !strings.HasPrefix(l[len(l)-1], "http://127.") {
		return "", errors.New(T("msg.notrunning"))
	}
	return l[len(l)-1], nil
}

// appleScript runs one line of it, with the arguments as the list a. They are never part
// of the script itself.
func appleScript(line string, args ...string) *exec.Cmd {
	return exec.Command("/usr/bin/osascript", append([]string{"-e", "on run a", "-e", line, "-e", "end run"}, args...)...)
}

// tell shows a message with what the desktop has for that.
func tell(s string) {
	if runtime.GOOS == "darwin" {
		appleScript(`display alert "Dwaalspoor VPN" message (item 1 of a)`, s).Run()
		return
	}
	for _, c := range [][]string{{"zenity", "--error", "--no-markup", "--text", s}, {"kdialog", "--error", s}, {"notify-send", "Dwaalspoor VPN", s}} {
		if exec.Command(c[0], c[1:]...).Run() == nil {
			return
		}
	}
}

// person is the user behind this command, also with sudo, pkexec or doas. On Windows it is -1.
func person() int {
	if os.Geteuid() == 0 {
		for _, k := range []string{"SUDO_UID", "PKEXEC_UID"} {
			if id, err := strconv.Atoi(os.Getenv(k)); err == nil {
				return id
			}
		}
		if u, err := user.Lookup(os.Getenv("DOAS_USER")); err == nil {
			if id, err := strconv.Atoi(u.Uid); err == nil {
				return id
			}
		}
	}
	return os.Getuid()
}

// openBrowser prefers a window without address bar, so it feels like a program.
func openBrowser(u string) bool {
	var try [][]string
	switch runtime.GOOS {
	case "windows":
		pf := os.Getenv("ProgramFiles(x86)")
		try = [][]string{{filepath.Join(pf, `Microsoft\Edge\Application\msedge.exe`), "--app=" + u}, {"rundll32", "url.dll,FileProtocolHandler", u}}
	case "darwin":
		// Not as an argument: everybody on this Mac can read those, and this address has
		// the code to log in.
		c := exec.Command("/usr/bin/osascript", "-")
		c.Stdin = strings.NewReader("open location " + strconv.Quote(u))
		return c.Run() == nil
	default:
		if desktop() {
			if os.Geteuid() != 0 { // browsers refuse to run as root, and rightly so
				for _, b := range []string{"chromium", "google-chrome-stable", "google-chrome", "brave", "microsoft-edge"} {
					try = append(try, []string{b, "--app=" + u})
				}
			}
			try = append(try, []string{"xdg-open", u})
		}
		if b, _ := os.ReadFile("/proc/version"); bytes.Contains(bytes.ToLower(b), []byte("microsoft")) { // WSL
			try = append([][]string{{"wslview", u}, {"/mnt/c/Windows/System32/rundll32.exe", "url.dll,FileProtocolHandler", u}}, try...)
		}
	}
	for _, t := range try {
		if p, err := exec.LookPath(t[0]); err == nil {
			if exec.Command(p, t[1:]...).Start() == nil {
				return true
			}
		}
	}
	return false
}

// cmdMCP connects an agent that speaks stdio to the server inside the node. It
// only ever uses an agent token, never the admin token.
func cmdMCP() *cobra.Command {
	return &cobra.Command{Use: "mcp", Short: T("cmd.mcp"), Args: cobra.NoArgs, Example: "  claude mcp add dwaalspoor -- dwaalspoor-vpn mcp\n  DWAALSPOOR_TOKEN=... dwaalspoor-vpn mcp", RunE: func(c *cobra.Command, a []string) error {
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		tok := os.Getenv("DWAALSPOOR_TOKEN")
		if tok == "" {
			if tok, err = readToken(dir, control.AgentFile); err != nil {
				return errors.New(T("msg.notrunning"))
			}
		}
		return bridge(os.Stdin, os.Stdout, "http://"+cfg.Control.Listen+"/mcp", tok)
	}}
}

func bridge(in io.Reader, out io.Writer, u, tok string) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	hc := trusted(tok)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var m struct {
			ID json.RawMessage `json:"id"`
		}
		json.Unmarshal(line, &m)
		fail := func(msg string) {
			if len(m.ID) > 0 {
				b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32000, "message": msg}})
				fmt.Fprintf(out, "%s\n", b)
			}
		}
		req, err := http.NewRequest("POST", u, bytes.NewReader(line))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		r, err := hc.Do(req)
		if i := (impostor{}); errors.As(err, &i) {
			fail(i.Error())
			continue
		} else if err != nil {
			fail(T("msg.notrunning"))
			continue
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if b = bytes.TrimSpace(b); json.Valid(b) && len(b) > 0 {
			fmt.Fprintf(out, "%s\n", b)
		} else if r.StatusCode >= 300 {
			fail(r.Status)
		}
	}
	return sc.Err()
}
