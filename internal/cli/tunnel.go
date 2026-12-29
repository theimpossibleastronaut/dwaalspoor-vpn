package cli

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/node"
)

// What goes through the tunnel, and for whom.

func cmdMode() *cobra.Command {
	var exit string
	c := &cobra.Command{Use: "mode [split|full]", Short: T("cmd.mode"), Args: cobra.MatchAll(cobra.MaximumNArgs(1), cobra.OnlyValidArgs), ValidArgs: []string{"split", "full"},
		Example: "  dwaalspoor-vpn mode\n  dwaalspoor-vpn mode full\n  dwaalspoor-vpn mode full --exit vps.dwaalspoor\n  dwaalspoor-vpn mode split",
		RunE: func(c *cobra.Command, a []string) error {
			cl, err := connect(dir)
			if err != nil {
				return err
			}
			if len(a) > 0 || exit != "" {
				mode := ""
				if len(a) > 0 {
					mode = a[0]
				}
				var r struct{ Restart bool }
				if err := cl.do("POST", "/api/mode", map[string]string{"mode": mode, "exit": exit}, &r); err != nil {
					return err
				}
				if r.Restart {
					fmt.Println(T("msg.restarting"))
				} else {
					fmt.Println(T("msg.saved"))
				}
				return nil
			}
			var s node.Status
			var l []node.Exit
			if err := errors.Join(cl.do("GET", "/api/status", nil, &s), cl.do("GET", "/api/exits", nil, &l)); err != nil {
				return err
			}
			if asJSON {
				return emit(map[string]any{"mode": s.Mode, "exit": s.Exit, "own_exit": s.OwnExit, "kill_switch": s.Guarded, "exits": l})
			}
			guard := T("vpn.guard.off")
			if s.Guarded {
				guard = T("vpn.guard.on")
			}
			use := s.Exit
			if use == "" {
				use = "-"
			}
			table(os.Stdout, [][]string{{T("st.mode"), T("st.mode." + s.Mode)}, {T("vpn.exit"), use}, {T("vpn.guard"), guard}, {T("vpn.exits"), strconv.Itoa(len(l))}})
			if s.FullProblem != "" {
				fmt.Println("\n" + T("vpn.no."+s.FullProblem))
			}
			for _, e := range l {
				mark := " "
				if e.Current {
					mark = "*"
				}
				fmt.Printf("%s %s  %3.0f  %s\n", mark, e.Hash, e.Score, e.Network)
			}
			return nil
		}}
	c.Flags().StringVar(&exit, "exit", "", T("flag.exit"))
	return c
}

func cmdLeak() *cobra.Command {
	return &cobra.Command{Use: "leaktest", Short: T("cmd.leaktest"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var r node.Leak
		if err := cl.do("POST", "/api/leaktest", nil, &r); err != nil {
			return err
		}
		if asJSON {
			if err := emit(r); err != nil {
				return err
			}
		} else {
			side := func(s node.LeakSide) string {
				t := T("leak.s." + s.State)
				if s.Seen != "" {
					t = s.Seen + "  (" + t + ")"
				}
				return t
			}
			guard := T("vpn.guard.off")
			if r.Guarded {
				guard = T("vpn.guard.on")
			}
			fmt.Println(T("leak.v." + r.Verdict))
			fmt.Println()
			rows := [][]string{{T("leak.sees", "IPv4"), side(r.IPv4)}, {T("leak.sees", "IPv6"), side(r.IPv6)}}
			if r.Mode == "full" {
				rows = append(rows, []string{"DNS", T("leak.dns." + r.DNS)}, []string{T("vpn.guard"), guard})
			}
			table(os.Stdout, rows)
		}
		if r.Verdict == "leak" { // for scripts
			return errors.New(T("leak.v.leak"))
		}
		return nil
	}}
}

// change edits a list in the settings and tells what to do next.
func change(key string, f func([]string) ([]string, error)) (restart bool, err error) {
	cfg, err := config.Load(dir)
	if err != nil {
		return false, err
	}
	v, err := cfg.Get(key)
	if err != nil {
		return false, err
	}
	old := v.([]string)
	l, err := f(slices.Clone(old))
	if err != nil || slices.Equal(l, old) {
		return false, err
	}
	return setKey(key, strings.Join(l, ","))
}

func with(x ...string) func([]string) ([]string, error) {
	return func(l []string) ([]string, error) {
		for _, y := range x {
			if !slices.Contains(l, y) {
				l = append(l, y)
			}
		}
		return l, nil
	}
}

func saved(restart bool) {
	if restart {
		fmt.Println(T("lan.restart"))
	} else {
		fmt.Println(T("msg.saved"))
	}
}

func cmdLAN() *cobra.Command {
	var allow []string
	var as string
	share := &cobra.Command{Use: "share <network>", Short: T("cmd.lan.share"), Args: cobra.ExactArgs(1), Example: "  dwaalspoor-vpn lan share 192.168.1.0/24 --allow laptop.dwaalspoor",
		RunE: func(c *cobra.Command, a []string) error {
			p, err := config.LocalNet(a[0])
			if err != nil {
				return err
			}
			cfg, err := config.Load(dir)
			if err != nil {
				return err
			}
			if len(allow)+len(cfg.LAN.Allow) == 0 {
				return errors.New(T("lan.needallow"))
			}
			r1, err := change("lan.allow", with(allow...))
			if err != nil {
				return err
			}
			r2, err := change("lan.share", with(p.String()))
			if err == nil {
				saved(r1 || r2)
			}
			return err
		}}
	share.Flags().StringSliceVar(&allow, "allow", nil, T("flag.lanallow"))
	reach := &cobra.Command{Use: "reach <node> <network>", Short: T("cmd.lan.reach"), Args: cobra.ExactArgs(2), Example: "  dwaalspoor-vpn lan reach home.dwaalspoor 192.168.1.0/24\n  dwaalspoor-vpn lan reach home.dwaalspoor 192.168.1.0/24 --as 10.44.1.0/24",
		RunE: func(c *cobra.Command, a []string) error {
			x := strings.TrimSpace(a[0] + " " + a[1] + " " + as)
			n, err := config.ParseReach(x)
			if err != nil {
				return err
			}
			r, err := change("lan.reach", func(l []string) ([]string, error) {
				l = slices.DeleteFunc(l, func(s string) bool { o, err := config.ParseReach(s); return err == nil && o.As == n.As })
				return append(l, x), nil
			})
			if err == nil {
				saved(r)
			}
			return err
		}}
	reach.Flags().StringVar(&as, "as", "", T("flag.as"))
	list := &cobra.Command{Use: "list", Short: T("cmd.lan.list"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		if asJSON {
			return emit(cfg.LAN)
		}
		for _, x := range cfg.LAN.Share {
			fmt.Println(T("lan.shares", x, strings.Join(cfg.LAN.Allow, ", ")))
		}
		for _, x := range cfg.LAN.Reach {
			if r, err := config.ParseReach(x); err == nil && r.As != r.Net {
				fmt.Println(T("lan.reachesas", r.Net, r.Via, r.As))
			} else if err == nil {
				fmt.Println(T("lan.reaches", r.Net, r.Via))
			}
		}
		if len(cfg.LAN.Share)+len(cfg.LAN.Reach) == 0 {
			fmt.Println(T("ui.empty"))
		}
		return nil
	}}
	remove := &cobra.Command{Use: "remove <network>", Short: T("cmd.lan.remove"), Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, a []string) error {
		p, err := config.LocalNet(a[0])
		if err != nil {
			return err
		}
		n := 0
		drop := func(f func(string) bool) func([]string) ([]string, error) {
			return func(l []string) ([]string, error) {
				k := slices.DeleteFunc(slices.Clone(l), f)
				n += len(l) - len(k)
				return k, nil
			}
		}
		r1, err := change("lan.share", drop(func(s string) bool { x, err := config.LocalNet(s); return err == nil && x == p }))
		if err != nil {
			return err
		}
		r2, err := change("lan.reach", drop(func(s string) bool { x, err := config.ParseReach(s); return err == nil && (x.Net == p || x.As == p) }))
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New(T("lan.unknown", p))
		}
		saved(r1 || r2)
		return nil
	}}
	return group("lan", "cmd.lan", share, reach, list, remove)
}

func cmdGateway() *cobra.Command {
	return &cobra.Command{Use: "gateway [on|off]", Short: T("cmd.gateway"), Args: cobra.MatchAll(cobra.MaximumNArgs(1), cobra.OnlyValidArgs), ValidArgs: []string{"on", "off"}, RunE: func(c *cobra.Command, a []string) error {
		if len(a) == 1 {
			r, err := setKey("gateway.enabled", strconv.FormatBool(a[0] == "on"))
			if err == nil {
				saved(r)
			}
			return err
		}
		cl, err := connect(dir)
		if err != nil {
			return err
		}
		var g node.GatewayInfo
		if err := cl.do("GET", "/api/gateway", nil, &g); err != nil {
			return err
		}
		if asJSON {
			return emit(g)
		}
		switch {
		case !g.Possible:
			return errors.New(T("gw.linux"))
		case !g.On:
			fmt.Println(T("gw.off"))
			return nil
		}
		fmt.Println(T("gw.on", g.Devices))
		for _, n := range g.Networks {
			fmt.Printf("\n%s (%s)\n", n.Network, n.Interface)
			table(os.Stdout, [][]string{{"  " + T("gw.router"), n.Address}, {"  DNS", g.DNS}, {"  " + T("gw.mask"), n.Mask}})
			if n.IPv6 {
				fmt.Println("  ! " + T("gw.ipv6"))
			}
		}
		if !g.Full {
			fmt.Println("\n! " + T("gw.split"))
		}
		if g.Devices == 0 {
			fmt.Println("\n" + T("gw.none") + "\n  " + g.Forward)
		}
		return nil
	}}
}
