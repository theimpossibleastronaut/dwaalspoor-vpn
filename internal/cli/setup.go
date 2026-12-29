package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/i18n"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/node"
)

// wizard asks a few questions with a sensible answer already filled in. It only
// uses lines of text, so it works in every terminal, over SSH, and in a pipe.
type wizard struct {
	in  *bufio.Reader
	out io.Writer
}

// ask repeats a question until check likes the answer. Enter gives the default.
func (w *wizard) ask(question, help, def string, check func(string) error) (string, error) {
	fmt.Fprintf(w.out, "\n%s\n", question)
	if help != "" {
		fmt.Fprintln(w.out, "  "+help)
	}
	for {
		if def != "" {
			fmt.Fprintf(w.out, "[%s] > ", def)
		} else {
			fmt.Fprint(w.out, "> ")
		}
		s, err := w.in.ReadString('\n')
		if s = strings.TrimSpace(s); err != nil && s == "" {
			return "", errors.New(T("setup.stopped"))
		}
		if s == "" {
			s = def
		}
		if err := check(s); err != nil {
			fmt.Fprintln(w.out, "  ! "+i18n.Error(i18n.Current(), err.Error()))
			continue
		}
		return s, nil
	}
}

func (w *wizard) yes(question, help string, def bool) (v bool, err error) {
	hint := map[bool]string{true: T("setup.yes"), false: T("setup.no")}
	_, err = w.ask(question, help, hint[def], func(s string) error {
		for _, b := range []bool{true, false} {
			if s = strings.ToLower(s); s != "" && strings.HasPrefix(hint[b], s) || b && s == "y" {
				v = b
				return nil
			}
		}
		return errors.New(hint[true] + " / " + hint[false])
	})
	return
}

func cmdSetup() *cobra.Command {
	return &cobra.Command{Use: "setup", Short: T("cmd.setup"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		if _, err := os.Stat(cfg.Path()); err == nil {
			fmt.Println(T("setup.again", cfg.Path()))
		}
		if err := (&wizard{bufio.NewReader(c.InOrStdin()), c.OutOrStdout()}).run(c.Context(), cfg); err != nil {
			return err
		}
		if err := secureDir(dir); err != nil {
			return err
		}
		if err := cfg.Save(); err != nil {
			return err
		}
		fmt.Println("\n" + T("msg.created", cfg.Path()))
		fmt.Println(T("setup.next"))
		for _, s := range []string{"install", "run", "status", "gui"} {
			fmt.Printf("  dwaalspoor-vpn %-8s %s\n", s, T("cmd."+s))
		}
		return nil
	}}
}

func (w *wizard) run(ctx context.Context, cfg *config.Config) error {
	fmt.Fprintln(w.out, T("setup.intro"))

	// 1. How to find the network.
	def := cfg.Network.Reseed
	if len(cfg.Network.Seeds) > 0 {
		def = strings.Join(cfg.Network.Seeds, " ")
	} else if def == "" {
		def = config.DefaultReseed
	}
	failed := ""
	s, err := w.ask(T("setup.reseed"), T("setup.reseed.d"), def, func(s string) error {
		if strings.Contains(s, "#") {
			return (&node.Reseed{Format: 1, Network: "x", Seeds: strings.Fields(s)}).Valid()
		}
		h, err := node.CleanReseed(s)
		if err != nil || h == failed { // the second time we believe it
			return err
		}
		fmt.Fprintln(w.out, "  "+T("setup.fetch", h))
		r, err := node.FetchReseed(ctx, h, cfg.Family(), nil)
		if err != nil {
			failed = h
			fmt.Fprintln(w.out, "  "+T("setup.anyway"))
			return errors.New(rootCause(err))
		}
		cfg.Network.ID, cfg.Network.PowBits = r.Network, r.PowBits
		fmt.Fprintln(w.out, "  "+T("setup.found", r.Network, len(r.Seeds)))
		return nil
	})
	if err != nil {
		return err
	}
	if strings.Contains(s, "#") {
		cfg.Network.Seeds, cfg.Network.Reseed = strings.Fields(s), ""
	} else {
		cfg.Network.Reseed, _ = node.CleanReseed(s)
		cfg.Network.Seeds = []string{}
	}

	// 2. A name.
	name, err := w.ask(T("setup.name"), T("setup.name.d"), cfg.Node.Hostname, func(s string) error {
		if s == "" || s == "-" {
			return nil
		}
		_, err := ident.CleanName(s)
		return err
	})
	if err != nil {
		return err
	}
	if cfg.Node.Hostname = ""; name != "" && name != "-" {
		cfg.Node.Hostname, _ = ident.CleanName(name)
	}

	// 3. What to give.
	if cfg.Participate.Enabled, err = w.yes(T("setup.relay"), T("setup.relay.d"), cfg.Participate.Enabled); err != nil {
		return err
	}
	if cfg.Participate.Enabled {
		s, err := w.ask(T("setup.mbit"), "", strconv.FormatFloat(cfg.Participate.Bandwidth, 'f', -1, 64), func(s string) error {
			if v, err := strconv.ParseFloat(strings.Replace(s, ",", ".", 1), 64); err != nil || v <= 0 {
				return errors.New(T("setup.number"))
			}
			return nil
		})
		if err != nil {
			return err
		}
		cfg.Participate.Bandwidth, _ = strconv.ParseFloat(strings.Replace(s, ",", ".", 1), 64)
	}

	// 4. How others reach us.
	if cfg.Listen.Family, err = w.ask(T("setup.family"), T("setup.family.d"), cfg.Listen.Family, func(s string) error {
		for _, f := range config.Families {
			if s == f {
				return nil
			}
		}
		return errors.New(strings.Join(config.Families, " / "))
	}); err != nil {
		return err
	}
	if cfg.Listen.Family != "ipv6" {
		if cfg.Listen.UPnP, err = w.yes(T("setup.upnp"), T("setup.upnp.d"), cfg.Listen.UPnP); err != nil {
			return err
		}
	}
	return cfg.Validate()
}

// rootCause drops the technical tail of a joined error.
func rootCause(err error) string {
	for _, e := range []error{node.ErrReseedDown, node.ErrReseedFile, node.ErrReseedHost, node.ErrReseedOther} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return err.Error()
}

// cmdReseed is for whoever runs a network: make and check the file that
// newcomers read.
func cmdReseed() *cobra.Command {
	c := &cobra.Command{Use: "reseed", Short: T("cmd.reseed")}
	var out string
	mk := &cobra.Command{Use: "make <host:port#hash>...", Short: T("cmd.reseed.make"), Args: cobra.MinimumNArgs(1),
		Example: "  dwaalspoor-vpn reseed make --out /srv/www" + node.ReseedPath + " '[2001:db8::1]:4567#<hash>'",
		RunE: func(c *cobra.Command, a []string) error {
			cfg, err := config.Load(dir)
			if err != nil {
				return err
			}
			r := &node.Reseed{Format: 1, Network: cfg.Network.ID, PowBits: cfg.Network.PowBits, Seeds: a}
			if err := r.Valid(); err != nil {
				return err
			}
			b, _ := json.MarshalIndent(r, "", "  ")
			b = append(b, '\n')
			if out == "" {
				_, err := os.Stdout.Write(b)
				return err
			}
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(out+".tmp", b, 0o644); err != nil {
				return err
			}
			return os.Rename(out+".tmp", out) // a visitor never sees half a file
		}}
	mk.Flags().StringVarP(&out, "out", "o", "", T("flag.out"))
	ck := &cobra.Command{Use: "check [host]", Short: T("cmd.reseed.check"), Args: cobra.MaximumNArgs(1), RunE: func(c *cobra.Command, a []string) error {
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		host := cfg.Network.Reseed
		if len(a) > 0 {
			host = a[0]
		}
		ctx, cancel := context.WithTimeout(c.Context(), 30*time.Second)
		defer cancel()
		r, err := node.FetchReseed(ctx, host, cfg.Family(), nil)
		if err != nil {
			return fmt.Errorf("%s\n  (%w)", i18n.Error(i18n.Current(), rootCause(err)), err)
		}
		if asJSON {
			return emit(r)
		}
		fmt.Println(T("setup.found", r.Network, len(r.Seeds)))
		for _, s := range r.Seeds {
			fmt.Println("  " + s)
		}
		return nil
	}}
	ad := &cobra.Command{Use: "address <network>", Short: T("cmd.reseed.address"), Args: cobra.ExactArgs(1), Example: "  dwaalspoor-vpn reseed address 2001:db8:1:2::/64", RunE: func(c *cobra.Command, a []string) error {
		p, err := netip.ParsePrefix(a[0])
		if err != nil || !p.Addr().Is6() || p.Bits() > 112 {
			return errors.New(T("setup.net6"))
		}
		b, r := p.Masked().Addr().As16(), cryptox.Random(16)
		for i := range b { // keep the bits of the network, choose the others
			keep := byte(0xff) << (8 - min(max(p.Bits()-8*i, 0), 8))
			b[i] |= r[i] &^ keep
		}
		fmt.Println(netip.AddrFrom16(b))
		return nil
	}}
	c.AddCommand(mk, ck, ad)
	return c
}
