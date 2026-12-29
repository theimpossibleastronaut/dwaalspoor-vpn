package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/spf13/cobra"

	"dwaalspoor-vpn/internal/config"
)

func cmdInstall() *cobra.Command {
	var o installing
	c := &cobra.Command{Use: "install", Short: T("cmd.install"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
		if err := safeToRun(exe); err != nil {
			return err
		}
		if err := secureDir(dir, o.user); err != nil {
			return err
		}
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		if _, err := os.Stat(cfg.Path()); err != nil {
			if err := cfg.Save(); err != nil {
				return err
			}
		}
		start, err := install(exe, dir, o.manual)
		if err != nil {
			return err
		}
		fmt.Println(T("msg.installed", start))
		return nil
	}}
	if runtime.GOOS == "windows" {
		c.Flags().StringVar(&o.user, "user", "", T("flag.user"))
		c.Flags().BoolVar(&o.manual, "manual", false, T("flag.manual"))
	}
	return c
}

type installing struct {
	user   string // somebody without administrator rights who may use the node, as a SID
	manual bool   // do not start together with the computer
}

func cmdUninstall() *cobra.Command {
	return &cobra.Command{Use: "uninstall", Short: T("cmd.uninstall"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
		if err := uninstall(); err != nil {
			return err
		}
		fmt.Println(T("msg.uninstalled", dir))
		return nil
	}}
}
