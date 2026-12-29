package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"dwaalspoor-vpn/internal/config"
)

func cmdInstall() *cobra.Command {
	return &cobra.Command{Use: "install", Short: T("cmd.install"), Args: cobra.NoArgs, RunE: func(c *cobra.Command, a []string) error {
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
		if err := secureDir(dir); err != nil {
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
		start, err := install(exe, dir)
		if err != nil {
			return err
		}
		fmt.Println(T("msg.installed", start))
		return nil
	}}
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
