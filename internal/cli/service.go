package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/service"
	"github.com/spf13/cobra"
)

func newServiceCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "service",
		Short: "Manage OS autostart service (launchd on macOS, systemd --user on Linux)",
	}

	var listen string
	installCmd := &cobra.Command{
		Use:   "install",
		Short: "Register and start OS autostart for the current lanx executable",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if listen != "" && !service.ValidListen(listen) {
				return a.emitError("service", &protocol.ErrorDetail{
					Code:    protocol.ErrInvalidArgs,
					Message: fmt.Sprintf("invalid --listen %q (expected host:port or none)", listen),
				})
			}
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("service", err)
			}
			if _, _, err := identity.LoadOrCreate(home); err != nil {
				return a.emitError("service", err)
			}
			exe, err := os.Executable()
			if err != nil {
				return a.emitError("service", err)
			}
			if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
				exe = resolved
			}
			if err := service.Install(home, exe, listen); err != nil {
				return a.emitError("service", err)
			}
			reg, _ := service.Inspect(home)
			if a.jsonOut {
				return a.emitSuccess("service", "", "", reg)
			}
			_, _ = fmt.Fprintf(a.stdout, "Installed and started %s service at %s\n", reg.Mechanism, reg.Location)
			return nil
		},
	}
	installCmd.Flags().StringVar(&listen, "listen", "", "custom daemon listen address (host:port or 'none'; preserved across reinstalls)")

	uninstallCmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Disable and remove the OS autostart registration (keeps the lanx binary)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("service", err)
			}
			if err := service.Uninstall(home); err != nil {
				return a.emitError("service", err)
			}
			if a.jsonOut {
				return a.emitSuccess("service", "", "", map[string]any{"removed": true})
			}
			_, _ = fmt.Fprintln(a.stdout, "Uninstalled lanx service.")
			return nil
		},
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Inspect OS autostart registration status",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("service", err)
			}
			reg, err := service.Inspect(home)
			if err != nil {
				return a.emitError("service", err)
			}
			if a.jsonOut {
				return a.emitSuccess("service", "", "", reg)
			}
			_, _ = fmt.Fprintf(a.stdout, "Mechanism: %s\nInstalled: %t\nRunning:   %t\nLocation:  %s\n",
				reg.Mechanism, reg.Present, reg.Running, reg.Location)
			return nil
		},
	}

	cmd.AddCommand(installCmd, uninstallCmd, statusCmd)
	return cmd
}
