package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/daemon"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/service"
	"github.com/spf13/cobra"
)

func newDaemonCmd(a *app) *cobra.Command {
	var (
		listenAddr string
		name       string
		noMDNS     bool
	)

	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the lanx daemon in the foreground or inspect its status",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if listenAddr != "" && !service.ValidListen(listenAddr) {
				return a.emitError("daemon", &protocol.ErrorDetail{
					Code:    protocol.ErrInvalidArgs,
					Message: fmt.Sprintf("invalid --listen address %q (expected host:port or none)", listenAddr),
				})
			}
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("daemon", err)
			}
			logger := slog.New(slog.NewTextHandler(a.stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
			d, err := daemon.New(daemon.Config{
				Home:       home,
				ListenAddr: listenAddr,
				Name:       name,
				EnableMDNS: !noMDNS,
				Logger:     logger,
			})
			if err != nil {
				return a.emitError("daemon", err)
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			err = d.Run(ctx, func(addrs []string) {
				if a.jsonOut {
					_ = a.emitSuccess("daemon", "", "lan", d.Status())
				} else if len(addrs) == 0 {
					_, _ = fmt.Fprintf(a.stdout, "lanx daemon running in control-only mode (device_id=%s)\n", d.Identity().DeviceID)
				} else {
					_, _ = fmt.Fprintf(a.stdout, "lanx daemon listening on %s (device_id=%s)\n", strings.Join(addrs, ", "), d.Identity().DeviceID)
				}
			})
			if err != nil {
				return a.emitError("daemon", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&listenAddr, "listen", "", "LAN listen address (default :54117, or 'none' for control + forwards only)")
	cmd.Flags().StringVar(&name, "name", "", "display name advertised for this machine (default hostname)")
	cmd.Flags().BoolVar(&noMDNS, "no-mdns", false, "disable mDNS LAN advertisement")

	cmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Query local daemon runtime status",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("daemon", err)
			}
			st, err := control.NewClient(home, 0).Status()
			if err != nil {
				lock, perr := probeDaemonOffline(home, err)
				if perr != nil {
					return a.emitError("daemon", perr)
				}
				lock.Close()
				if a.jsonOut {
					return a.emitSuccess("daemon", "", "", control.Status{Running: false})
				}
				_, _ = fmt.Fprintln(a.stdout, "Daemon status: stopped")
				return &exitError{code: 1, printed: true}
			}
			if a.jsonOut {
				return a.emitSuccess("daemon", "", "lan", st)
			}
			addrs := strings.Join(st.ListenAddrs, ", ")
			if addrs == "" {
				addrs = "(control-only)"
			}
			_, _ = fmt.Fprintf(a.stdout, "Daemon status: running (PID %d)\nDevice ID:     %s\nFingerprint:   %s\nName:          %s\nListening:     %s\n",
				st.PID, st.DeviceID, st.Fingerprint, st.Name, addrs)
			if st.MDNSError != "" {
				_, _ = fmt.Fprintf(a.stdout, "mDNS:          inactive (%s)\n", st.MDNSError)
			} else if st.MDNSActive {
				_, _ = fmt.Fprintln(a.stdout, "mDNS:          active")
			}
			if len(st.TempGrants) > 0 {
				parts := make([]string, 0, len(st.TempGrants))
				for _, g := range st.TempGrants {
					parts = append(parts, fmt.Sprintf("%s (%s left)", g.Name, formatRemainingSeconds(g.RemainingSeconds)))
				}
				_, _ = fmt.Fprintf(a.stdout, "Temp access:   %s\n", strings.Join(parts, ", "))
			}
			return nil
		},
	})

	return cmd
}
