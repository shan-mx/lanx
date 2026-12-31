package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/daemon"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
	"github.com/spf13/cobra"
)

const (
	defaultTempAccessDuration = 30 * time.Minute
	peerMutationTimeout       = 10 * time.Second
)

func newPeersCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "peers",
		Short: "Manage trusted controllers authorized to access this machine",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runPeersList(a)
		},
	}

	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List authorized controller peers",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runPeersList(a)
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "mode <peer-id-or-name> <always|temporary>",
		Short: "Set peer access mode (always or temporary)",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			mode, err := store.ParseAccessMode(args[1])
			if err != nil {
				return a.emitError("peers", err)
			}
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("peers", err)
			}
			updated, err := setPeerMode(home, args[0], mode)
			if err != nil {
				return a.emitError("peers", err)
			}
			if a.jsonOut {
				return a.emitSuccess("peers", "", "", updated)
			}
			if updated.AccessMode == store.AccessAlways {
				_, _ = fmt.Fprintf(a.stdout, "Set peer %s (%s) access mode to always\n", updated.PeerID, updated.Name)
			} else if updated.AccessState == store.AccessStateGranted {
				_, _ = fmt.Fprintf(a.stdout, "Peer %s (%s) access mode is temporary (granted, %s left)\n",
					updated.PeerID, updated.Name, formatRemainingSeconds(updated.GrantRemainingSeconds))
			} else {
				_, _ = fmt.Fprintf(a.stdout, "Set peer %s (%s) access mode to temporary (locked)\n", updated.PeerID, updated.Name)
			}
			return nil
		},
	})

	var allowFor time.Duration
	allowCmd := &cobra.Command{
		Use:   "allow <peer-id-or-name>",
		Short: "Grant a temporary access window to a temporary-mode peer",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			dur := allowFor.Truncate(time.Millisecond)
			if dur < time.Second {
				return a.emitError("peers", &protocol.ErrorDetail{
					Code:    protocol.ErrInvalidArgs,
					Message: "--for must be at least 1s",
				})
			}
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("peers", err)
			}
			ctrl := control.NewClient(home, peerMutationTimeout)
			granted, err := ctrl.AllowPeer(args[0], dur)
			if err != nil {
				var det *protocol.ErrorDetail
				if !errors.As(err, &det) {
					if lock, perr := probeDaemonOffline(home, err); perr == nil {
						lock.Close()
						return a.emitError("peers", daemonNotRunningErr())
					} else {
						return a.emitError("peers", perr)
					}
				}
				return a.emitError("peers", err)
			}
			if a.jsonOut {
				return a.emitSuccess("peers", "", "", granted)
			}
			expStr := ""
			if granted.GrantExpiresAt != nil {
				expStr = granted.GrantExpiresAt.Local().Format(time.RFC3339)
			}
			_, _ = fmt.Fprintf(a.stdout, "Granted temporary access to %s (%s) for %s (expires %s)\n",
				granted.PeerID, granted.Name, dur.String(), expStr)
			return nil
		},
	}
	allowCmd.Flags().DurationVar(&allowFor, "for", defaultTempAccessDuration, "temporary access window duration")
	cmd.AddCommand(allowCmd)

	cmd.AddCommand(&cobra.Command{
		Use:   "lock <peer-id-or-name>",
		Short: "Immediately close a peer's temporary access window and terminate active sessions",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("peers", err)
			}
			ctrl := control.NewClient(home, peerMutationTimeout)
			locked, err := ctrl.LockPeer(args[0])
			if err != nil {
				var det *protocol.ErrorDetail
				if !errors.As(err, &det) {
					if lock, perr := probeDaemonOffline(home, err); perr == nil {
						lock.Close()
						return a.emitError("peers", daemonNotRunningErr())
					} else {
						return a.emitError("peers", perr)
					}
				}
				return a.emitError("peers", err)
			}
			if a.jsonOut {
				return a.emitSuccess("peers", "", "", locked)
			}
			_, _ = fmt.Fprintf(a.stdout, "Locked temporary access for %s (%s)\n", locked.PeerID, locked.Name)
			return nil
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "revoke <peer-id-or-name>",
		Short: "Revoke a controller peer and immediately terminate its active sessions and jobs",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("peers", err)
			}
			removed, err := revokePeer(home, args[0])
			if err != nil {
				return a.emitError("peers", err)
			}
			if a.jsonOut {
				return a.emitSuccess("peers", "", "", removed)
			}
			_, _ = fmt.Fprintf(a.stdout, "Revoked peer %s (%s)\n", removed.PeerID, removed.Name)
			return nil
		},
	})

	return cmd
}

func runPeersList(a *app) error {
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("peers", err)
	}
	peers, err := loadPeers(home)
	if err != nil {
		return a.emitError("peers", err)
	}
	if a.jsonOut {
		return a.emitSuccess("peers", "", "", peers)
	}
	if len(peers) == 0 {
		_, _ = fmt.Fprintln(a.stdout, "No authorized controller peers.")
		return nil
	}
	for _, p := range peers {
		_, _ = fmt.Fprintf(a.stdout, "%s\t%s\tfp=%s\tepoch=%d\taccess=%s\n",
			p.PeerID, p.Name, identity.ShortFingerprint(p.X25519Pub), p.Epoch, formatPeerAccess(p))
	}
	return nil
}

// probeDaemonOffline attempts to acquire the exclusive daemon state lock after a control-socket
// failure. On success the caller owns the lock (confirming the daemon is stopped) and must Close it.
// If another daemon holds the lock, it returns CONNECTION_LOST rather than falsely reporting offline.
func probeDaemonOffline(home string, ctrlErr error) (*daemon.StateLock, error) {
	lock, lerr := daemon.AcquireStateLock(home)
	if lerr == nil {
		return lock, nil
	}
	if errors.Is(lerr, daemon.ErrDaemonRunning) {
		return nil, &protocol.ErrorDetail{
			Code:    protocol.ErrConnectionLost,
			Message: fmt.Sprintf("local lanx daemon is running but control socket is unreachable (%v)", ctrlErr),
			Next:    "retry shortly or restart the local daemon if its control socket was removed.",
		}
	}
	return nil, lerr
}

func loadPeers(home string) ([]store.PeerView, error) {
	peers, ctrlErr := control.NewClient(home, 0).ListPeers()
	if ctrlErr == nil {
		return peers, nil
	}
	// Hold the state lock across the disk read so a daemon cannot start concurrently
	// and hold live in-memory grants that disk state would report as locked.
	lock, perr := probeDaemonOffline(home, ctrlErr)
	if perr != nil {
		return nil, perr
	}
	defer lock.Close()

	ps, err := store.OpenPeerStore(home)
	if err != nil {
		return nil, err
	}
	return ps.ListViews(), nil
}

func setPeerMode(home, target string, mode store.AccessMode) (store.PeerView, error) {
	ctrl := control.NewClient(home, peerMutationTimeout)
	updated, ctrlErr := ctrl.SetPeerMode(target, mode)
	if ctrlErr == nil {
		return updated, nil
	}
	var det *protocol.ErrorDetail
	if errors.As(ctrlErr, &det) {
		return store.PeerView{}, ctrlErr
	}
	lock, perr := probeDaemonOffline(home, ctrlErr)
	if perr != nil {
		return store.PeerView{}, perr
	}
	defer lock.Close()
	ps, err := store.OpenPeerStore(home)
	if err != nil {
		return store.PeerView{}, err
	}
	updated, _, err = ps.SetMode(target, mode)
	return updated, err
}

func revokePeer(home, target string) (store.Peer, error) {
	ctrl := control.NewClient(home, peerMutationTimeout)
	removed, ctrlErr := ctrl.RevokePeer(target)
	if ctrlErr == nil {
		return removed, nil
	}
	var det *protocol.ErrorDetail
	if errors.As(ctrlErr, &det) {
		return store.Peer{}, ctrlErr
	}
	lock, perr := probeDaemonOffline(home, ctrlErr)
	if perr != nil {
		return store.Peer{}, perr
	}
	defer lock.Close()
	ps, err := store.OpenPeerStore(home)
	if err != nil {
		return store.Peer{}, err
	}
	return ps.Revoke(target)
}

func daemonNotRunningErr() error {
	return &protocol.ErrorDetail{
		Code:           protocol.ErrOffline,
		ExecutionState: protocol.StateNotStarted,
		Message:        "local lanx daemon is not running",
		Next:           "start the daemon ('lanx daemon') or install service ('lanx service install') first.",
	}
}

func formatPeerAccess(p store.PeerView) string {
	switch p.AccessState {
	case store.AccessStateAlways:
		return "always"
	case store.AccessStateGranted:
		return fmt.Sprintf("temporary(granted, %s left)", formatRemainingSeconds(p.GrantRemainingSeconds))
	case store.AccessStateLocked:
		return "temporary(locked)"
	default:
		return "unknown"
	}
}

func formatRemainingSeconds(sec int64) string {
	if sec < 1 {
		sec = 1
	}
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		m, s := sec/60, sec%60
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h, m := sec/3600, (sec%3600)/60
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}
