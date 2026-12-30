package cli

import (
	"fmt"

	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/daemon"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/store"
	"github.com/spf13/cobra"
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
		_, _ = fmt.Fprintf(a.stdout, "%s\t%s\tfp=%s\tepoch=%d\n",
			p.PeerID, p.Name, identity.ShortFingerprint(p.X25519Pub), p.Epoch)
	}
	return nil
}

func loadPeers(home string) ([]store.Peer, error) {
	if peers, err := control.NewClient(home, 0).ListPeers(); err == nil {
		return peers, nil
	}
	ps, err := store.OpenPeerStore(home)
	if err != nil {
		return nil, err
	}
	return ps.List(), nil
}

func revokePeer(home, target string) (store.Peer, error) {
	ctrl := control.NewClient(home, 0)
	if _, err := ctrl.Status(); err == nil {
		return ctrl.RevokePeer(target)
	}
	lock, err := daemon.AcquireStateLock(home)
	if err != nil {
		return store.Peer{}, err
	}
	defer lock.Close()
	ps, err := store.OpenPeerStore(home)
	if err != nil {
		return store.Peer{}, err
	}
	return ps.Revoke(target)
}
