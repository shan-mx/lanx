package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/shan-mx/lanx/internal/client"
	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
	"github.com/shan-mx/lanx/internal/transport"
	"github.com/spf13/cobra"
)

func newPairCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Establish Noise E2EE trust between a target host and a controller",
	}

	// Target side: lanx pair invite
	var (
		ttl         time.Duration
		autoApprove bool
		temporary   bool
	)
	inviteCmd := &cobra.Command{
		Use:   "invite",
		Short: "Open a single-use pairing window on this target host and print an invite token",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runPairInvite(a, ttl, autoApprove, temporary)
		},
	}
	inviteCmd.Flags().DurationVar(&ttl, "ttl", 5*time.Minute, "pairing window lifetime")
	inviteCmd.Flags().BoolVar(&autoApprove, "auto-approve", false, "accept the matching invite holder without interactive SAS confirmation")
	inviteCmd.Flags().BoolVar(&temporary, "temporary", false, "require explicit temporary access grants after pairing (locked by default)")

	// Controller side: lanx pair join
	var (
		readStdin bool
		slug      string
		ctrlName  string
	)
	joinCmd := &cobra.Command{
		Use:   "join [invite-token]",
		Short: "Connect to a target host using its invite token (prefer --stdin to keep tokens out of shell history)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var token string
			if readStdin {
				raw, err := io.ReadAll(io.LimitReader(a.stdin, 16*1024))
				if err != nil {
					return a.emitError("pair", err)
				}
				token = strings.TrimSpace(string(raw))
			} else if len(args) == 1 {
				token = strings.TrimSpace(args[0])
			} else {
				return a.emitError("pair", &protocol.ErrorDetail{
					Code:    protocol.ErrInvalidArgs,
					Message: "invite token is required (pass token argument or --stdin)",
				})
			}
			return runPairJoin(a, token, slug, ctrlName)
		},
	}
	joinCmd.Flags().BoolVar(&readStdin, "stdin", false, "read invite token from stdin")
	joinCmd.Flags().StringVar(&slug, "slug", "", "custom local slug for the paired target")
	joinCmd.Flags().StringVar(&ctrlName, "name", "", "display name for this controller (default hostname)")

	cmd.AddCommand(inviteCmd, joinCmd)
	return cmd
}

func runPairInvite(a *app, ttl time.Duration, autoApprove, temporary bool) error {
	if ttl < time.Second {
		return a.emitError("pair", &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: "--ttl must be at least 1s"})
	}
	if a.jsonOut && !autoApprove {
		return a.emitError("pair", &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "non-interactive '--json' mode on 'pair invite' requires '--auto-approve'",
			Next:    "pass '--auto-approve' with '--json' or run without '--json' for interactive SAS confirmation.",
		})
	}
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("pair", err)
	}
	if _, _, err := identity.LoadOrCreate(home); err != nil {
		return a.emitError("pair", err)
	}
	ctrl := control.NewClient(home, ttl+15*time.Second)
	if _, err := ctrl.Status(); err != nil {
		return a.emitError("pair", &protocol.ErrorDetail{
			Code:           protocol.ErrOffline,
			ExecutionState: protocol.StateNotStarted,
			Message:        "local lanx daemon is not running",
			Next:           "start the daemon ('lanx daemon') or install service ('lanx service install') before pairing.",
		})
	}

	if !a.jsonOut {
		if temporary {
			_, _ = fmt.Fprintf(a.stderr, "[WARNING] Pairing in temporary-access mode (locked by default). When granted, access runs as OS user '%s'.\n", currentOSUser())
		} else {
			_, _ = fmt.Fprintf(a.stderr, "[WARNING] Pairing grants trusted command, file, and loopback-forward access as OS user '%s'.\n", currentOSUser())
		}
	}

	resp, err := ctrl.OpenPair(context.Background(), control.OpenPairRequest{
		TTLSeconds:  int(ttl.Seconds()),
		AutoApprove: autoApprove,
		Temporary:   temporary,
	})
	if err != nil {
		return a.emitError("pair", err)
	}
	defer resp.Body.Close()

	sc := bufio.NewScanner(resp.Body)
	stdinReader := bufio.NewReader(a.stdin)
	for sc.Scan() {
		var ev control.PairEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		switch ev.Event {
		case "invite":
			if temporary && ev.AccessMode != store.AccessTemporary {
				return a.emitError("pair", &protocol.ErrorDetail{
					Code:           protocol.ErrPermissionDenied,
					ExecutionState: protocol.StateNotStarted,
					Message:        "daemon did not confirm temporary-access pairing mode",
					Next:           "upgrade and restart the local lanx daemon before pairing with '--temporary'.",
				})
			}
			if a.jsonOut {
				_ = json.NewEncoder(a.stdout).Encode(ev)
			} else {
				_, _ = fmt.Fprintf(a.stdout, "Pairing invite (expires in %s):\n\n  %s\n\nOn the controller machine, run:\n  printf '%%s\\n' '<token>' | lanx pair join --stdin\n\nWaiting for controller...\n",
					ev.TTL, ev.InviteToken)
			}
		case "confirm_needed":
			_, _ = fmt.Fprintf(a.stdout, "\nIncoming pairing request:\n  Peer:        %s (%s)\n  Fingerprint: %s\n  SAS Code:    %s\nApprove? [y/N]: ",
				sanitizeTerminalText(ev.PeerName), ev.PeerID, ev.PeerFP, ev.SAS)
			line, _ := stdinReader.ReadString('\n')
			ans := strings.ToLower(strings.TrimSpace(line))
			approved := ans == "y" || ans == "yes"
			if derr := control.NewClient(home, 0).DecidePair(ev.PairID, approved); derr != nil {
				return a.emitError("pair", derr)
			}
		case "paired":
			if temporary && ev.AccessMode != store.AccessTemporary {
				return a.emitError("pair", &protocol.ErrorDetail{
					Code:    protocol.ErrPermissionDenied,
					Target:  ev.PeerID,
					Message: "daemon completed pairing without temporary-access mode",
					Next:    fmt.Sprintf("run 'lanx peers mode %s temporary' or 'lanx peers revoke %s' immediately.", ev.PeerID, ev.PeerID),
				})
			}
			if a.jsonOut {
				return a.emitSuccess("pair", ev.PeerID, "lan", ev)
			}
			if ev.AccessMode == store.AccessTemporary {
				_, _ = fmt.Fprintf(a.stdout, "Paired successfully with %s (%s, fp=%s, SAS=%s, mode=temporary, locked)\nTo grant temporary access, run: lanx peers allow %s --for 30m\n",
					ev.PeerName, ev.PeerID, ev.PeerFP, ev.SAS, ev.PeerID)
			} else {
				_, _ = fmt.Fprintf(a.stdout, "Paired successfully with %s (%s, fp=%s, SAS=%s)\n",
					ev.PeerName, ev.PeerID, ev.PeerFP, ev.SAS)
			}
			return nil
		case "rejected":
			return a.emitError("pair", &protocol.ErrorDetail{
				Code:    protocol.ErrPermissionDenied,
				Target:  ev.PeerID,
				Message: "pairing rejected",
			})
		case "expired":
			return a.emitError("pair", &protocol.ErrorDetail{
				Code:    protocol.ErrTimeout,
				Message: "pairing window expired",
			})
		case "error":
			return a.emitError("pair", &protocol.ErrorDetail{
				Code:    protocol.ErrInternal,
				Message: ev.Message,
			})
		}
	}
	if err := sc.Err(); err != nil {
		return a.emitError("pair", err)
	}
	return a.emitError("pair", &protocol.ErrorDetail{Code: protocol.ErrConnectionLost, Message: "pairing stream ended unexpectedly"})
}

func runPairJoin(a *app, token, slug, ctrlName string) error {
	inv, err := control.DecodeInvite(token)
	if err != nil {
		return a.emitError("pair", err)
	}
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("pair", err)
	}
	localID, _, err := identity.LoadOrCreate(home)
	if err != nil {
		return a.emitError("pair", err)
	}
	if strings.TrimSpace(ctrlName) == "" {
		if host, herr := os.Hostname(); herr == nil && strings.TrimSpace(host) != "" {
			ctrlName = host
		} else {
			ctrlName = localID.DeviceID
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), client.DefaultDialTimeout)
	conn, err := transport.DialXX(ctx, inv.LANAddrs, localID, inv.DeviceID, inv.X25519FP)
	cancel()
	if err != nil {
		return a.emitError("pair", err)
	}
	defer conn.Close()

	// Target's full 256-bit X25519 fingerprint was already verified in Noise_XX msg2.
	// Send PairRequest immediately so both screens display the matching SAS at the same time;
	// approval happens once on the target host without consuming controller stdin.
	if err := protocol.WriteJSONLine(conn, protocol.PairRequest{
		PairCode: inv.PairCode,
		Name:     ctrlName,
	}); err != nil {
		return a.emitError("pair", &protocol.ErrorDetail{
			Code:           protocol.ErrConnectionLost,
			Target:         inv.DeviceID,
			ExecutionState: protocol.StateNotStarted,
			Message:        fmt.Sprintf("send pair request: %v", err),
		})
	}

	if !a.jsonOut {
		_, _ = fmt.Fprintf(a.stdout, "Connected to %s (%s)\n  Fingerprint: %s\n  SAS Code:    %s\nVerify matching SAS and approve on the target host...\n",
			sanitizeTerminalText(inv.Name), inv.DeviceID, identity.ShortFingerprint(conn.RemoteStatic()), conn.SAS())
	}

	br := bufio.NewReader(conn)
	var accept protocol.PairAccept
	if err := protocol.ReadJSONLine(br, &accept, protocol.MaxJSONLineBytes); err != nil {
		return a.emitError("pair", &protocol.ErrorDetail{
			Code:           protocol.ErrConnectionLost,
			Target:         inv.DeviceID,
			ExecutionState: protocol.StateUnknown,
			Message:        fmt.Sprintf("read pair acceptance: %v", err),
		})
	}
	if !accept.OK {
		if accept.Error != nil {
			return a.emitError("pair", accept.Error)
		}
		return a.emitError("pair", &protocol.ErrorDetail{Code: protocol.ErrPermissionDenied, Target: inv.DeviceID, Message: "pairing rejected by target"})
	}

	remotePub := conn.RemoteStatic()
	derivedID := identity.DeriveDeviceID(remotePub)
	if derivedID != inv.DeviceID || (accept.Host.DeviceID != "" && accept.Host.DeviceID != derivedID) {
		return a.emitError("pair", &protocol.ErrorDetail{
			Code:    protocol.ErrFingerprintMismatch,
			Target:  inv.DeviceID,
			Message: "target device_id does not match authenticated handshake key",
		})
	}

	addrs := transport.PromoteLANAddr(accept.Host.LANAddrs, conn.RemoteAddr().String())
	now := time.Now().UTC()
	saved, err := store.OpenDeviceStore(home).Upsert(store.Device{
		DeviceID:  derivedID,
		Slug:      slug,
		Name:      accept.Host.Name,
		OS:        accept.Host.OS,
		Arch:      accept.Host.Arch,
		X25519Pub: remotePub,
		LANAddrs:  addrs,
		LastSeen:  &now,
	})
	if err != nil {
		return a.emitError("pair", err)
	}

	if a.jsonOut {
		return a.emitSuccess("pair", saved.Slug, "lan", map[string]any{
			"device": saved,
			"sas":    conn.SAS(),
		})
	}
	_, _ = fmt.Fprintf(a.stdout, "Paired target '%s' (%s, %s/%s, SAS=%s)\n",
		saved.Slug, saved.DeviceID, saved.OS, saved.Arch, conn.SAS())
	return nil
}

func currentOSUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "current-user"
}

func sanitizeTerminalText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
