package daemon

import (
	"bufio"
	"context"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"

	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

const (
	defaultPairTTL     = 5 * time.Minute
	pairHeaderDeadline = 10 * time.Second
)

type pairingSlot struct {
	id          string
	pairCode    string
	autoApprove bool
	temporary   bool
	expiresAt   time.Time
	consumed    bool
	events      chan control.PairEvent
	decisionCh  chan bool
	done        chan struct{}
}

func (s *pairingSlot) accessMode() store.AccessMode {
	if s.temporary {
		return store.AccessTemporary
	}
	return store.AccessAlways
}

func (s *pairingSlot) emit(ev control.PairEvent) {
	select {
	case s.events <- ev:
	default:
	}
}

// ServePairOpen opens a single-use pairing slot and streams lifecycle events until completion or expiry.
func (d *Daemon) ServePairOpen(ctx context.Context, req control.OpenPairRequest, emit func(control.PairEvent)) error {
	if len(d.LANAddrs()) == 0 {
		return &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "daemon is not listening on LAN (--listen none); cannot accept incoming pairing",
		}
	}

	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = defaultPairTTL
	}

	d.mu.Lock()
	if d.pairSlot != nil && time.Now().Before(d.pairSlot.expiresAt) {
		d.mu.Unlock()
		return &protocol.ErrorDetail{
			Code:    protocol.ErrAlreadyExists,
			Message: "a pairing window is already open or awaiting confirmation",
		}
	}
	pairCode := randomHex(16)
	slot := &pairingSlot{
		id:          randomHex(8),
		pairCode:    pairCode,
		autoApprove: req.AutoApprove,
		temporary:   req.Temporary,
		expiresAt:   time.Now().Add(ttl),
		events:      make(chan control.PairEvent, 8),
		decisionCh:  make(chan bool, 1),
		done:        make(chan struct{}),
	}
	d.pairSlot = slot
	d.mu.Unlock()

	invToken, err := control.EncodeInvite(control.InvitePayload{
		Version:  1,
		DeviceID: d.id.DeviceID,
		Name:     d.cfg.Name,
		PairCode: pairCode,
		X25519FP: identity.Fingerprint(d.id.X25519Pub),
		LANAddrs: d.LANAddrs(),
	})
	if err != nil {
		return err
	}

	emit(control.PairEvent{
		Event:       "invite",
		PairID:      slot.id,
		InviteToken: invToken,
		TTL:         ttl.String(),
		AccessMode:  slot.accessMode(),
	})

	timer := time.NewTimer(ttl)
	defer timer.Stop()
	for {
		select {
		case ev := <-slot.events:
			emit(ev)
			if ev.Event == "paired" || ev.Event == "rejected" || ev.Event == "error" {
				return nil
			}
		case <-slot.done:
			select {
			case ev := <-slot.events:
				emit(ev)
			default:
			}
			return nil
		case <-timer.C:
			d.mu.Lock()
			if d.pairSlot == slot {
				d.pairSlot = nil
			}
			d.mu.Unlock()
			emit(control.PairEvent{Event: "expired"})
			return nil
		case <-ctx.Done():
			d.mu.Lock()
			if d.pairSlot == slot {
				if !slot.consumed {
					d.pairSlot = nil
				} else {
					select {
					case slot.decisionCh <- false:
					default:
					}
				}
			}
			d.mu.Unlock()
			return nil
		}
	}
}

// DecidePair records the target owner's interactive approval or rejection for an active pair slot.
func (d *Daemon) DecidePair(pairID string, approve bool) error {
	d.mu.Lock()
	slot := d.pairSlot
	d.mu.Unlock()
	if slot == nil || slot.id != pairID {
		return &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Message: "no matching active pairing request",
		}
	}
	select {
	case slot.decisionCh <- approve:
	default:
	}
	return nil
}

func (d *Daemon) handlePairingConn(ctx context.Context, conn *noise.Conn) {
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(pairHeaderDeadline))
	var req protocol.PairRequest
	err := protocol.ReadJSONLine(br, &req, protocol.MaxJSONLineBytes)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = protocol.WriteJSONLine(conn, protocol.PairAccept{
			OK:    false,
			Error: &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid pair request: %v", err)},
		})
		return
	}

	remotePub := conn.RemoteStatic()
	if len(remotePub) != 32 {
		_ = protocol.WriteJSONLine(conn, protocol.PairAccept{
			OK:    false,
			Error: &protocol.ErrorDetail{Code: protocol.ErrPermissionDenied, Message: "missing controller static key"},
		})
		return
	}
	peerID := identity.DeriveDeviceID(remotePub)

	d.mu.Lock()
	slot := d.pairSlot
	if slot == nil || time.Now().After(slot.expiresAt) || slot.consumed {
		d.mu.Unlock()
		_ = protocol.WriteJSONLine(conn, protocol.PairAccept{
			OK:    false,
			Error: &protocol.ErrorDetail{Code: protocol.ErrPermissionDenied, Message: "pairing window is closed or already used"},
		})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.PairCode), []byte(slot.pairCode)) != 1 {
		d.mu.Unlock()
		_ = protocol.WriteJSONLine(conn, protocol.PairAccept{
			OK:    false,
			Error: &protocol.ErrorDetail{Code: protocol.ErrPermissionDenied, Message: "invalid pairing code"},
		})
		return
	}
	// Single-use atomic claim before interactive decision or persistence.
	slot.consumed = true
	d.mu.Unlock()

	defer func() {
		d.mu.Lock()
		if d.pairSlot == slot {
			d.pairSlot = nil
			close(slot.done)
		}
		d.mu.Unlock()
	}()

	sas := conn.SAS()
	peerName := sanitizeDisplayName(req.Name)
	if peerName == "" {
		peerName = peerID
	}

	approved := slot.autoApprove
	if !approved {
		slot.emit(control.PairEvent{
			Event:    "confirm_needed",
			PairID:   slot.id,
			PeerID:   peerID,
			PeerName: peerName,
			PeerFP:   identity.ShortFingerprint(remotePub),
			SAS:      sas,
		})
		select {
		case approved = <-slot.decisionCh:
		case <-time.After(time.Until(slot.expiresAt)):
			approved = false
		case <-ctx.Done():
			approved = false
		}
	}

	if !approved {
		slot.emit(control.PairEvent{Event: "rejected", PeerID: peerID, PeerName: peerName})
		_ = protocol.WriteJSONLine(conn, protocol.PairAccept{
			OK:    false,
			Error: &protocol.ErrorDetail{Code: protocol.ErrPermissionDenied, Message: "pairing rejected by target owner"},
		})
		return
	}

	reqMode := store.AccessMode("")
	if slot.temporary {
		reqMode = store.AccessTemporary
	}

	if !d.enterAuthOp() {
		slot.emit(control.PairEvent{Event: "error", Message: "daemon is shutting down"})
		_ = protocol.WriteJSONLine(conn, protocol.PairAccept{
			OK:    false,
			Error: &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "daemon is shutting down"},
		})
		return
	}
	defer d.authWG.Done()

	opMu := d.peerOpLock(peerID)
	opMu.Lock()
	savedPeer, replaced, err := d.peers.AddOrUpdate(store.Peer{
		PeerID:     peerID,
		Name:       peerName,
		X25519Pub:  remotePub,
		AccessMode: reqMode,
	})
	if err != nil {
		opMu.Unlock()
		slot.emit(control.PairEvent{Event: "error", Message: err.Error()})
		_ = protocol.WriteJSONLine(conn, protocol.PairAccept{
			OK:    false,
			Error: &protocol.ErrorDetail{Code: protocol.ErrInternal, Message: err.Error()},
		})
		return
	}
	if replaced {
		// Unify authorization lifecycle: re-pairing supersedes prior epoch sessions and clears any active temp grant.
		d.stopGrantTimer(savedPeer.PeerID)
		d.cancelPeerSessions(savedPeer.PeerID)
	}
	opMu.Unlock()

	d.logger.Info("paired peer", "peer_id", savedPeer.PeerID, "name", savedPeer.Name, "epoch", savedPeer.Epoch, "mode", savedPeer.AccessMode)

	if err := protocol.WriteJSONLine(conn, protocol.PairAccept{
		OK:   true,
		Host: d.hostInfo(),
	}); err != nil {
		if !replaced {
			opMu.Lock()
			if _, rerr := d.peers.RevokeByID(savedPeer.PeerID); rerr == nil {
				d.logger.Warn("rolled back peer after failed PairAccept delivery", "peer_id", savedPeer.PeerID, "err", err)
			}
			opMu.Unlock()
		}
		slot.emit(control.PairEvent{Event: "error", Message: fmt.Sprintf("deliver pairing acceptance: %v", err)})
		return
	}

	slot.emit(control.PairEvent{
		Event:      "paired",
		PeerID:     savedPeer.PeerID,
		PeerName:   savedPeer.Name,
		PeerFP:     identity.ShortFingerprint(savedPeer.X25519Pub),
		SAS:        sas,
		AccessMode: savedPeer.AccessMode,
	})
}

func sanitizeDisplayName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}
