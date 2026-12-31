package control

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

const (
	InvitePrefix   = "lanx-pair:v1:"
	DefaultTimeout = 3 * time.Second
)

// Status reports live daemon state returned by GET /status.
type Status struct {
	Running       bool               `json:"running"`
	DeviceID      string             `json:"device_id,omitempty"`
	Fingerprint   string             `json:"fingerprint,omitempty"`
	Name          string             `json:"name,omitempty"`
	PID           int                `json:"pid,omitempty"`
	ListenAddrs   []string           `json:"listen_addrs,omitempty"`
	MDNSActive    bool               `json:"mdns_active"`
	MDNSError     string             `json:"mdns_error,omitempty"`
	PairingActive bool               `json:"pairing_active"`
	TempGrants    []TempGrantSummary `json:"temp_grants,omitempty"`
}

// TempGrantSummary summarizes one active temporary access grant for daemon status display.
type TempGrantSummary struct {
	PeerID           string    `json:"peer_id"`
	Name             string    `json:"name"`
	ExpiresAt        time.Time `json:"expires_at"`
	RemainingSeconds int64     `json:"remaining_seconds"`
}

// InvitePayload encodes the out-of-band pairing token.
type InvitePayload struct {
	Version  int      `json:"v"`
	DeviceID string   `json:"device_id"`
	Name     string   `json:"name"`
	PairCode string   `json:"pair_code"`
	X25519FP string   `json:"x25519_fp"`
	LANAddrs []string `json:"lan_addrs"`
}

// EncodeInvite serializes InvitePayload as lanx-pair:v1:<base64url>.
func EncodeInvite(inv InvitePayload) (string, error) {
	raw, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	return InvitePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeInvite parses a lanx-pair:v1:... invite token.
func DecodeInvite(token string) (InvitePayload, error) {
	token = strings.TrimSpace(token)
	encoded, ok := strings.CutPrefix(token, InvitePrefix)
	if !ok || encoded == "" {
		return InvitePayload{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "invalid pairing invite format (expected 'lanx-pair:v1:...')",
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return InvitePayload{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: fmt.Sprintf("invalid pairing invite encoding: %v", err),
		}
	}
	var inv InvitePayload
	if err := json.Unmarshal(raw, &inv); err != nil {
		return InvitePayload{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: fmt.Sprintf("corrupt pairing invite payload: %v", err),
		}
	}
	if inv.Version != 1 || inv.DeviceID == "" || inv.PairCode == "" || len(inv.X25519FP) != 64 {
		return InvitePayload{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "incomplete pairing invite payload",
		}
	}
	return inv, nil
}

// OpenPairRequest configures a target-side pairing window over the local control socket.
type OpenPairRequest struct {
	TTLSeconds  int  `json:"ttl_seconds"`
	AutoApprove bool `json:"auto_approve"`
	Temporary   bool `json:"temporary,omitempty"`
}

// PairEvent is emitted as NDJSON by POST /pair/open and POST /pair/open-temporary.
type PairEvent struct {
	Event       string           `json:"event"` // invite | confirm_needed | paired | rejected | expired | error
	PairID      string           `json:"pair_id,omitempty"`
	InviteToken string           `json:"invite_token,omitempty"`
	TTL         string           `json:"ttl,omitempty"`
	AccessMode  store.AccessMode `json:"access_mode,omitempty"`
	PeerID      string           `json:"peer_id,omitempty"`
	PeerName    string           `json:"peer_name,omitempty"`
	PeerFP      string           `json:"peer_fp,omitempty"`
	SAS         string           `json:"sas,omitempty"`
	Message     string           `json:"message,omitempty"`
}

// PairDecideRequest approves or rejects an active incoming pairing confirmation.
type PairDecideRequest struct {
	PairID  string `json:"pair_id"`
	Approve bool   `json:"approve"`
}

// RevokePeerRequest revokes a paired controller by peer_id or name.
type RevokePeerRequest struct {
	Peer string `json:"peer"`
}

// SetPeerModeRequest updates a paired controller's persistent access mode.
type SetPeerModeRequest struct {
	Peer string           `json:"peer"`
	Mode store.AccessMode `json:"mode"`
}

// AllowPeerRequest grants a temporary access window to a temporary-mode peer.
type AllowPeerRequest struct {
	Peer       string `json:"peer"`
	DurationMS int64  `json:"duration_ms"`
}

// LockPeerRequest immediately closes a peer's temporary access window.
type LockPeerRequest struct {
	Peer string `json:"peer"`
}

// RemoveForwardRequest removes a persistent forward rule by port, listen_addr, or id.
type RemoveForwardRequest struct {
	Target string `json:"target"`
}

// ForwardStatus mirrors forward.RuleStatus over the local control plane without coupling control to forward.
type ForwardStatus struct {
	store.ForwardRule
	State       string     `json:"state"` // listening | error | stopped
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
}
