package client

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
	"github.com/shan-mx/lanx/internal/transport"
)

// DefaultDialTimeout is the standard CLI budget for LAN discovery and Noise_IK handshake.
const DefaultDialTimeout = 8 * time.Second

// DialResult holds an authenticated connection and the updated device record.
type DialResult struct {
	Conn   *noise.Conn
	Addr   string
	Device store.Device
	Store  *store.DeviceStore
}

// DialTarget resolves slugOrID from DeviceStore, dials via Noise_IK, and promotes
// the authenticated LAN address in the local device cache.
func DialTarget(ctx context.Context, home, slugOrID, explicitAddr string) (*DialResult, error) {
	localID, _, err := identity.LoadOrCreate(home)
	if err != nil {
		return nil, err
	}
	devStore := store.OpenDeviceStore(home)
	return DialTargetWith(ctx, localID, devStore, slugOrID, explicitAddr)
}

// DialTargetWith dials a paired target using an already-loaded identity and DeviceStore.
func DialTargetWith(ctx context.Context, localID *identity.Identity, devStore *store.DeviceStore, slugOrID, explicitAddr string) (*DialResult, error) {
	dev, err := devStore.Get(slugOrID)
	if err != nil {
		return nil, err
	}
	conn, _, err := transport.DialIK(ctx, transport.DialConfig{
		Local: localID,
		Target: transport.TargetEndpoint{
			DeviceID:  dev.DeviceID,
			Slug:      dev.Slug,
			X25519Pub: dev.X25519Pub,
			LANAddrs:  dev.LANAddrs,
		},
		ExplicitAddr: explicitAddr,
	})
	if err != nil {
		return nil, err
	}
	wonAddr := conn.RemoteAddr().String()
	dev.LANAddrs = transport.PromoteLANAddr(dev.LANAddrs, wonAddr)
	_ = devStore.RefreshLANAddrs(dev.DeviceID, dev.LANAddrs)
	return &DialResult{
		Conn:   conn,
		Addr:   wonAddr,
		Device: dev,
		Store:  devStore,
	}, nil
}

// RandomRequestID generates a fresh per-request identifier.
func RandomRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

// RPCJSONLine writes req as a single JSON line and reads one JSON response line into resp.
func RPCJSONLine(conn *noise.Conn, br *bufio.Reader, req any, resp any, targetSlug, requestID string, afterSendState protocol.ExecutionState) error {
	if err := protocol.WriteJSONLine(conn, req); err != nil {
		return &protocol.ErrorDetail{
			Code:           protocol.ErrConnectionLost,
			Target:         targetSlug,
			ExecutionState: protocol.StateNotStarted,
			RequestID:      requestID,
			Message:        fmt.Sprintf("failed to send request: %v", err),
		}
	}
	if err := protocol.ReadJSONLine(br, resp, protocol.MaxJSONLineBytes); err != nil {
		return &protocol.ErrorDetail{
			Code:           protocol.ErrConnectionLost,
			Target:         targetSlug,
			ExecutionState: afterSendState,
			RequestID:      requestID,
			Message:        fmt.Sprintf("lost connection waiting for response: %v", err),
		}
	}
	return nil
}
