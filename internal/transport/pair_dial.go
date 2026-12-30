package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
)

// DialXX dials the target pairing address(es) and runs Noise_XX, verifying expectedFP
// right after receiving msg2 (before releasing msg3 or any pairing code).
func DialXX(ctx context.Context, addrs []string, local *identity.Identity, expectedDeviceID, expectedFP string) (*noise.Conn, error) {
	if len(addrs) == 0 {
		return nil, &protocol.ErrorDetail{
			Code:           protocol.ErrInvalidArgs,
			Target:         expectedDeviceID,
			ExecutionState: protocol.StateNotStarted,
			Message:        "pairing invite contains no LAN addresses",
		}
	}
	var diags []string
	for _, addr := range addrs {
		d := net.Dialer{Timeout: 2 * time.Second, KeepAlive: tcpKeepAlive}
		raw, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			diags = append(diags, fmt.Sprintf("%s: %v", addr, err))
			continue
		}
		conn, err := noise.DialXX(raw, local, expectedDeviceID, expectedFP)
		if err != nil {
			var det *protocol.ErrorDetail
			if errors.As(err, &det) && det.Code == protocol.ErrFingerprintMismatch {
				return nil, err
			}
			diags = append(diags, fmt.Sprintf("%s: %v", addr, err))
			continue
		}
		return conn, nil
	}
	return nil, &protocol.ErrorDetail{
		Code:           protocol.ErrOffline,
		Target:         expectedDeviceID,
		ExecutionState: protocol.StateNotStarted,
		Message:        fmt.Sprintf("could not reach '%s' for pairing over LAN", expectedDeviceID),
		Diagnostics:    diags,
		Next:           "verify target daemon is running ('lanx daemon status') on the same LAN.",
	}
}
