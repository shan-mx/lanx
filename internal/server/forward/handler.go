package forward

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/server"
	"github.com/shan-mx/lanx/internal/store"
)

const (
	maxForwardSessions  = 32
	loopbackDialTimeout = 5 * time.Second
)

// Handler serves target-side loopback-only forward.dial RPC streams.
type Handler struct {
	peers *store.PeerStore
	sem   chan struct{}
}

// NewHandler constructs a loopback-only port-forwarding handler.
func NewHandler(peers *store.PeerStore) *Handler {
	return &Handler{
		peers: peers,
		sem:   make(chan struct{}, maxForwardSessions),
	}
}

// Register binds forward.dial onto the server router.
func (h *Handler) Register(r *server.Router) {
	r.Handle(protocol.MethodForwardDial, h.handleDial)
}

func (h *Handler) handleDial(
	ctx context.Context,
	rctx server.RequestContext,
	req protocol.Request,
	br *bufio.Reader,
	conn *noise.Conn,
) (string, string) {
	var params protocol.ForwardDialParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return writeError(conn, rctx.TargetName, req.RequestID, protocol.ErrInvalidArgs, fmt.Sprintf("invalid forward.dial params: %v", err))
	}
	if params.Port < 1 || params.Port > 65535 {
		return writeError(conn, rctx.TargetName, req.RequestID, protocol.ErrInvalidArgs, fmt.Sprintf("invalid forward port %d (must be 1..65535)", params.Port))
	}
	host, ok := protocol.NormalizeLoopbackHost(params.Host)
	if !ok {
		return writeError(conn, rctx.TargetName, req.RequestID, protocol.ErrPermissionDenied,
			fmt.Sprintf("forward target host %q is not allowed (only loopback 127.0.0.1, ::1, or localhost)", params.Host))
	}

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	default:
		return writeError(conn, rctx.TargetName, req.RequestID, protocol.ErrInternal, "too many concurrent forward sessions")
	}

	if h.peers != nil && !h.peers.IsActive(rctx.Peer.PeerID, rctx.CapturedEpoch) {
		return writeError(conn, rctx.TargetName, req.RequestID, protocol.ErrPermissionDenied, "peer authorization revoked or superseded")
	}

	targetConn, err := dialLoopback(ctx, host, params.Port)
	if err != nil {
		return writeError(conn, rctx.TargetName, req.RequestID, protocol.ErrOffline,
			fmt.Sprintf("could not connect to target %s: %v", net.JoinHostPort(host, strconv.Itoa(params.Port)), err))
	}
	defer targetConn.Close()

	if h.peers != nil && !h.peers.IsActive(rctx.Peer.PeerID, rctx.CapturedEpoch) {
		return writeError(conn, rctx.TargetName, req.RequestID, protocol.ErrPermissionDenied, "peer authorization revoked or superseded")
	}

	if err := protocol.WriteJSONLine(conn, protocol.ForwardDialResponse{
		OK:         true,
		RemoteAddr: targetConn.RemoteAddr().String(),
	}); err != nil {
		return "error", string(protocol.ErrConnectionLost)
	}

	if err := protocol.RelayLoopback(ctx, br, conn, targetConn); err != nil && ctx.Err() == nil {
		return "error", string(protocol.ErrConnectionLost)
	}
	return "ok", ""
}

// dialLoopback connects strictly to literal loopback addresses without calling system DNS.
func dialLoopback(ctx context.Context, host string, port int) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, loopbackDialTimeout)
	defer cancel()

	var d net.Dialer
	p := strconv.Itoa(port)
	if host != "localhost" {
		return d.DialContext(dialCtx, "tcp", net.JoinHostPort(host, p))
	}
	conn, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort("127.0.0.1", p))
	if err == nil {
		return conn, nil
	}
	conn6, err6 := d.DialContext(dialCtx, "tcp", net.JoinHostPort("::1", p))
	if err6 == nil {
		return conn6, nil
	}
	return nil, err
}

func writeError(conn *noise.Conn, targetName, requestID string, code protocol.ErrorCode, msg string) (string, string) {
	_ = protocol.WriteJSONLine(conn, protocol.ForwardDialResponse{
		OK: false,
		Error: &protocol.ErrorDetail{
			Code:           code,
			Target:         targetName,
			ExecutionState: protocol.StateNotStarted,
			RequestID:      requestID,
			Message:        msg,
		},
	})
	return "error", string(code)
}
