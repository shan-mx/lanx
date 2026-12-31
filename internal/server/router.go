package server

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

const requestHeaderDeadline = 10 * time.Second

// RequestContext carries authenticated peer metadata and captured authorization epoch.
type RequestContext struct {
	SessionID     string
	Peer          store.Peer
	CapturedEpoch uint64
	TargetName    string
}

// HandlerFunc handles one authenticated RPC stream.
type HandlerFunc func(ctx context.Context, rctx RequestContext, req protocol.Request, br *bufio.Reader, conn *noise.Conn) (status string, errCode string)

// Router dispatches authenticated Noise_IK RPC requests through a static method table
// with authorization epoch verification and structured slog output.
type Router struct {
	peers  *store.PeerStore
	logger *slog.Logger
	routes map[string]HandlerFunc
}

// NewRouter creates a static RPC router.
func NewRouter(peers *store.PeerStore, logger *slog.Logger) *Router {
	if logger == nil {
		logger = slog.Default()
	}
	return &Router{
		peers:  peers,
		logger: logger,
		routes: make(map[string]HandlerFunc),
	}
}

// Handle registers a method handler on the static router.
func (r *Router) Handle(method string, fn HandlerFunc) {
	r.routes[method] = fn
}

// ServeConn handles one Noise_IK RPC connection end-to-end.
func (r *Router) ServeConn(
	ctx context.Context,
	sessionID string,
	peer store.Peer,
	targetName string,
	conn *noise.Conn,
	hostInfo func() protocol.HostInfo,
) {
	start := time.Now()
	br := bufio.NewReader(conn)

	_ = conn.SetReadDeadline(time.Now().Add(requestHeaderDeadline))
	var req protocol.Request
	err := protocol.ReadJSONLine(br, &req, protocol.MaxJSONLineBytes)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = protocol.WriteJSONLine(conn, protocol.BasicResponse{
			OK: false,
			Error: &protocol.ErrorDetail{
				Code:           protocol.ErrInvalidArgs,
				Target:         targetName,
				ExecutionState: protocol.StateNotStarted,
				Message:        fmt.Sprintf("invalid request header: %v", err),
			},
		})
		return
	}

	if r.peers != nil {
		switch r.peers.CheckAccess(peer.PeerID, peer.Epoch) {
		case store.AccessLocked:
			r.denyLocked(peer, targetName, req, sessionID, start, conn)
			return
		case store.AccessRevoked:
			r.denyRevoked(peer, targetName, req, sessionID, start, conn)
			return
		}
	}

	if req.Method == protocol.MethodStatus {
		_ = protocol.WriteJSONLine(conn, protocol.StatusResponse{
			OK:   true,
			Host: hostInfo(),
		})
		r.logger.Info("rpc", "session", sessionID, "peer", peer.PeerID, "method", req.Method, "status", "ok", "duration_ms", time.Since(start).Milliseconds())
		return
	}

	fn, ok := r.routes[req.Method]
	if !ok {
		det := &protocol.ErrorDetail{
			Code:           protocol.ErrNotFound,
			Target:         targetName,
			ExecutionState: protocol.StateNotStarted,
			Message:        fmt.Sprintf("unsupported method %q", req.Method),
		}
		_ = protocol.WriteJSONLine(conn, protocol.BasicResponse{OK: false, Error: det})
		r.logger.Warn("rpc", "session", sessionID, "peer", peer.PeerID, "method", req.Method, "status", "deny", "error", det.Code, "duration_ms", time.Since(start).Milliseconds())
		return
	}

	rctx := RequestContext{
		SessionID:     sessionID,
		Peer:          peer,
		CapturedEpoch: peer.Epoch,
		TargetName:    targetName,
	}
	status, errCode := fn(ctx, rctx, req, br, conn)
	r.logger.Info("rpc",
		"session", sessionID,
		"peer", peer.PeerID,
		"method", req.Method,
		"request_id", req.RequestID,
		"status", status,
		"error", errCode,
		"duration_ms", time.Since(start).Milliseconds(),
	)
}

func (r *Router) denyLocked(peer store.Peer, targetName string, req protocol.Request, sessionID string, start time.Time, conn *noise.Conn) {
	det := &protocol.ErrorDetail{
		Code:           protocol.ErrPermissionDenied,
		Target:         targetName,
		ExecutionState: protocol.StateNotStarted,
		RequestID:      req.RequestID,
		Message:        fmt.Sprintf("temporary access is locked for peer %q (%s)", peer.Name, peer.PeerID),
		Next:           fmt.Sprintf("on the target host, run: lanx peers allow %s --for 30m", peer.PeerID),
	}
	writeBoundedDeny(conn, det)
	r.logger.Warn("rpc", "session", sessionID, "peer", peer.PeerID, "method", req.Method, "status", "deny", "error", det.Code, "reason", "temporary_locked", "duration_ms", time.Since(start).Milliseconds())
}

func (r *Router) denyRevoked(peer store.Peer, targetName string, req protocol.Request, sessionID string, start time.Time, conn *noise.Conn) {
	det := &protocol.ErrorDetail{
		Code:           protocol.ErrPermissionDenied,
		Target:         targetName,
		ExecutionState: protocol.StateNotStarted,
		RequestID:      req.RequestID,
		Message:        "peer authorization revoked or superseded",
	}
	writeBoundedDeny(conn, det)
	r.logger.Warn("rpc", "session", sessionID, "peer", peer.PeerID, "method", req.Method, "status", "deny", "error", det.Code, "duration_ms", time.Since(start).Milliseconds())
}

func writeBoundedDeny(conn *noise.Conn, det *protocol.ErrorDetail) {
	if err := protocol.WriteJSONLine(conn, protocol.BasicResponse{OK: false, Error: det}); err != nil && det.RequestID != "" {
		// Fallback without echoing an oversized request_id so clients still receive PERMISSION_DENIED.
		fallback := *det
		fallback.RequestID = ""
		_ = protocol.WriteJSONLine(conn, protocol.BasicResponse{OK: false, Error: &fallback})
	}
}
