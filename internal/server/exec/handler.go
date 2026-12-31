package exec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/server"
	"github.com/shan-mx/lanx/internal/store"
)

const (
	jobCommandPreviewBytes = 256
	pipeDrainGrace         = 250 * time.Millisecond
	streamWriteDeadline    = 5 * time.Second
)

// Handler implements exec.run, exec.pty, and owner-scoped jobs.* RPCs.
type Handler struct {
	home  string
	peers *store.PeerStore
	pt    *ProcessTable
}

// NewHandler creates a remote execution handler backed by a durable ProcessTable.
func NewHandler(home string, peers *store.PeerStore, logger *slog.Logger) *Handler {
	return &Handler{
		home:  home,
		peers: peers,
		pt:    NewProcessTable(home, logger),
	}
}

// Register binds execution and job management methods onto the server router.
func (h *Handler) Register(r *server.Router) {
	r.Handle(protocol.MethodExecRun, h.handleRun)
	r.Handle(protocol.MethodExecPTY, h.handlePTY)
	r.Handle(protocol.MethodJobsList, h.handleJobsList)
	r.Handle(protocol.MethodJobsStatus, h.handleJobsStatus)
	r.Handle(protocol.MethodJobsLogs, h.handleJobsLogs)
	r.Handle(protocol.MethodJobsKill, h.handleJobsKill)
}

// RestoreJobs restores persisted job records from disk. Must be called under the daemon lock.
func (h *Handler) RestoreJobs() error {
	return h.pt.Restore()
}

// CancelPeer terminates all active jobs and PTY sessions owned by peerID.
func (h *Handler) CancelPeer(peerID string) {
	h.pt.CancelPeer(peerID)
}

// Shutdown terminates all active jobs and PTY sessions cleanly.
func (h *Handler) Shutdown() {
	h.pt.Shutdown()
}

func (h *Handler) handleRun(ctx context.Context, rctx server.RequestContext, req protocol.Request, br *bufio.Reader, conn *noise.Conn) (string, string) {
	var params protocol.ExecParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeExecErr(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("invalid exec.run parameters: %v", err))
			return "error", string(protocol.ErrInvalidArgs)
		}
	}
	if params.Mode == "" {
		params.Mode = "argv"
	}

	reqHash := requestFingerprint(params)
	existing, dup, releaseSlot, err := h.pt.AcquireRequestSlot(ctx, rctx.Peer.PeerID, req.RequestID)
	if err != nil {
		writeExecErr(conn, rctx.TargetName, protocol.ErrCancelled, protocol.StateNotStarted, req.RequestID, "", "request cancelled while awaiting duplicate execution")
		return "error", string(protocol.ErrCancelled)
	}
	if dup {
		if existing.RequestHash != "" && existing.RequestHash != reqHash {
			writeExecErr(conn, rctx.TargetName, protocol.ErrRequestIDConflict, protocol.StateNotStarted, req.RequestID, existing.JobID,
				fmt.Sprintf("request_id %q was already used for a different command (job %s)", req.RequestID, existing.JobID))
			return "error", string(protocol.ErrRequestIDConflict)
		}
		_ = protocol.WriteJSONLine(conn, protocol.ExecReady{
			OK:           true,
			Deduplicated: true,
			JobID:        existing.JobID,
			Status:       existing.Status,
			ExitCode:     existing.ExitCode,
		})
		return "ok", ""
	}
	defer releaseSlot()

	cmd, displayCmd, err := buildCommand(params)
	if err != nil {
		writeExecErr(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, req.RequestID, "", err.Error())
		return "error", string(protocol.ErrInvalidArgs)
	}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		writeExecErr(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("stdout pipe: %v", err))
		return "error", string(protocol.ErrInternal)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		writeExecErr(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("stderr pipe: %v", err))
		return "error", string(protocol.ErrInternal)
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	var (
		stdinR *os.File
		stdinW *os.File
	)
	if !params.Detach && params.StdinOpen {
		stdinR, stdinW, err = os.Pipe()
		if err != nil {
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			_ = stderrR.Close()
			_ = stderrW.Close()
			writeExecErr(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("stdin pipe: %v", err))
			return "error", string(protocol.ErrInternal)
		}
		cmd.Stdin = stdinR
	}

	closePipesOnInitFail := func() {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		if stdinR != nil {
			_ = stdinR.Close()
		}
		if stdinW != nil {
			_ = stdinW.Close()
		}
	}

	jobID := newJobID("job")
	jl, logPath, err := openJobLog(h.pt.jobsDir, jobID)
	if err != nil {
		closePipesOnInitFail()
		writeExecErr(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("create job log: %v", err))
		return "error", string(protocol.ErrInternal)
	}

	startedAt := time.Now().UTC()
	rec := JobRecord{
		JobID:       jobID,
		OwnerPeerID: rctx.Peer.PeerID,
		RequestID:   req.RequestID,
		RequestHash: reqHash,
		Mode:        params.Mode,
		Command:     displayCmd,
		Cwd:         cmd.Dir,
		Status:      "running",
		StartedAt:   startedAt,
	}
	if err := h.pt.persist(rec); err != nil {
		closePipesOnInitFail()
		jl.Close()
		_ = os.Remove(logPath)
		writeExecErr(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("persist job: %v", err))
		return "error", string(protocol.ErrInternal)
	}
	rollback := func() {
		closePipesOnInitFail()
		jl.Close()
		_ = os.Remove(logPath)
		_ = os.Remove(h.pt.metadataPath(jobID))
	}

	// Serialize final authorization check and cmd.Start() against concurrent peer revocation.
	var (
		active   = true
		startErr error
	)
	if h.peers != nil {
		active, startErr = h.peers.RunIfActive(rctx.Peer.PeerID, rctx.CapturedEpoch, func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return cmd.Start()
		})
	} else {
		startErr = cmd.Start()
	}
	if !active {
		rollback()
		writeExecErr(conn, rctx.TargetName, protocol.ErrPermissionDenied, protocol.StateNotStarted, req.RequestID, "", "peer authorization revoked before execution")
		return "deny", string(protocol.ErrPermissionDenied)
	}
	if startErr != nil {
		rollback()
		writeExecErr(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("start command: %v", startErr))
		return "error", string(protocol.ErrInternal)
	}

	// Parent closes child-side pipe endpoints immediately so EOF tracks child exit.
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if stdinR != nil {
		_ = stdinR.Close()
	}

	pgid := cmd.Process.Pid
	proc := newManagedProc(pgid)

	var (
		termReason atomic.Value // "killed" | "timed_out"
		termOnce   sync.Once
		stdinMu    sync.Mutex
	)
	closeStdinW := func() {
		stdinMu.Lock()
		w := stdinW
		stdinW = nil
		stdinMu.Unlock()
		if w != nil {
			_ = w.Close()
		}
	}
	cancelFn := func(reason string) {
		termOnce.Do(func() {
			if reason != "" {
				termReason.Store(reason)
			}
			closeStdinW()
			proc.Terminate()
		})
	}

	rec.PGID = pgid
	h.pt.AddJob(rec, proc, jl, logPath, cancelFn)
	releaseSlot()

	// Process has already started: never report StateNotStarted from this point onward.
	revokedOrCancelled := ctx.Err() != nil || (h.peers != nil && !h.peers.IsActive(rctx.Peer.PeerID, rctx.CapturedEpoch))
	if revokedOrCancelled {
		go cancelFn("killed")
		writeExecErr(conn, rctx.TargetName, protocol.ErrPermissionDenied, protocol.StateUnknown, req.RequestID, jobID,
			"peer authorization revoked or daemon shutting down after process start")
	} else if err := protocol.WriteJSONLine(conn, protocol.ExecReady{
		OK:     true,
		JobID:  jobID,
		Status: "running",
	}); err != nil {
		if !params.Detach {
			go cancelFn("killed")
		}
	}

	var timer *time.Timer
	if params.TimeoutSec > 0 {
		timer = time.AfterFunc(time.Duration(params.TimeoutSec)*time.Second, func() {
			cancelFn("timed_out")
		})
	}

	var (
		writeMu      sync.Mutex
		streamBroken atomic.Bool
	)
	writeFrame := func(tag byte, data []byte) {
		if params.Detach || streamBroken.Load() {
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		if streamBroken.Load() {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(streamWriteDeadline))
		err := protocol.WriteTLV(conn, tag, data)
		_ = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			streamBroken.Store(true)
			_ = conn.Close()
		}
	}

	var pipeWG sync.WaitGroup
	pump := func(r *os.File, tag byte) {
		defer pipeWG.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				jl.Write(chunk)
				writeFrame(tag, chunk)
			}
			if rerr != nil {
				return
			}
		}
	}
	pipeWG.Add(2)
	go pump(stdoutR, protocol.TagStdout)
	go pump(stderrR, protocol.TagStderr)

	waitDone := make(chan struct{})
	var (
		finalStatus string
		finalCode   int
	)
	go func() {
		defer close(waitDone)
		// Reap child independently of pipe EOF so escaped grandchildren holding FDs cannot hang teardown.
		waitErr := cmd.Wait()
		if timer != nil {
			timer.Stop()
		}
		proc.markExited()
		closeStdinW()

		pipesDone := make(chan struct{})
		go func() {
			pipeWG.Wait()
			close(pipesDone)
		}()
		select {
		case <-pipesDone:
		case <-time.After(pipeDrainGrace):
			_ = stdoutR.Close()
			_ = stderrR.Close()
			<-pipesDone
		}
		_ = stdoutR.Close()
		_ = stderrR.Close()
		jl.Close()

		code, st := exitCodeFromErr(waitErr)
		if reason, ok := termReason.Load().(string); ok && reason != "" {
			st = reason
			if reason == "timed_out" {
				code = 124
			}
		}
		finalStatus = st
		finalCode = code
		h.pt.FinishJob(jobID, st, code, jl.Truncated())
	}()

	if params.Detach {
		if revokedOrCancelled {
			return "deny", string(protocol.ErrPermissionDenied)
		}
		return "ok", ""
	}

	// Foreground: pump client stdin/signal frames; disconnect kills the remote process group.
	stopCtx := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		cancelFn("killed")
	})
	defer stopCtx()

	stdinDone := make(chan struct{})
	go func() {
		defer close(stdinDone)
		defer closeStdinW()
		for {
			tag, payload, rerr := protocol.ReadTLV(br, protocol.MaxTLVPayloadBytes)
			if rerr != nil {
				select {
				case <-waitDone:
				default:
					cancelFn("killed")
				}
				return
			}
			switch tag {
			case protocol.TagStdin:
				if len(payload) > 0 {
					stdinMu.Lock()
					w := stdinW
					stdinMu.Unlock()
					if w != nil {
						_, _ = w.Write(payload)
					}
				}
			case protocol.TagStdinEOF:
				closeStdinW()
			case protocol.TagSignal:
				sig := parseSignalName(string(payload))
				if sig == syscall.SIGKILL || sig == syscall.SIGTERM || sig == syscall.SIGINT {
					termReason.CompareAndSwap(nil, "killed")
				}
				proc.Signal(sig)
			}
		}
	}()

	<-waitDone
	if !revokedOrCancelled {
		resBytes, _ := json.Marshal(protocol.ExecResult{
			JobID:      jobID,
			Status:     finalStatus,
			ExitCode:   finalCode,
			DurationMs: time.Since(startedAt).Milliseconds(),
		})
		writeFrame(protocol.TagResult, resBytes)
	}
	_ = conn.Close()
	<-stdinDone
	if revokedOrCancelled {
		return "deny", string(protocol.ErrPermissionDenied)
	}
	return "ok", ""
}

func (h *Handler) handleJobsList(_ context.Context, rctx server.RequestContext, _ protocol.Request, _ *bufio.Reader, conn *noise.Conn) (string, string) {
	records := h.pt.ListForPeer(rctx.Peer.PeerID)
	summaries := make([]protocol.JobSummary, 0, len(records))
	for _, r := range records {
		s := r.Summary()
		s.Command = previewCommand(s.Command)
		summaries = append(summaries, s)
	}
	resp := protocol.JobsListResponse{OK: true, Jobs: summaries}
	// Ensure response always stays within MaxJSONLineBytes.
	for len(resp.Jobs) > 0 {
		if raw, err := json.Marshal(resp); err == nil && len(raw)+1 <= protocol.MaxJSONLineBytes {
			break
		}
		resp.Jobs = resp.Jobs[:len(resp.Jobs)-1]
	}
	_ = protocol.WriteJSONLine(conn, resp)
	return "ok", ""
}

func (h *Handler) handleJobsStatus(_ context.Context, rctx server.RequestContext, req protocol.Request, _ *bufio.Reader, conn *noise.Conn) (string, string) {
	var p protocol.JobIDParams
	if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.ID) == "" {
		writeExecErr(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, req.RequestID, "", "job id or request_id is required")
		return "error", string(protocol.ErrInvalidArgs)
	}
	rec, _, ok := h.pt.GetForPeer(rctx.Peer.PeerID, strings.TrimSpace(p.ID))
	if !ok {
		writeExecErr(conn, rctx.TargetName, protocol.ErrNotFound, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("job %q not found", p.ID))
		return "error", string(protocol.ErrNotFound)
	}
	s := rec.Summary()
	_ = protocol.WriteJSONLine(conn, protocol.JobStatusResponse{OK: true, Job: &s})
	return "ok", ""
}

func (h *Handler) handleJobsLogs(_ context.Context, rctx server.RequestContext, req protocol.Request, _ *bufio.Reader, conn *noise.Conn) (string, string) {
	var p protocol.JobLogsParams
	if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.ID) == "" {
		writeExecErr(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, req.RequestID, "", "job id or request_id is required")
		return "error", string(protocol.ErrInvalidArgs)
	}
	rec, logPath, ok := h.pt.GetForPeer(rctx.Peer.PeerID, strings.TrimSpace(p.ID))
	if !ok {
		writeExecErr(conn, rctx.TargetName, protocol.ErrNotFound, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("job %q not found", p.ID))
		return "error", string(protocol.ErrNotFound)
	}
	tail := p.TailBytes
	if tail <= 0 {
		tail = 32 * 1024
	}
	if tail > 48*1024 {
		tail = 48 * 1024
	}
	raw, truncated, err := readLogTailBytes(logPath, tail)
	if err != nil {
		writeExecErr(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, req.RequestID, rec.JobID, fmt.Sprintf("read logs: %v", err))
		return "error", string(protocol.ErrInternal)
	}
	resp := protocol.JobLogsResponse{
		OK:        true,
		JobID:     rec.JobID,
		Status:    rec.Status,
		Output:    string(raw),
		Truncated: truncated || rec.LogTruncated,
	}
	// Guarantee the JSON-escaped response fits within MaxJSONLineBytes.
	for len(resp.Output) > 0 {
		if encoded, merr := json.Marshal(resp); merr == nil && len(encoded)+1 <= protocol.MaxJSONLineBytes {
			break
		}
		trimmed, _ := utf8Tail([]byte(resp.Output), len(resp.Output)*3/4)
		if len(trimmed) == len(resp.Output) {
			trimmed = ""
		}
		resp.Output = trimmed
		resp.Truncated = true
	}
	_ = protocol.WriteJSONLine(conn, resp)
	return "ok", ""
}

func (h *Handler) handleJobsKill(ctx context.Context, rctx server.RequestContext, req protocol.Request, _ *bufio.Reader, conn *noise.Conn) (string, string) {
	var p protocol.JobIDParams
	if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.ID) == "" {
		writeExecErr(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, req.RequestID, "", "job id or request_id is required")
		return "error", string(protocol.ErrInvalidArgs)
	}
	jobQuery := strings.TrimSpace(p.ID)
	var (
		target KillTarget
		found  bool
	)
	if h.peers != nil {
		active, err := h.peers.RunIfActive(rctx.Peer.PeerID, rctx.CapturedEpoch, func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			target, found = h.pt.ResolveKillTarget(rctx.Peer.PeerID, jobQuery)
			return nil
		})
		if err != nil {
			writeExecErr(conn, rctx.TargetName, protocol.ErrCancelled, protocol.StateNotStarted, req.RequestID, "", "request cancelled")
			return "error", string(protocol.ErrCancelled)
		}
		if !active {
			writeExecErr(conn, rctx.TargetName, protocol.ErrPermissionDenied, protocol.StateNotStarted, req.RequestID, "", "peer authorization is no longer active")
			return "deny", string(protocol.ErrPermissionDenied)
		}
	} else {
		if ctx.Err() != nil {
			writeExecErr(conn, rctx.TargetName, protocol.ErrCancelled, protocol.StateNotStarted, req.RequestID, "", "request cancelled")
			return "error", string(protocol.ErrCancelled)
		}
		target, found = h.pt.ResolveKillTarget(rctx.Peer.PeerID, jobQuery)
	}
	if !found {
		writeExecErr(conn, rctx.TargetName, protocol.ErrNotFound, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("job %q not found", p.ID))
		return "error", string(protocol.ErrNotFound)
	}
	rec := h.pt.ExecuteKill(target)
	s := rec.Summary()
	_ = protocol.WriteJSONLine(conn, protocol.JobStatusResponse{OK: true, Job: &s})
	return "ok", ""
}

func previewCommand(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	out := make([]string, len(argv))
	for i, arg := range argv {
		if len(arg) > jobCommandPreviewBytes {
			out[i] = strings.TrimSpace(string(bytes.ToValidUTF8([]byte(arg[:jobCommandPreviewBytes]), nil))) + "..."
		} else {
			out[i] = arg
		}
	}
	return out
}

func writeExecErr(conn *noise.Conn, targetName string, code protocol.ErrorCode, state protocol.ExecutionState, reqID, jobID, msg string) {
	_ = protocol.WriteJSONLine(conn, protocol.BasicResponse{
		OK: false,
		Error: &protocol.ErrorDetail{
			Code:           code,
			Target:         targetName,
			ExecutionState: state,
			RequestID:      reqID,
			JobID:          jobID,
			Message:        msg,
		},
	})
}
