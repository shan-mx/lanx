package exec

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/creack/pty"
	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/server"
)

func (h *Handler) handlePTY(ctx context.Context, rctx server.RequestContext, req protocol.Request, br *bufio.Reader, conn *noise.Conn) (string, string) {
	var params protocol.PTYParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeExecErr(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("invalid exec.pty parameters: %v", err))
			return "error", string(protocol.ErrInvalidArgs)
		}
	}
	if params.Cols == 0 {
		params.Cols = 80
	}
	if params.Rows == 0 {
		params.Rows = 24
	}
	if params.Term == "" {
		params.Term = "xterm-256color"
	}

	argv := params.Argv
	if len(argv) == 0 {
		// Launch the user's real login shell so interactive sessions behave like SSH.
		argv = []string{loginShell(), "-l"}
	}

	resolvedCwd, err := resolveCwd(params.Cwd)
	if err != nil {
		writeExecErr(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, req.RequestID, "", err.Error())
		return "error", string(protocol.ErrInvalidArgs)
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = resolvedCwd
	cmd.Env = append(os.Environ(), "TERM="+params.Term, "PATH="+commandPath())

	var (
		ptmx     *os.File
		active   = true
		startErr error
	)
	if h.peers != nil {
		active, startErr = h.peers.RunIfActive(rctx.Peer.PeerID, rctx.CapturedEpoch, func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var err error
			ptmx, err = pty.StartWithSize(cmd, &pty.Winsize{Cols: params.Cols, Rows: params.Rows})
			return err
		})
	} else {
		ptmx, startErr = pty.StartWithSize(cmd, &pty.Winsize{Cols: params.Cols, Rows: params.Rows})
	}
	if !active {
		writeExecErr(conn, rctx.TargetName, protocol.ErrPermissionDenied, protocol.StateNotStarted, req.RequestID, "", "peer authorization revoked before PTY start")
		return "deny", string(protocol.ErrPermissionDenied)
	}
	if startErr != nil {
		writeExecErr(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, req.RequestID, "", fmt.Sprintf("start pty: %v", startErr))
		return "error", string(protocol.ErrInternal)
	}

	sessionID := newJobID("pty")
	startedAt := time.Now().UTC()
	proc := newManagedProc(cmd.Process.Pid)

	var closeOnce sync.Once
	closePTY := func() {
		closeOnce.Do(func() {
			_ = ptmx.Close()
		})
	}
	defer closePTY()

	h.pt.RegisterPTY(sessionID, rctx.Peer.PeerID, proc, closePTY)
	defer h.pt.UnregisterPTY(sessionID)

	stopCancel := context.AfterFunc(ctx, func() {
		closePTY()
		proc.Terminate()
		_ = conn.Close()
	})
	defer stopCancel()

	if err := protocol.WriteJSONLine(conn, protocol.ExecReady{
		OK:    true,
		JobID: sessionID,
	}); err != nil {
		closePTY()
		go proc.Terminate()
		_ = cmd.Wait()
		proc.markExited()
		return "error", string(protocol.ErrConnectionLost)
	}

	var writeMu sync.Mutex
	writeFrame := func(tag byte, payload []byte) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = protocol.WriteTLV(conn, tag, payload)
	}

	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				writeFrame(protocol.TagStdout, buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	go func() {
		for {
			tag, payload, err := protocol.ReadTLV(br, protocol.MaxTLVPayloadBytes)
			if err != nil {
				closePTY()
				proc.Terminate()
				return
			}
			switch tag {
			case protocol.TagStdin:
				if len(payload) > 0 {
					_, _ = ptmx.Write(payload)
				}
			case protocol.TagStdinEOF:
				closePTY()
				proc.Terminate()
				return
			case protocol.TagSignal:
				var sigMsg protocol.PTYSignal
				if json.Unmarshal(payload, &sigMsg) == nil {
					switch sigMsg.Type {
					case "resize":
						if sigMsg.Cols > 0 && sigMsg.Rows > 0 {
							_ = pty.Setsize(ptmx, &pty.Winsize{Cols: sigMsg.Cols, Rows: sigMsg.Rows})
						}
					case "signal":
						proc.Signal(parseSignalName(sigMsg.Sig))
					}
				} else {
					proc.Signal(parseSignalName(string(payload)))
				}
			}
		}
	}()

	<-outDone
	waitErr := cmd.Wait()
	proc.markExited()
	exitCode, status := exitCodeFromErr(waitErr)
	resBytes, _ := json.Marshal(protocol.ExecResult{
		JobID:      sessionID,
		Status:     status,
		ExitCode:   exitCode,
		DurationMs: time.Since(startedAt).Milliseconds(),
	})
	writeFrame(protocol.TagResult, resBytes)
	return "ok", ""
}
