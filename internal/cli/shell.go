package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/shan-mx/lanx/internal/client"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func newShellCmd(a *app) *cobra.Command {
	var (
		explicitAddr string
		cwd          string
	)
	cmd := &cobra.Command{
		Use:   "shell <device>",
		Short: "Open an interactive login PTY shell on a paired target host (~. closes session)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return runShell(a, args[0], explicitAddr, cwd)
		},
	}
	cmd.Flags().StringVar(&explicitAddr, "addr", "", "explicit host:port to connect to directly")
	cmd.Flags().StringVar(&cwd, "cwd", "", "initial remote working directory")
	return cmd
}

func runShell(a *app, targetSlug, explicitAddr, cwd string) error {
	if a.jsonOut {
		return a.emitError("shell", &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "lanx shell is interactive and does not support --json (use 'lanx run --json' instead)",
		})
	}

	inFile, isFile := a.stdin.(*os.File)
	if !isFile || !term.IsTerminal(int(inFile.Fd())) {
		return a.emitError("shell", &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "lanx shell requires an interactive TTY",
			Next:    "use 'lanx run <device> <command...>' for non-interactive commands.",
		})
	}
	fd := int(inFile.Fd())

	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("shell", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), client.DefaultDialTimeout)
	res, err := client.DialTarget(ctx, home, targetSlug, explicitAddr)
	cancel()
	if err != nil {
		return a.emitError("shell", err)
	}
	defer res.Conn.Close()

	cols, rows, err := term.GetSize(fd)
	if err != nil || cols <= 0 || rows <= 0 {
		cols, rows = 80, 24
	}
	termEnv := os.Getenv("TERM")
	if termEnv == "" {
		termEnv = "xterm-256color"
	}
	paramsRaw, _ := json.Marshal(protocol.PTYParams{
		Cols: uint16(cols),
		Rows: uint16(rows),
		Term: termEnv,
		Cwd:  cwd,
	})

	reqID := client.RandomRequestID()
	br := bufio.NewReader(res.Conn)
	var ready protocol.ExecReady
	if err := client.RPCJSONLine(res.Conn, br, protocol.Request{
		Method:    protocol.MethodExecPTY,
		RequestID: reqID,
		Params:    paramsRaw,
	}, &ready, res.Device.Slug, reqID, protocol.StateUnknown); err != nil {
		return a.emitError("shell", err)
	}
	if !ready.OK {
		if ready.Error != nil {
			return a.emitError("shell", ready.Error)
		}
		return a.emitError("shell", &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "failed to open remote PTY"})
	}

	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return a.emitError("shell", err)
	}
	var restoreOnce sync.Once
	restoreTTY := func() {
		restoreOnce.Do(func() {
			_ = term.Restore(fd, oldState)
		})
	}
	defer restoreTTY()

	var writeMu sync.Mutex
	sendTLV := func(tag byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return protocol.WriteTLV(res.Conn, tag, payload)
	}

	winchCh := make(chan os.Signal, 4)
	signal.Notify(winchCh, syscall.SIGWINCH)
	termSigCh := make(chan os.Signal, 4)
	signal.Notify(termSigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	stopCh := make(chan struct{})
	var caughtSig atomic.Int32
	defer func() {
		close(stopCh)
		signal.Stop(winchCh)
		signal.Stop(termSigCh)
	}()
	go func() {
		for {
			select {
			case <-stopCh:
				return
			case <-winchCh:
				if c, r, err := term.GetSize(fd); err == nil && c > 0 && r > 0 {
					msg, _ := json.Marshal(protocol.PTYSignal{Type: "resize", Cols: uint16(c), Rows: uint16(r)})
					_ = sendTLV(protocol.TagSignal, msg)
				}
			case sig := <-termSigCh:
				if s, ok := sig.(syscall.Signal); ok {
					caughtSig.Store(int32(s))
				} else {
					caughtSig.Store(int32(syscall.SIGTERM))
				}
				restoreTTY()
				_ = sendTLV(protocol.TagStdinEOF, nil)
				_ = res.Conn.Close()
				return
			}
		}
	}()

	// Local stdin pump with SSH-style `~.` escape immediately after newline.
	disconnectedLocal := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		atLineStart := true
		pendingTilde := false
		for {
			n, rerr := inFile.Read(buf)
			if n > 0 {
				var flush []byte
				for _, b := range buf[:n] {
					if pendingTilde {
						pendingTilde = false
						if b == '.' {
							if len(flush) > 0 {
								_ = sendTLV(protocol.TagStdin, flush)
							}
							_ = sendTLV(protocol.TagStdinEOF, nil)
							close(disconnectedLocal)
							_ = res.Conn.Close()
							return
						}
						flush = append(flush, '~')
						atLineStart = false
						if b == '~' {
							pendingTilde = true
							continue
						}
					} else if atLineStart && b == '~' {
						pendingTilde = true
						atLineStart = false
						continue
					}
					flush = append(flush, b)
					atLineStart = b == '\r' || b == '\n'
				}
				if len(flush) > 0 {
					if werr := sendTLV(protocol.TagStdin, flush); werr != nil {
						return
					}
				}
			}
			if rerr != nil {
				_ = sendTLV(protocol.TagStdinEOF, nil)
				return
			}
		}
	}()

	for {
		tag, payload, err := protocol.ReadTLV(br, protocol.MaxTLVPayloadBytes)
		if err != nil {
			restoreTTY()
			if s := caughtSig.Load(); s != 0 {
				return &exitError{code: 128 + int(s), printed: true}
			}
			select {
			case <-disconnectedLocal:
				_, _ = fmt.Fprintf(a.stderr, "\r\nConnection to %s closed.\r\n", res.Device.Slug)
				return nil
			default:
				return a.emitError("shell", &protocol.ErrorDetail{
					Code:    protocol.ErrConnectionLost,
					Target:  res.Device.Slug,
					Message: fmt.Sprintf("remote shell connection lost: %v", err),
				})
			}
		}
		switch tag {
		case protocol.TagStdout, protocol.TagStderr:
			_, _ = a.stdout.Write(payload)
		case protocol.TagResult:
			restoreTTY()
			var result protocol.ExecResult
			_ = json.Unmarshal(payload, &result)
			if result.ExitCode != 0 {
				return &exitError{code: result.ExitCode, printed: true}
			}
			return nil
		}
	}
}
