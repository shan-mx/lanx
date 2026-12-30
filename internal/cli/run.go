package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/shan-mx/lanx/internal/client"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	maxScriptBytes      = 48 << 10
	maxJSONCaptureBytes = 4 << 20
)

type boundedBuffer struct {
	limit     int
	buf       bytes.Buffer
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = b.buf.Write(p[:rem])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func newRunCmd(a *app) *cobra.Command {
	var (
		explicitAddr string
		cwd          string
		requestID    string
		timeoutRaw   string
		detach       bool
		noStdin      bool
		shellMode    bool
		login        bool
		scriptFile   string
		envPairs     []string
	)

	cmd := &cobra.Command{
		Use:   "run [flags] <device> <command> [args...]",
		Short: "Execute a command or script on a paired target host",
		Long: `Execute a command on a paired target host.

All local flags must appear before <device>. Everything after <device> is
forwarded literally to the remote command without local flag parsing.

Examples:
  lanx run macbook uname -a
  lanx run --timeout 30s macbook git status --short
  lanx run -s macbook 'ls -la | head -n 5'
  lanx run -l -s macbook 'command -v uv'
  lanx run -f ./build.sh macbook
  lanx run -d --request-id build-1 macbook make -j8`,
		RunE: func(cmd *cobra.Command, args []string) error {
			timeoutSet := cmd.Flags().Changed("timeout")
			return runExec(a, runOpts{
				explicitAddr: explicitAddr,
				cwd:          cwd,
				requestID:    requestID,
				timeoutRaw:   timeoutRaw,
				timeoutSet:   timeoutSet,
				detach:       detach,
				noStdin:      noStdin,
				shellMode:    shellMode,
				login:        login,
				scriptFile:   scriptFile,
				envPairs:     envPairs,
				args:         args,
			})
		},
	}

	// Stop parsing flags at the first positional argument (<device>).
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVar(&explicitAddr, "addr", "", "explicit host:port to connect to directly without discovery fallback")
	cmd.Flags().StringVar(&cwd, "cwd", "", "remote working directory")
	cmd.Flags().StringVar(&requestID, "request-id", "", "idempotency key for deduplicating retries")
	cmd.Flags().StringVar(&timeoutRaw, "timeout", "", "execution timeout in seconds or Go duration (0 disables; default $LANX_DEFAULT_TIMEOUT)")
	cmd.Flags().BoolVarP(&detach, "detach", "d", false, "run detached under target daemon and return immediately")
	cmd.Flags().BoolVarP(&noStdin, "no-stdin", "n", false, "do not forward local stdin")
	cmd.Flags().BoolVarP(&shellMode, "shell", "s", false, "run a single shell expression via /bin/sh -c (or login shell with -l)")
	cmd.Flags().BoolVarP(&login, "login", "l", false, "invoke target user's login shell (requires -s or -f)")
	cmd.Flags().StringVarP(&scriptFile, "script-file", "f", "", "send local script file (or '-' for stdin) as shell text (max 48 KiB)")
	cmd.Flags().StringArrayVar(&envPairs, "env", nil, "set remote environment variable KEY=VALUE (repeatable)")

	return cmd
}

type runOpts struct {
	explicitAddr string
	cwd          string
	requestID    string
	timeoutRaw   string
	timeoutSet   bool
	detach       bool
	noStdin      bool
	shellMode    bool
	login        bool
	scriptFile   string
	envPairs     []string
	args         []string
}

func runExec(a *app, o runOpts) error {
	if len(o.args) == 0 {
		return a.emitError("run", &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "usage: lanx run [flags] <device> <argv...> | lanx run [flags] -s <device> <expr> | lanx run [flags] -f <path|-> <device>",
		})
	}
	targetSlug := o.args[0]
	cmdArgs := o.args[1:]

	if o.scriptFile != "" && o.shellMode {
		return a.emitError("run", &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "-f/--script-file and -s/--shell cannot be combined",
		})
	}
	if o.login && !o.shellMode && o.scriptFile == "" {
		return a.emitError("run", &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "-l/--login requires -s/--shell or -f/--script-file",
		})
	}

	envMap := make(map[string]string, len(o.envPairs))
	for _, pair := range o.envPairs {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" {
			return a.emitError("run", &protocol.ErrorDetail{
				Code:    protocol.ErrInvalidArgs,
				Message: fmt.Sprintf("invalid --env %q (expected KEY=VALUE)", pair),
			})
		}
		envMap[k] = v
	}

	timeoutSec := 0
	if o.timeoutSet {
		sec, err := parseTimeoutSeconds(o.timeoutRaw)
		if err != nil {
			return a.emitError("run", &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: err.Error()})
		}
		timeoutSec = sec
	} else if val := os.Getenv("LANX_DEFAULT_TIMEOUT"); val != "" {
		sec, err := parseTimeoutSeconds(val)
		if err != nil {
			return a.emitError("run", &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: "LANX_DEFAULT_TIMEOUT: " + err.Error()})
		}
		timeoutSec = sec
	}

	mode := "argv"
	var (
		argv     []string
		shellCmd string
	)
	switch {
	case o.scriptFile != "":
		if len(cmdArgs) > 0 {
			return a.emitError("run", &protocol.ErrorDetail{
				Code:    protocol.ErrInvalidArgs,
				Message: "unexpected command arguments when using -f/--script-file",
			})
		}
		script, err := readScript(o.scriptFile, a.stdin)
		if err != nil {
			return a.emitError("run", &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: err.Error()})
		}
		mode = "shell"
		shellCmd = script
		if o.scriptFile == "-" {
			o.noStdin = true
		}
	case o.shellMode:
		if len(cmdArgs) != 1 || strings.TrimSpace(cmdArgs[0]) == "" {
			return a.emitError("run", &protocol.ErrorDetail{
				Code:    protocol.ErrInvalidArgs,
				Message: "-s/--shell requires exactly one shell expression argument after <device>",
			})
		}
		mode = "shell"
		shellCmd = cmdArgs[0]
	default:
		if len(cmdArgs) == 0 {
			return a.emitError("run", &protocol.ErrorDetail{
				Code:    protocol.ErrInvalidArgs,
				Message: "command arguments are required after <device>",
			})
		}
		argv = cmdArgs
	}

	reqID := o.requestID
	if reqID == "" {
		reqID = client.RandomRequestID()
	}

	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("run", err)
	}

	stdinOpen := false
	if !o.detach && !o.noStdin && a.stdin != nil {
		if f, ok := a.stdin.(*os.File); ok {
			if !term.IsTerminal(int(f.Fd())) {
				stdinOpen = true
			}
		} else {
			stdinOpen = true
		}
	}

	paramsRaw, err := json.Marshal(protocol.ExecParams{
		Mode:       mode,
		Argv:       argv,
		ShellCmd:   shellCmd,
		Login:      o.login,
		Cwd:        o.cwd,
		Env:        envMap,
		TimeoutSec: timeoutSec,
		Detach:     o.detach,
		StdinOpen:  stdinOpen,
	})
	if err != nil {
		return a.emitError("run", err)
	}

	reqEnvelope := protocol.Request{
		Method:    protocol.MethodExecRun,
		RequestID: reqID,
		Params:    paramsRaw,
	}
	if rawReq, merr := json.Marshal(reqEnvelope); merr != nil {
		return a.emitError("run", merr)
	} else if len(rawReq)+1 > protocol.MaxJSONLineBytes {
		return a.emitError("run", &protocol.ErrorDetail{
			Code:           protocol.ErrInvalidArgs,
			ExecutionState: protocol.StateNotStarted,
			Message:        fmt.Sprintf("encoded request exceeds 64 KiB wire limit (%d bytes); transfer large scripts with 'lanx cp'", len(rawReq)+1),
		})
	}

	dialCtx, cancelDial := context.WithTimeout(context.Background(), client.DefaultDialTimeout)
	res, err := client.DialTarget(dialCtx, home, targetSlug, o.explicitAddr)
	cancelDial()
	if err != nil {
		return a.emitError("run", err)
	}
	defer res.Conn.Close()

	br := bufio.NewReader(res.Conn)
	var ready protocol.ExecReady
	if err := client.RPCJSONLine(res.Conn, br, reqEnvelope, &ready, res.Device.Slug, reqID, protocol.StateUnknown); err != nil {
		return a.emitError("run", err)
	}
	if !ready.OK {
		if ready.Error != nil {
			return a.emitError("run", ready.Error)
		}
		return a.emitError("run", &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, RequestID: reqID, Message: "remote execution rejected"})
	}

	if ready.Deduplicated || o.detach {
		data := map[string]any{
			"job_id":       ready.JobID,
			"request_id":   reqID,
			"status":       ready.Status,
			"deduplicated": ready.Deduplicated,
		}
		exitCode := 0
		if ready.ExitCode != nil {
			data["exit_code"] = *ready.ExitCode
			if ready.Deduplicated && !o.detach {
				exitCode = *ready.ExitCode
			}
		}
		if a.jsonOut {
			return a.emitSuccessWithExit("run", res.Device.Slug, "lan", data, exitCode)
		}
		if ready.Deduplicated {
			_, _ = fmt.Fprintf(a.stdout, "Deduplicated existing job %s (status=%s)\n", ready.JobID, ready.Status)
		} else {
			_, _ = fmt.Fprintf(a.stdout, "Started detached job %s on %s\n", ready.JobID, res.Device.Slug)
		}
		if exitCode != 0 {
			return &exitError{code: exitCode, printed: true}
		}
		return nil
	}

	// Foreground streaming: forward local signals and stdin until TagResult arrives.
	var writeMu sync.Mutex
	sendTLV := func(tag byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return protocol.WriteTLV(res.Conn, tag, payload)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	stopSig := make(chan struct{})
	defer func() {
		close(stopSig)
		signal.Stop(sigCh)
	}()
	go func() {
		for {
			select {
			case sig := <-sigCh:
				name := "TERM"
				if sig == os.Interrupt {
					name = "INT"
				}
				_ = sendTLV(protocol.TagSignal, []byte(name))
			case <-stopSig:
				return
			}
		}
	}()

	if stdinOpen {
		go func() {
			buf := make([]byte, 32*1024)
			for {
				n, rerr := a.stdin.Read(buf)
				if n > 0 {
					if werr := sendTLV(protocol.TagStdin, buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					_ = sendTLV(protocol.TagStdinEOF, nil)
					return
				}
			}
		}()
	}

	outBuf := boundedBuffer{limit: maxJSONCaptureBytes}
	errBuf := boundedBuffer{limit: maxJSONCaptureBytes}

	for {
		tag, payload, err := protocol.ReadTLV(br, protocol.MaxTLVPayloadBytes)
		if err != nil {
			return a.emitError("run", &protocol.ErrorDetail{
				Code:           protocol.ErrConnectionLost,
				Target:         res.Device.Slug,
				ExecutionState: protocol.StateUnknown,
				RequestID:      reqID,
				JobID:          ready.JobID,
				Message:        fmt.Sprintf("connection lost while command running: %v", err),
				Next:           fmt.Sprintf("inspect 'lanx jobs status %s %s' or 'lanx jobs logs %s %s'.", res.Device.Slug, ready.JobID, res.Device.Slug, ready.JobID),
			})
		}
		switch tag {
		case protocol.TagStdout:
			if a.jsonOut {
				_, _ = outBuf.Write(payload)
			} else {
				_, _ = a.stdout.Write(payload)
			}
		case protocol.TagStderr:
			if a.jsonOut {
				_, _ = errBuf.Write(payload)
			} else {
				_, _ = a.stderr.Write(payload)
			}
		case protocol.TagResult:
			var result protocol.ExecResult
			if uerr := json.Unmarshal(payload, &result); uerr != nil {
				return a.emitError("run", uerr)
			}
			if a.jsonOut {
				data := map[string]any{
					"job_id":      result.JobID,
					"request_id":  reqID,
					"status":      result.Status,
					"exit_code":   result.ExitCode,
					"duration_ms": result.DurationMs,
					"stdout":      outBuf.buf.String(),
					"stderr":      errBuf.buf.String(),
				}
				if outBuf.truncated {
					data["stdout_truncated"] = true
				}
				if errBuf.truncated {
					data["stderr_truncated"] = true
				}
				if !utf8.Valid(outBuf.buf.Bytes()) {
					data["stdout_non_utf8"] = true
				}
				if !utf8.Valid(errBuf.buf.Bytes()) {
					data["stderr_non_utf8"] = true
				}
				return a.emitSuccessWithExit("run", res.Device.Slug, "lan", data, result.ExitCode)
			}
			if result.ExitCode != 0 {
				return &exitError{code: result.ExitCode, printed: true}
			}
			return nil
		}
	}
}

func readScript(path string, stdin io.Reader) (string, error) {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		stdin = f
	}
	if stdin == nil {
		return "", fmt.Errorf("missing script input")
	}
	b, err := io.ReadAll(io.LimitReader(stdin, maxScriptBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxScriptBytes {
		return "", fmt.Errorf("script exceeds 48 KiB; transfer it with 'lanx cp'")
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 || len(bytes.TrimSpace(b)) == 0 {
		return "", fmt.Errorf("script must be non-empty UTF-8 text without NUL bytes")
	}
	return string(b), nil
}

func parseTimeoutSeconds(s string) (int, error) {
	s = strings.TrimSpace(s)
	if sec, err := strconv.Atoi(s); err == nil {
		if sec < 0 {
			return 0, fmt.Errorf("invalid timeout %q (must be >= 0)", s)
		}
		return sec, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d%time.Second != 0 {
		return 0, fmt.Errorf("invalid timeout %q (expected non-negative integer seconds or whole-second duration like 30s, 15m)", s)
	}
	return int(d / time.Second), nil
}
