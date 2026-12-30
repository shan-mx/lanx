package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shan-mx/lanx/internal/cli"
	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/daemon"
)

func startDaemon(t *testing.T, home, name, listenAddr string) (*daemon.Daemon, func()) {
	t.Helper()
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	d, err := daemon.New(daemon.Config{
		Home:       home,
		ListenAddr: listenAddr,
		Name:       name,
		EnableMDNS: false,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- d.Run(ctx, func([]string) { close(ready) })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("daemon exited before ready: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for daemon ready")
	}
	return d, func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("daemon shutdown error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for daemon shutdown")
		}
	}
}

func runCLI(stdin io.Reader, args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := cli.Execute(args, stdin, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func pairTarget(t *testing.T, targetHome, ctrlHome, slug string) {
	t.Helper()
	pr, pw := io.Pipe()
	invDone := make(chan int, 1)
	go func() {
		var errBuf bytes.Buffer
		code := cli.Execute([]string{"--home", targetHome, "--json", "pair", "invite", "--auto-approve"}, nil, pw, &errBuf)
		_ = pw.Close()
		invDone <- code
	}()

	sc := bufio.NewScanner(pr)
	if !sc.Scan() {
		t.Fatal("failed to read invite event")
	}
	var ev control.PairEvent
	if err := json.Unmarshal(sc.Bytes(), &ev); err != nil || ev.InviteToken == "" {
		t.Fatalf("bad invite event %q: %v", sc.Text(), err)
	}
	// Drain remaining invite output in background so target finishes cleanly.
	go func() { _, _ = io.Copy(io.Discard, pr) }()

	joinArgs := []string{"--home", ctrlHome, "--json", "pair", "join", "--stdin"}
	if slug != "" {
		joinArgs = append(joinArgs, "--slug", slug)
	}
	code, out, errOut := runCLI(strings.NewReader(ev.InviteToken+"\n"), joinArgs...)
	if code != 0 {
		t.Fatalf("pair join failed (%d): out=%s err=%s", code, out, errOut)
	}
	if invCode := <-invDone; invCode != 0 {
		t.Fatalf("pair invite exited with %d", invCode)
	}
}

func TestPairingStatusAndRevocation(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	_, stop := startDaemon(t, targetHome, "workstation", "")
	defer stop()

	pairTarget(t, targetHome, ctrlHome, "workstation")

	code, out, errOut := runCLI(nil, "--home", ctrlHome, "--json", "status", "workstation")
	if code != 0 || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("status failed (%d): out=%s err=%s", code, out, errOut)
	}

	// Revoke controller on target and verify immediate rejection.
	code, out, errOut = runCLI(nil, "--home", targetHome, "--json", "peers", "list")
	if code != 0 {
		t.Fatalf("peers list failed (%d): %s %s", code, out, errOut)
	}
	var env struct {
		Data []struct {
			PeerID string `json:"peer_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || len(env.Data) != 1 {
		t.Fatalf("unexpected peers list: %s", out)
	}

	code, out, errOut = runCLI(nil, "--home", targetHome, "--json", "peers", "revoke", env.Data[0].PeerID)
	if code != 0 {
		t.Fatalf("peers revoke failed (%d): %s %s", code, out, errOut)
	}

	code, _, _ = runCLI(nil, "--home", ctrlHome, "--json", "status", "workstation")
	if code == 0 {
		t.Fatal("expected revoked controller status call to fail")
	}
}

func TestRunArgvPassthroughAndJSONExitCode(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	_, stop := startDaemon(t, targetHome, "worker", "")
	defer stop()
	pairTarget(t, targetHome, ctrlHome, "worker")

	// Flags after <device> must pass untouched to remote command (SetInterspersed(false)).
	code, out, errOut := runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "worker", "echo", "--help", "--json", "--home", "-s", "-f", "--timeout")
	if code != 0 {
		t.Fatalf("run passthrough failed (%d): out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, `--help --json --home -s -f --timeout`) {
		t.Fatalf("remote flags were mangled: %s", out)
	}

	// Non-zero remote exit code must propagate in --json mode while ok remains true.
	code, out, _ = runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "-s", "worker", "echo fail >&2; exit 7")
	if code != 7 {
		t.Fatalf("expected exit code 7 in --json mode, got %d (out=%s)", code, out)
	}
	if !strings.Contains(out, `"ok":true`) || !strings.Contains(out, `"exit_code":7`) {
		t.Fatalf("unexpected json envelope: %s", out)
	}

	// Script via stdin (-f -) and pipe stdin.
	code, out, errOut = runCLI(strings.NewReader("echo from-script\n"), "--home", ctrlHome, "--json", "run", "-f", "-", "worker")
	if code != 0 || !strings.Contains(out, "from-script") {
		t.Fatalf("script -f - failed (%d): %s %s", code, out, errOut)
	}
	code, out, errOut = runCLI(strings.NewReader("hello"), "--home", ctrlHome, "--json", "run", "-s", "worker", "tr a-z A-Z")
	if code != 0 || !strings.Contains(out, "HELLO") {
		t.Fatalf("stdin pipe failed (%d): %s %s", code, out, errOut)
	}
}

func TestJobsDedupConflictAndRestart(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	d, stop := startDaemon(t, targetHome, "worker", "")
	addr := d.LANAddrs()[0]
	pairTarget(t, targetHome, ctrlHome, "worker")

	code, out, errOut := runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "--request-id", "req-1", "worker", "echo", "first")
	if code != 0 || !strings.Contains(out, "first") {
		t.Fatalf("initial run failed (%d): %s %s", code, out, errOut)
	}

	// Restart daemon on the same port and verify persisted jobs survive.
	stop()
	_, stop = startDaemon(t, targetHome, "worker", addr)
	defer stop()

	// Exact same command with same request_id deduplicates cleanly.
	code, out, errOut = runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "--request-id", "req-1", "worker", "echo", "first")
	if code != 0 || !strings.Contains(out, `"deduplicated":true`) {
		t.Fatalf("expected deduplication (%d): %s %s", code, out, errOut)
	}

	// Different command with same request_id must return REQUEST_ID_CONFLICT.
	code, out, _ = runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "--request-id", "req-1", "worker", "echo", "different")
	if code == 0 || !strings.Contains(out, "REQUEST_ID_CONFLICT") {
		t.Fatalf("expected REQUEST_ID_CONFLICT, got code=%d out=%s", code, out)
	}

	// Detached job + jobs status/logs/kill.
	code, out, errOut = runCLI(nil, "--home", ctrlHome, "--json", "run", "-d", "-s", "worker", "echo detached-ok; sleep 30")
	if code != 0 {
		t.Fatalf("detached run failed (%d): %s %s", code, out, errOut)
	}
	var started struct {
		Data struct {
			JobID string `json:"job_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(out), &started)
	if started.Data.JobID == "" {
		t.Fatalf("missing job_id in %s", out)
	}

	time.Sleep(150 * time.Millisecond)
	code, out, _ = runCLI(nil, "--home", ctrlHome, "--json", "jobs", "logs", "worker", started.Data.JobID)
	if code != 0 || !strings.Contains(out, "detached-ok") {
		t.Fatalf("jobs logs failed (%d): %s", code, out)
	}
	code, out, _ = runCLI(nil, "--home", ctrlHome, "--json", "jobs", "kill", "worker", started.Data.JobID)
	if code != 0 || !strings.Contains(out, `"status":"killed"`) {
		t.Fatalf("jobs kill failed (%d): %s", code, out)
	}
}

func TestFileTransferAndNoClobber(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	_, stop := startDaemon(t, targetHome, "worker", "")
	defer stop()
	pairTarget(t, targetHome, ctrlHome, "worker")

	srcFile := filepath.Join(t.TempDir(), "payload.bin")
	payload := bytes.Repeat([]byte{0x00, 0x01, 0xfe, 0xff, 'A', 'Z'}, 16*1024)
	if err := os.WriteFile(srcFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	remoteFile := filepath.Join(t.TempDir(), "sub", "uploaded.bin")

	code, out, errOut := runCLI(nil, "--home", ctrlHome, "--json", "cp", srcFile, "worker:"+remoteFile)
	if code != 0 || !strings.Contains(out, `"direction":"upload"`) {
		t.Fatalf("upload failed (%d): %s %s", code, out, errOut)
	}
	gotBytes, err := os.ReadFile(remoteFile)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("uploaded content mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// -n must refuse overwriting existing file.
	code, out, _ = runCLI(nil, "--home", ctrlHome, "--json", "cp", "-n", srcFile, "worker:"+remoteFile)
	if code == 0 || !strings.Contains(out, "ALREADY_EXISTS") {
		t.Fatalf("expected ALREADY_EXISTS with -n, got code=%d out=%s", code, out)
	}

	// Download back and verify byte-for-byte equality.
	dlFile := filepath.Join(t.TempDir(), "downloaded.bin")
	code, out, errOut = runCLI(nil, "--home", ctrlHome, "--json", "cp", "worker:"+remoteFile, dlFile)
	if code != 0 || !strings.Contains(out, `"direction":"download"`) {
		t.Fatalf("download failed (%d): %s %s", code, out, errOut)
	}
	gotDL, err := os.ReadFile(dlFile)
	if err != nil || !bytes.Equal(gotDL, payload) {
		t.Fatalf("downloaded content mismatch: err=%v", err)
	}
}

func TestPersistentForwardWithControlOnlyDaemon(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	_, stopTarget := startDaemon(t, targetHome, "gpu-box", "")
	defer stopTarget()
	pairTarget(t, targetHome, ctrlHome, "gpu-box")

	// Local echo service simulating a target loopback service (e.g., local LLM server).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	remotePort := echoLn.Addr().(*net.TCPAddr).Port

	// Pick a free local port.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	// Start controller daemon with --listen none (control + forwards only, no inbound LAN port).
	_, stopCtrl := startDaemon(t, ctrlHome, "ctrl", "none")
	defer stopCtrl()

	spec := fmt.Sprintf("%d:%d", localPort, remotePort)
	code, out, errOut := runCLI(nil, "--home", ctrlHome, "--json", "forward", "add", "gpu-box", spec)
	if code != 0 || !strings.Contains(out, `"state":"listening"`) {
		t.Fatalf("forward add failed (%d): %s %s", code, out, errOut)
	}

	// Connect through the forwarded loopback port and test half-close echo.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial forwarded port: %v", err)
	}
	if _, err := conn.Write([]byte("lanx-forward-ok")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	echoed, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(echoed) != "lanx-forward-ok" {
		t.Fatalf("echo mismatch: got %q err=%v", echoed, err)
	}

	code, out, errOut = runCLI(nil, "--home", ctrlHome, "--json", "forward", "remove", fmt.Sprintf("%d", localPort))
	if code != 0 {
		t.Fatalf("forward remove failed (%d): %s %s", code, out, errOut)
	}
}

func TestSubprocessBinaryE2E(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "lanx")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/lanx")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	targetHome, ctrlHome := t.TempDir(), t.TempDir()

	// Check version & skills get on compiled binary.
	out, err := exec.Command(binPath, "--json", "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"ok":true`) {
		t.Fatalf("binary version failed: %v %s", err, out)
	}
	out, err = exec.Command(binPath, "skills", "get").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "lanx") {
		t.Fatalf("binary skills get failed: %v %s", err, out)
	}

	// Start real daemon subprocess and shut it down cleanly via SIGINT.
	dCtx, dCancel := context.WithCancel(context.Background())
	defer dCancel()
	dCmd := exec.CommandContext(dCtx, binPath, "--home", targetHome, "daemon", "--listen", "127.0.0.1:0", "--no-mdns", "--name", "sub-host")
	stdout, err := dCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := dCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = dCmd.Process.Signal(os.Interrupt)
		_ = dCmd.Wait()
	}()

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || !strings.Contains(line, "lanx daemon listening") {
		t.Fatalf("unexpected daemon startup line: %q err=%v", line, err)
	}

	// Verify daemon status over real Unix socket from a separate subprocess.
	out, err = exec.Command(binPath, "--home", targetHome, "--json", "daemon", "status").CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"running":true`) {
		t.Fatalf("daemon status failed: %v %s", err, out)
	}

	// Pair and run a real command across two independent OS processes.
	invCmd := exec.Command(binPath, "--home", targetHome, "--json", "pair", "invite", "--auto-approve")
	invOut, err := invCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := invCmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(invOut)
	if !sc.Scan() {
		t.Fatal("failed to read subprocess invite")
	}
	var ev control.PairEvent
	if err := json.Unmarshal(sc.Bytes(), &ev); err != nil || ev.InviteToken == "" {
		t.Fatalf("bad invite: %s", sc.Text())
	}
	go func() { _, _ = io.Copy(io.Discard, invOut) }()

	joinCmd := exec.Command(binPath, "--home", ctrlHome, "--json", "pair", "join", "--stdin", "--slug", "sub-host")
	joinCmd.Stdin = strings.NewReader(ev.InviteToken + "\n")
	if jout, err := joinCmd.CombinedOutput(); err != nil {
		t.Fatalf("subprocess pair join failed: %v %s", err, jout)
	}
	if err := invCmd.Wait(); err != nil {
		t.Fatalf("subprocess pair invite wait: %v", err)
	}

	rout, err := exec.Command(binPath, "--home", ctrlHome, "--json", "run", "-n", "sub-host", "echo", "subprocess-ok").CombinedOutput()
	if err != nil || !strings.Contains(string(rout), "subprocess-ok") {
		t.Fatalf("subprocess run failed: %v %s", err, rout)
	}
}

func TestInteractivePairingViaStdinAndPendingReplacement(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	_, stop := startDaemon(t, targetHome, "interactive-box", "")
	defer stop()

	// P2-01: subsecond TTL must be rejected.
	if code, _, _ := runCLI(nil, "--home", targetHome, "--json", "pair", "invite", "--ttl", "500ms", "--auto-approve"); code != 2 {
		t.Fatalf("expected exit 2 for subsecond --ttl, got %d", code)
	}

	// P1-01 + P1-03: run the exact documented interactive pairing flow with --stdin.
	invOutR, invOutW := io.Pipe()
	invInR, invInW := io.Pipe()
	invDone := make(chan int, 1)
	go func() {
		var errBuf bytes.Buffer
		code := cli.Execute([]string{"--home", targetHome, "pair", "invite"}, invInR, invOutW, &errBuf)
		_ = invOutW.Close()
		invDone <- code
	}()

	// Read lines until we extract the lanx-pair:v1:... invite token.
	br := bufio.NewReader(invOutR)
	var token string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading invite output: %v", err)
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, control.InvitePrefix) {
			token = trimmed
			break
		}
	}

	// Start controller join using piped --stdin (no --json, no --yes).
	joinDone := make(chan int, 1)
	var joinOut bytes.Buffer
	go func() {
		var jErr bytes.Buffer
		joinDone <- cli.Execute([]string{"--home", ctrlHome, "pair", "join", "--stdin", "--slug", "interactive-box"}, strings.NewReader(token+"\n"), &joinOut, &jErr)
	}()

	// Wait until target displays the SAS confirmation prompt.
	var promptBuf strings.Builder
	buf := make([]byte, 256)
	for !strings.Contains(promptBuf.String(), "Approve? [y/N]:") {
		n, err := br.Read(buf)
		if err != nil {
			t.Fatalf("waiting for confirmation prompt: %v (got %q)", err, promptBuf.String())
		}
		promptBuf.Write(buf[:n])
	}

	// P1-03: while awaiting approval, a second pair invite must be rejected.
	if code, out, _ := runCLI(nil, "--home", targetHome, "--json", "pair", "invite", "--auto-approve"); code == 0 || !strings.Contains(out, "ALREADY_EXISTS") {
		t.Fatalf("expected second invite to fail while awaiting approval, got code=%d out=%s", code, out)
	}

	// Approve on target.
	_, _ = invInW.Write([]byte("y\n"))
	_ = invInW.Close()
	go func() { _, _ = io.Copy(io.Discard, br) }()

	if code := <-joinDone; code != 0 {
		t.Fatalf("interactive pair join failed (%d): %s", code, joinOut.String())
	}
	if code := <-invDone; code != 0 {
		t.Fatalf("interactive pair invite failed (%d)", code)
	}
	if !strings.Contains(joinOut.String(), "Paired target 'interactive-box'") {
		t.Fatalf("unexpected join output: %s", joinOut.String())
	}
}

func TestDeduplicatedNonZeroExitCode(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	_, stop := startDaemon(t, targetHome, "worker", "")
	defer stop()
	pairTarget(t, targetHome, ctrlHome, "worker")

	code, out, _ := runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "--request-id", "fail-7", "-s", "worker", "exit 7")
	if code != 7 {
		t.Fatalf("first run: got exit %d want 7 (out=%s)", code, out)
	}
	code, out, _ = runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "--request-id", "fail-7", "-s", "worker", "exit 7")
	if code != 7 || !strings.Contains(out, `"deduplicated":true`) || !strings.Contains(out, `"exit_code":7`) {
		t.Fatalf("deduplicated --json run: got exit %d out=%s", code, out)
	}
	code, _, _ = runCLI(nil, "--home", ctrlHome, "run", "-n", "--request-id", "fail-7", "-s", "worker", "exit 7")
	if code != 7 {
		t.Fatalf("deduplicated plain run: got exit %d want 7", code)
	}
}

func TestEscapedGrandchildDoesNotHangTeardown(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	_, stop := startDaemon(t, targetHome, "worker", "")
	defer stop()
	pairTarget(t, targetHome, ctrlHome, "worker")

	start := time.Now()
	// Background sleep inherits stdout FD; run must still complete promptly once shell exits.
	code, out, errOut := runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "-s", "worker", "sh -c 'sleep 15 &' ; echo done")
	elapsed := time.Since(start)
	if code != 0 || !strings.Contains(out, "done") {
		t.Fatalf("escaped grandchild run failed (%d): out=%s err=%s", code, out, errOut)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("run hung waiting on inherited pipe FD (%v)", elapsed)
	}
}

func TestMisspelledSubcommandsAndEscapedOversizedPayloads(t *testing.T) {
	targetHome, ctrlHome := t.TempDir(), t.TempDir()
	_, stop := startDaemon(t, targetHome, "worker", "")
	defer stop()
	pairTarget(t, targetHome, ctrlHome, "worker")

	// P2-11: misspelled subcommands on runnable parent commands must exit 2, never list.
	for _, args := range [][]string{
		{"--home", targetHome, "peers", "revok", "laptop"},
		{"--home", ctrlHome, "devices", "remov", "worker"},
		{"--home", ctrlHome, "forward", "lis"},
	} {
		if code, out, _ := runCLI(nil, args...); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d (out=%s)", args, code, out)
		}
	}

	// P2-06: 45 KiB of '"' JSON-escapes to > 90 KiB; jobs logs must shrink safely and mark truncated.
	code, out, errOut := runCLI(nil, "--home", ctrlHome, "--json", "run", "-n", "--request-id", "quotes", "-s", "worker", `python3 -c 'print("\"" * 45000)'`)
	if code != 0 {
		t.Fatalf("quotes run failed (%d): %s %s", code, out, errOut)
	}
	code, out, errOut = runCLI(nil, "--home", ctrlHome, "--json", "jobs", "logs", "worker", "quotes", "--tail", "49152")
	if code != 0 || !strings.Contains(out, `"truncated":true`) {
		t.Fatalf("jobs logs escaped tail failed (%d): out=%s err=%s", code, out, errOut)
	}

	// P2-07: script that fits 48 KiB raw but exceeds 64 KiB JSON-escaped must fail with INVALID_ARGS.
	bigQuotes := strings.Repeat(`"`, 40*1024)
	code, out, _ = runCLI(strings.NewReader(bigQuotes), "--home", ctrlHome, "--json", "run", "-f", "-", "worker")
	if code != 2 || !strings.Contains(out, "INVALID_ARGS") {
		t.Fatalf("expected INVALID_ARGS for oversized escaped script, got code=%d out=%s", code, out)
	}
}
