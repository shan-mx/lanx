package exec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/shan-mx/lanx/internal/protocol"
)

const killGracePeriod = 2 * time.Second

type managedProc struct {
	mu     sync.Mutex
	pgid   int
	exited bool
	done   chan struct{}
}

func newManagedProc(pgid int) *managedProc {
	return &managedProc{
		pgid: pgid,
		done: make(chan struct{}),
	}
}

func (p *managedProc) markExited() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.exited {
		p.exited = true
		close(p.done)
	}
}

// Signal sends sig to the process group if it has not been reaped yet.
func (p *managedProc) Signal(sig syscall.Signal) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.exited || p.pgid <= 0 {
		return false
	}
	_ = syscall.Kill(-p.pgid, sig)
	return true
}

// Terminate sends SIGTERM, waits up to killGracePeriod, and escalates to SIGKILL.
func (p *managedProc) Terminate() {
	if !p.Signal(syscall.SIGTERM) {
		return
	}
	timer := time.NewTimer(killGracePeriod)
	defer timer.Stop()
	select {
	case <-p.done:
		if syscall.Kill(-p.pgid, 0) != nil {
			return
		}
		<-timer.C
	case <-timer.C:
	}
	_ = syscall.Kill(-p.pgid, syscall.SIGKILL)
	<-p.done
}

func loginShell() string {
	if sh := os.Getenv("SHELL"); filepath.IsAbs(sh) {
		return sh
	}
	if u, err := user.Current(); err == nil {
		if runtime.GOOS == "darwin" {
			if b, err := exec.Command("/usr/bin/dscl", ".", "-read", "/Users/"+u.Username, "UserShell").Output(); err == nil {
				if sh := strings.TrimSpace(strings.TrimPrefix(string(b), "UserShell:")); filepath.IsAbs(sh) {
					return sh
				}
			}
		} else if b, err := exec.Command("/usr/bin/getent", "passwd", u.Uid).Output(); err == nil {
			fields := strings.Split(strings.TrimSpace(string(b)), ":")
			if len(fields) == 7 && filepath.IsAbs(fields[6]) {
				return fields[6]
			}
		}
	}
	return "/bin/sh"
}

func commandPath() string {
	dirs := filepath.SplitList(os.Getenv("PATH"))
	extra := []string{"/opt/homebrew/bin", "/usr/local/bin"}
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		extra = append(extra, filepath.Join(home, ".local/bin"))
	}
	for _, dir := range extra {
		if !slices.Contains(dirs, dir) {
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				dirs = append(dirs, dir)
			}
		}
	}
	return strings.Join(dirs, string(os.PathListSeparator))
}

func buildCommand(p protocol.ExecParams) (*exec.Cmd, []string, error) {
	mode := p.Mode
	if mode == "" {
		mode = "argv"
	}
	if p.Login && mode != "shell" {
		return nil, nil, errors.New("login requires shell mode")
	}
	path, ok := p.Env["PATH"]
	if !ok {
		path = commandPath()
	}

	var (
		cmd        *exec.Cmd
		displayCmd []string
	)
	switch mode {
	case "argv":
		if len(p.Argv) == 0 {
			return nil, nil, errors.New("argv must be non-empty")
		}
		name := p.Argv[0]
		if !strings.ContainsRune(name, '/') {
			var found string
			for _, dir := range filepath.SplitList(path) {
				if !filepath.IsAbs(dir) {
					continue
				}
				if file, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
					found = file
					break
				}
			}
			if found == "" {
				return nil, nil, fmt.Errorf("%q: executable file not found in PATH", name)
			}
			name = found
		}
		cmd = exec.Command(name, p.Argv[1:]...)
		cmd.Args[0] = p.Argv[0]
		displayCmd = append([]string(nil), p.Argv...)
	case "shell":
		shellCmd := p.ShellCmd
		if strings.TrimSpace(shellCmd) == "" {
			if len(p.Argv) != 1 || strings.TrimSpace(p.Argv[0]) == "" {
				return nil, nil, errors.New("shell mode requires a single non-empty command string")
			}
			shellCmd = p.Argv[0]
		}
		if p.Login {
			cmd = exec.Command(loginShell(), "-lc", shellCmd)
		} else {
			cmd = exec.Command("/bin/sh", "-c", shellCmd)
		}
		displayCmd = cmd.Args
	default:
		return nil, nil, fmt.Errorf("invalid execution mode %q (expected 'argv' or 'shell')", mode)
	}

	resolvedCwd, err := resolveCwd(p.Cwd)
	if err != nil {
		return nil, nil, err
	}
	cmd.Dir = resolvedCwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(cmd.Environ(), "PATH="+path)
	for k, v := range p.Env {
		if k != "PATH" && k != "" && !strings.Contains(k, "=") {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	return cmd, displayCmd, nil
}

func requestFingerprint(p protocol.ExecParams) string {
	mode := p.Mode
	if mode == "" {
		mode = "argv"
	}
	type canonical struct {
		Mode       string            `json:"mode"`
		Argv       []string          `json:"argv,omitempty"`
		ShellCmd   string            `json:"shell_cmd,omitempty"`
		Login      bool              `json:"login,omitempty"`
		Cwd        string            `json:"cwd,omitempty"`
		Env        map[string]string `json:"env,omitempty"`
		TimeoutSec int               `json:"timeout_sec,omitempty"`
		Detach     bool              `json:"detach,omitempty"`
	}
	raw, _ := json.Marshal(canonical{
		Mode:       mode,
		Argv:       p.Argv,
		ShellCmd:   p.ShellCmd,
		Login:      p.Login,
		Cwd:        p.Cwd,
		Env:        p.Env,
		TimeoutSec: p.TimeoutSec,
		Detach:     p.Detach,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func resolveCwd(cwd string) (string, error) {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home, nil
		}
		return os.TempDir(), nil
	}
	if cwd == "~" || strings.HasPrefix(cwd, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if cwd == "~" {
				cwd = home
			} else {
				cwd = filepath.Join(home, cwd[2:])
			}
		}
	}
	info, err := os.Stat(cwd)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("cwd %q is not a directory", cwd)
	}
	return cwd, nil
}

func parseSignalName(name string) syscall.Signal {
	switch strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(name), "SIG")) {
	case "INT":
		return syscall.SIGINT
	case "TERM", "":
		return syscall.SIGTERM
	case "KILL":
		return syscall.SIGKILL
	case "HUP":
		return syscall.SIGHUP
	default:
		return syscall.SIGTERM
	}
}

// utf8Tail slices the last maxBytes on a valid UTF-8 boundary without splitting runes.
func utf8Tail(data []byte, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(data) <= maxBytes {
		return string(data), false
	}
	start := len(data) - maxBytes
	for start < len(data) && !utf8.RuneStart(data[start]) {
		start++
	}
	return string(data[start:]), true
}
