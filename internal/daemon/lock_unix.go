package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const stateLockFile = ".daemon.lock"

// ErrDaemonRunning is returned by AcquireStateLock when another lanx daemon holds the lock.
var ErrDaemonRunning = errors.New("lanx daemon is already running for this state directory")

// StateLock holds an exclusive advisory flock preventing concurrent daemons or
// conflicting offline mutations on the same state directory.
type StateLock struct {
	file *os.File
}

// AcquireStateLock takes a non-blocking exclusive flock on <home>/.daemon.lock.
func AcquireStateLock(home string) (*StateLock, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("ensure state dir: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(home, stateLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open daemon lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrDaemonRunning
		}
		return nil, fmt.Errorf("acquire daemon lock: %w", err)
	}
	return &StateLock{file: f}, nil
}

// Close releases the exclusive state lock.
func (l *StateLock) Close() {
	if l == nil || l.file == nil {
		return
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
	l.file = nil
}
