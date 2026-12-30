package control

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

const maxUnixSocketPath = 96

// SocketPath returns a deterministic, environment-independent Unix domain socket path
// for home. It uses <home>/run/control.sock and falls back to /tmp/lanx-<uid>/<hash>.sock
// only when the path would exceed Unix sun_path limits.
func SocketPath(home string) string {
	if canonical, err := filepath.EvalSymlinks(home); err == nil {
		home = canonical
	}
	cleanHome := filepath.Clean(home)
	cand := filepath.Join(cleanHome, "run", "control.sock")
	if len(cand) <= maxUnixSocketPath {
		return cand
	}
	sum := sha256.Sum256([]byte(cleanHome))
	short := hex.EncodeToString(sum[:12])
	return filepath.Join("/tmp", "lanx-"+strconv.Itoa(os.Getuid()), short+".sock")
}

// ValidateSocketDir verifies that an existing socket directory is a real directory
// owned by the current user with no group/other permissions.
func ValidateSocketDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("control socket directory %q is not a real directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("control socket directory %q is not owned by current user", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("control socket directory %q has overly permissive mode %04o", dir, info.Mode().Perm())
	}
	return nil
}

// EnsureSocketDir creates and verifies that dir is owned by the current user with 0700 permissions.
func EnsureSocketDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("control socket directory %q is not a real directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("control socket directory %q is not owned by current user", dir)
	}
	return os.Chmod(dir, 0o700)
}
