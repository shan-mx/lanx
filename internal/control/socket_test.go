package control

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSocketPathIgnoresXDGRuntimeDir(t *testing.T) {
	home := filepath.Join(t.TempDir(), "h")
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/xdg-a")
	p1 := SocketPath(home)
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/xdg-b")
	p2 := SocketPath(home)
	if p1 != p2 {
		t.Fatalf("SocketPath varied with XDG_RUNTIME_DIR: %q vs %q", p1, p2)
	}
}

func TestValidateSocketDirRejectsPermissiveMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sockdir")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSocketDir(dir); err == nil {
		t.Fatal("expected ValidateSocketDir to reject 0755 directory")
	}
	if err := EnsureSocketDir(dir); err != nil {
		t.Fatalf("EnsureSocketDir: %v", err)
	}
	if err := ValidateSocketDir(dir); err != nil {
		t.Fatalf("ValidateSocketDir after EnsureSocketDir: %v", err)
	}
}
