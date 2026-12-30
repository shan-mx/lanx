package service

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLabelAndValidListen(t *testing.T) {
	l1 := Label("/tmp/a/../b")
	l2 := Label("/tmp/b")
	if l1 != l2 || !strings.HasPrefix(l1, "lanx.") {
		t.Fatalf("unexpected labels: %q vs %q", l1, l2)
	}
	for _, good := range []string{":54117", "127.0.0.1:54118", "[::1]:54118", "none", "NONE"} {
		if !ValidListen(good) {
			t.Fatalf("expected ValidListen(%q)=true", good)
		}
	}
	for _, bad := range []string{"bad", ":99999", "127.0.0.1:abc", "127.0.0.1;rm:54117"} {
		if ValidListen(bad) {
			t.Fatalf("expected ValidListen(%q)=false", bad)
		}
	}
}

func TestDaemonArgsPreservesListenAndReferencesExternalBinary(t *testing.T) {
	dir := t.TempDir()
	unitFile := filepath.Join(dir, "lanx.service")
	binPath := "/usr/local/bin/lanx"
	if err := os.WriteFile(unitFile, []byte(`ExecStart="/usr/local/bin/lanx" "daemon" "--home" "`+dir+`" "--listen" ":54199"`), 0o600); err != nil {
		t.Fatal(err)
	}
	args, err := daemonArgs(unitFile, binPath, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{binPath, "daemon", "--home", dir, "--listen", ":54199"}
	if !slices.Equal(args, want) {
		t.Fatalf("daemonArgs() = %v, want %v", args, want)
	}
}
