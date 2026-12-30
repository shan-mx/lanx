package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAndLoadOrCreate(t *testing.T) {
	home := t.TempDir()
	id1, created, err := LoadOrCreate(home)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on first call")
	}
	if !strings.HasPrefix(id1.DeviceID, "dev_") || len(id1.X25519Pub) != 32 {
		t.Fatalf("unexpected identity: %+v", id1)
	}

	id2, created, err := LoadOrCreate(home)
	if err != nil {
		t.Fatalf("second LoadOrCreate: %v", err)
	}
	if created || id2.DeviceID != id1.DeviceID {
		t.Fatalf("expected stable identity reload: created=%v id1=%s id2=%s", created, id1.DeviceID, id2.DeviceID)
	}

	fp := ShortFingerprint(id1.X25519Pub)
	if len(fp) != 9 || fp[4] != '-' {
		t.Fatalf("unexpected short fingerprint %q", fp)
	}
	sas := FormatSAS([]byte("handshake-hash"))
	if len(sas) != 9 || sas[4] != '-' {
		t.Fatalf("unexpected SAS %q", sas)
	}
}

func TestCorruptIdentityFailsLoudly(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "identity.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreate(home); err == nil {
		t.Fatal("expected error for corrupt identity.json")
	}
}

func TestDefaultHomeHonorsEnv(t *testing.T) {
	want := t.TempDir()
	t.Setenv("LANX_HOME", want)
	got, err := DefaultHome()
	if err != nil || got != filepath.Clean(want) {
		t.Fatalf("DefaultHome() = (%q, %v), want %q", got, err, want)
	}
}
