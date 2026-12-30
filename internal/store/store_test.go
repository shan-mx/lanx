package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/shan-mx/lanx/internal/identity"
)

func TestPeerStoreMonotonicEpochAcrossRevoke(t *testing.T) {
	home := t.TempDir()
	ps, err := OpenPeerStore(home)
	if err != nil {
		t.Fatal(err)
	}
	ctrlID, _ := identity.Generate()

	p1, replaced, err := ps.AddOrUpdate(Peer{
		PeerID:    ctrlID.DeviceID,
		Name:      "laptop",
		X25519Pub: ctrlID.X25519Pub,
	})
	if err != nil || replaced || p1.Epoch != 1 {
		t.Fatalf("first add: peer=%+v replaced=%v err=%v", p1, replaced, err)
	}
	if !ps.IsActive(p1.PeerID, p1.Epoch) {
		t.Fatal("expected peer active")
	}

	if _, err := ps.Revoke("laptop"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if ps.IsActive(p1.PeerID, p1.Epoch) {
		t.Fatal("expected revoked peer inactive")
	}

	// Re-open from disk and re-add the same peer; epoch must strictly advance past 1.
	ps2, err := OpenPeerStore(home)
	if err != nil {
		t.Fatal(err)
	}
	p2, _, err := ps2.AddOrUpdate(Peer{
		PeerID:    ctrlID.DeviceID,
		Name:      "laptop",
		X25519Pub: ctrlID.X25519Pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p2.Epoch <= p1.Epoch {
		t.Fatalf("epoch was reused after revoke: got %d, prev %d", p2.Epoch, p1.Epoch)
	}
}

func TestDeviceStoreCRUD(t *testing.T) {
	home := t.TempDir()
	ds := OpenDeviceStore(home)
	id, _ := identity.Generate()

	saved, err := ds.Upsert(Device{
		DeviceID:  id.DeviceID,
		Name:      "Work Mac.local",
		OS:        "darwin",
		Arch:      "arm64",
		X25519Pub: id.X25519Pub,
		LANAddrs:  []string{"192.168.1.10:54117"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if saved.Slug != "work-mac" {
		t.Fatalf("got slug %q want work-mac", saved.Slug)
	}
	if err := ds.Rename("work-mac", "macbook"); err != nil {
		t.Fatal(err)
	}
	got, err := ds.Get("macbook")
	if err != nil || got.DeviceID != id.DeviceID {
		t.Fatalf("Get after rename: %+v %v", got, err)
	}
	if _, err := ds.Remove("macbook"); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.Get("macbook"); err == nil {
		t.Fatal("expected not found after remove")
	}
}

func TestForwardSpecAndLoadValidation(t *testing.T) {
	for _, tc := range []struct {
		raw        string
		wantListen string
		wantRemote string
	}{
		{"8000", "127.0.0.1:8000", "127.0.0.1:8000"},
		{"18000:8000", "127.0.0.1:18000", "127.0.0.1:8000"},
		{"[::1]:18000:8000", "[::1]:18000", "127.0.0.1:8000"},
		{"127.0.0.1:18000:[::1]:8000", "127.0.0.1:18000", "[::1]:8000"},
	} {
		spec, err := ParseForwardSpec(tc.raw, false)
		if err != nil {
			t.Fatalf("ParseForwardSpec(%q): %v", tc.raw, err)
		}
		if spec.ListenAddr() != tc.wantListen || spec.RemoteAddr() != tc.wantRemote {
			t.Fatalf("ParseForwardSpec(%q) = (%s -> %s), want (%s -> %s)", tc.raw, spec.ListenAddr(), spec.RemoteAddr(), tc.wantListen, tc.wantRemote)
		}
	}
	if _, err := ParseForwardSpec("0.0.0.0:8000:8000", false); err == nil {
		t.Fatal("expected non-loopback local host rejection")
	}
	if _, err := ParseForwardSpec("127.0.0.1:8000:192.168.1.5:8000", false); err == nil {
		t.Fatal("expected non-loopback remote host rejection")
	}

	// Corrupt non-loopback rule persisted on disk must be rejected on LoadForwards.
	home := t.TempDir()
	bad := `[{"id":"fwd_1","device_id":"dev_x","listen_addr":"0.0.0.0:8000","remote_host":"127.0.0.1","remote_port":8000}]`
	if err := os.WriteFile(filepath.Join(home, "forwards.json"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadForwards(home); err == nil {
		t.Fatal("expected LoadForwards to reject invalid persisted rule")
	}

	// Foreground localhost must normalize to literal 127.0.0.1.
	locSpec, err := ParseForwardSpec("localhost:8000:8000", true)
	if err != nil || locSpec.ListenAddr() != "127.0.0.1:8000" {
		t.Fatalf("localhost normalization failed: spec=%+v err=%v", locSpec, err)
	}
}

func TestNonLatinHostnameFallsBackToDeviceID(t *testing.T) {
	home := t.TempDir()
	ds := OpenDeviceStore(home)
	id, _ := identity.Generate()

	saved, err := ds.Upsert(Device{
		DeviceID:  id.DeviceID,
		Name:      "工作站",
		X25519Pub: id.X25519Pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	if saved.Slug == "" || saved.Slug[0] == '-' {
		t.Fatalf("invalid fallback slug %q", saved.Slug)
	}
}

func TestPeerStoreRunIfActive(t *testing.T) {
	home := t.TempDir()
	ps, err := OpenPeerStore(home)
	if err != nil {
		t.Fatal(err)
	}
	ctrlID, _ := identity.Generate()
	p, _, err := ps.AddOrUpdate(Peer{PeerID: ctrlID.DeviceID, Name: "c", X25519Pub: ctrlID.X25519Pub})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	active, err := ps.RunIfActive(p.PeerID, p.Epoch, func() error {
		called = true
		return nil
	})
	if !active || err != nil || !called {
		t.Fatalf("expected active RunIfActive: active=%v err=%v called=%v", active, err, called)
	}
	if _, err := ps.Revoke(p.PeerID); err != nil {
		t.Fatal(err)
	}
	called = false
	active, err = ps.RunIfActive(p.PeerID, p.Epoch, func() error {
		called = true
		return nil
	})
	if active || err != nil || called {
		t.Fatalf("expected inactive RunIfActive after revoke: active=%v err=%v called=%v", active, err, called)
	}
}
