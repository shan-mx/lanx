package store

import (
	"encoding/base64"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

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

func TestPeerStoreTemporaryAccessAndClocks(t *testing.T) {
	home := t.TempDir()
	// Legacy authorized_peers.json without access_mode must load as "always".
	ctrlID, _ := identity.Generate()
	legacy := `{"next_epoch":2,"peers":[{"peer_id":"` + ctrlID.DeviceID + `","name":"laptop","x25519_pub":"` +
		base64.StdEncoding.EncodeToString(ctrlID.X25519Pub) + `","epoch":1,"added_at":"2026-12-30T00:00:00Z"}]}`
	if err := os.WriteFile(filepath.Join(home, "authorized_peers.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, err := OpenPeerStore(home)
	if err != nil {
		t.Fatalf("OpenPeerStore legacy: %v", err)
	}
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	ps.SetNowFunc(func() time.Time { return now })

	if views := ps.ListViews(); len(views) != 1 || views[0].AccessMode != AccessAlways || views[0].AccessState != AccessStateAlways {
		t.Fatalf("unexpected legacy view: %+v", views)
	}
	// Always-mode peers reject AllowOrNeedsCleanup and Lock.
	if _, _, _, _, err := ps.AllowOrNeedsCleanup(ctrlID.DeviceID, 5*time.Minute); err == nil {
		t.Fatal("expected AllowOrNeedsCleanup on always-mode peer to fail")
	}
	if _, _, err := ps.Lock(ctrlID.DeviceID); err == nil {
		t.Fatal("expected Lock on always-mode peer to fail")
	}

	// Switch always -> temporary advances epoch and immediately locks access.
	v, needsDisc, err := ps.SetMode("laptop", AccessTemporary)
	if err != nil || !needsDisc || v.AccessMode != AccessTemporary || v.AccessState != AccessStateLocked || v.Epoch <= 1 {
		t.Fatalf("SetMode temporary: v=%+v needsDisc=%v err=%v", v, needsDisc, err)
	}
	if got := ps.CheckAccess(ctrlID.DeviceID, v.Epoch); got != AccessLocked {
		t.Fatalf("expected AccessLocked, got %v", got)
	}
	if got := ps.CheckAccess(ctrlID.DeviceID, 1); got != AccessRevoked {
		t.Fatalf("expected old epoch AccessRevoked, got %v", got)
	}

	// Grant 30m window.
	gv, gen1, delay, needsCleanup, err := ps.AllowOrNeedsCleanup(ctrlID.DeviceID, 30*time.Minute)
	if err != nil || needsCleanup || gen1 == 0 || delay != 30*time.Minute || gv.AccessState != AccessStateGranted || gv.GrantRemainingSeconds != 1800 {
		t.Fatalf("AllowOrNeedsCleanup: v=%+v gen=%d delay=%v cleanup=%v err=%v", gv, gen1, delay, needsCleanup, err)
	}
	if !ps.IsActive(ctrlID.DeviceID, v.Epoch) {
		t.Fatal("expected peer active during grant")
	}

	// Re-applying SetMode(temporary) is idempotent and preserves the active grant.
	iv, needsDisc, err := ps.SetMode(ctrlID.DeviceID, AccessTemporary)
	if err != nil || needsDisc || iv.AccessState != AccessStateGranted {
		t.Fatalf("idempotent SetMode temporary: v=%+v needsDisc=%v err=%v", iv, needsDisc, err)
	}

	// Wall-clock jump past deadline (simulating host sleep) immediately expires access,
	// and AllowOrNeedsCleanup atomically reports needsCleanup=true without opening a new grant.
	now = now.Add(31 * time.Minute)
	if got := ps.CheckAccess(ctrlID.DeviceID, v.Epoch); got != AccessLocked {
		t.Fatalf("expected AccessLocked after wall-clock jump, got %v", got)
	}
	if expired := ps.ExpiredGrants(); len(expired) != 1 || expired[0].PeerID != ctrlID.DeviceID || expired[0].Gen != gen1 {
		t.Fatalf("expected expired grant gen1, got %+v", expired)
	}
	_, _, _, needsCleanup, err = ps.AllowOrNeedsCleanup(ctrlID.DeviceID, 10*time.Minute)
	if err != nil || !needsCleanup {
		t.Fatalf("expected atomic needsCleanup=true on expired grant, got cleanup=%v err=%v", needsCleanup, err)
	}
	if ps.IsActive(ctrlID.DeviceID, v.Epoch) {
		t.Fatal("peer must remain locked until post-cleanup AllowOrNeedsCleanup")
	}

	// Second call after cleanup opens a fresh grant with a strictly larger generation; stale gen1 is a no-op.
	_, gen2, _, needsCleanup, err := ps.AllowOrNeedsCleanup(ctrlID.DeviceID, 10*time.Minute)
	if err != nil || needsCleanup || gen2 <= gen1 {
		t.Fatalf("expected gen2 > gen1: gen1=%d gen2=%d cleanup=%v err=%v", gen1, gen2, needsCleanup, err)
	}
	if ok, _ := ps.ExpireGrantIfGen(ctrlID.DeviceID, gen1); ok {
		t.Fatal("stale gen1 must not expire gen2 grant")
	}
	if !ps.IsActive(ctrlID.DeviceID, v.Epoch) {
		t.Fatal("peer should remain active under gen2")
	}

	// P2-2: Switching temporary -> always after a prior grant already elapsed requests disconnect.
	now = now.Add(15 * time.Minute)
	_, needsDisc, err = ps.SetModeByID(ctrlID.DeviceID, AccessAlways)
	if err != nil || !needsDisc {
		t.Fatalf("expected needsDisconnect=true when switching expired grant to always: needsDisc=%v err=%v", needsDisc, err)
	}
	// Switch back to temporary and verify max-duration remaining seconds does not overflow (P2-5).
	if _, _, err := ps.SetModeByID(ctrlID.DeviceID, AccessTemporary); err != nil {
		t.Fatal(err)
	}
	maxDur := time.Duration(math.MaxInt64/int64(time.Millisecond)) * time.Millisecond
	maxView, _, _, _, err := ps.AllowOrNeedsCleanup(ctrlID.DeviceID, maxDur)
	if err != nil || maxView.GrantRemainingSeconds <= 0 {
		t.Fatalf("max duration remaining seconds overflowed: view=%+v err=%v", maxView, err)
	}

	// Normal re-pairing preserves temporary mode and clears any active grant.
	repaired, replaced, err := ps.AddOrUpdate(Peer{
		PeerID:    ctrlID.DeviceID,
		Name:      "laptop-renamed",
		X25519Pub: ctrlID.X25519Pub,
	})
	if err != nil || !replaced || repaired.AccessMode != AccessTemporary {
		t.Fatalf("re-pair must preserve temporary mode: peer=%+v replaced=%v err=%v", repaired, replaced, err)
	}
	if got := ps.CheckAccess(repaired.PeerID, repaired.Epoch); got != AccessLocked {
		t.Fatalf("re-paired temporary peer must be locked, got %v", got)
	}

	// Corrupt access_mode on disk must fail loading.
	badHome := t.TempDir()
	badJSON := `{"next_epoch":2,"peers":[{"peer_id":"` + ctrlID.DeviceID + `","name":"laptop","x25519_pub":"` +
		base64.StdEncoding.EncodeToString(ctrlID.X25519Pub) + `","epoch":1,"added_at":"2026-12-30T00:00:00Z","access_mode":"bogus"}]}`
	if err := os.WriteFile(filepath.Join(badHome, "authorized_peers.json"), []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPeerStore(badHome); err == nil {
		t.Fatal("expected OpenPeerStore to reject invalid access_mode")
	}
}

// Explicitly test dual-clock divergence where wallDeadline and monoDeadline expire independently.
func TestTempGrantDualClockMinimum(t *testing.T) {
	baseReal := time.Now() // carries monotonic clock reading
	// Case 1: wall clock jumps forward past wallDeadline (sleep) while monotonic clock barely moves.
	g1 := tempGrant{
		wallDeadline: baseReal.Round(0).Add(5 * time.Minute),
		monoDeadline: baseReal.Add(5 * time.Minute),
		gen:          1,
	}
	// Construct a timestamp with +10m wall clock (no mono jump: wall-only check via Round(0) vs mono).
	wallJumped := baseReal.Round(0).Add(10 * time.Minute)
	if rem := g1.remaining(wallJumped); rem > 0 {
		t.Fatalf("expected wall-clock jump to expire grant, got rem=%v", rem)
	}

	// Case 2: wall clock rolled backward by 1 hour while monotonic clock elapsed past monoDeadline.
	g2 := tempGrant{
		wallDeadline: baseReal.Round(0).Add(1 * time.Hour),
		monoDeadline: baseReal.Add(10 * time.Millisecond),
		gen:          2,
	}
	monoElapsed := baseReal.Add(20 * time.Millisecond)
	if rem := g2.remaining(monoElapsed); rem > 0 {
		t.Fatalf("expected monotonic deadline to expire grant even when wall deadline is later, got rem=%v", rem)
	}
}

func TestPeerStoreSetModeRollbackOnPersistFailure(t *testing.T) {
	home := t.TempDir()
	ps, err := OpenPeerStore(home)
	if err != nil {
		t.Fatal(err)
	}
	ctrlID, _ := identity.Generate()
	p, _, err := ps.AddOrUpdate(Peer{
		PeerID:     ctrlID.DeviceID,
		Name:       "box",
		X25519Pub:  ctrlID.X25519Pub,
		AccessMode: AccessTemporary,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := ps.AllowOrNeedsCleanup(p.PeerID, 10*time.Minute); err != nil {
		t.Fatal(err)
	}

	// Replace authorized_peers.json with a non-empty directory so atomic rename fails deterministically
	// even when tests run as root.
	peersPath := filepath.Join(home, peersFileName)
	if err := os.Remove(peersPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(peersPath, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ps.SetMode(p.PeerID, AccessAlways); err == nil {
		t.Fatal("expected SetMode to fail when target path is a non-empty directory")
	}
	// Both temporary mode and active in-memory grant must remain intact after rollback.
	if views := ps.ListViews(); len(views) != 1 || views[0].AccessMode != AccessTemporary || views[0].AccessState != AccessStateGranted {
		t.Fatalf("state corrupted after failed persist: %+v", views)
	}
}
