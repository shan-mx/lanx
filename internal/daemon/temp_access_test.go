package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

func startTestDaemon(t *testing.T, cfg Config) (*Daemon, func()) {
	t.Helper()
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	d, err := New(cfg)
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

func seedTempPeer(t *testing.T, d *Daemon, name string) store.Peer {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := d.peers.AddOrUpdate(store.Peer{
		PeerID:     id.DeviceID,
		Name:       name,
		X25519Pub:  id.X25519Pub,
		AccessMode: store.AccessTemporary,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// R2 + P1-1: If a grant elapsed logically before its timer callback ran, a subsequent Allow
// atomically detects expiry and tears down stale sessions/jobs before opening the new window.
func TestExpiredGrantAllowTearsDownBeforeReopening(t *testing.T) {
	var clkMu sync.Mutex
	cur := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return cur
	}

	d, stop := startTestDaemon(t, Config{
		Home:               t.TempDir(),
		Name:               "r2-host",
		NowFunc:            nowFn,
		GrantSweepInterval: time.Hour,
	})
	defer stop()

	peer := seedTempPeer(t, d, "sandbox")
	var teardowns atomic.Int32
	d.beforeCancelPeer = func(peerID string) {
		if peerID == peer.PeerID {
			teardowns.Add(1)
		}
	}

	ctx := context.Background()
	if _, err := d.AllowPeer(ctx, peer.PeerID, int64((30 * time.Minute).Milliseconds())); err != nil {
		t.Fatalf("first AllowPeer: %v", err)
	}

	// Valid renewal before expiry must NOT tear down sessions.
	clkMu.Lock()
	cur = cur.Add(10 * time.Minute)
	clkMu.Unlock()
	if _, err := d.AllowPeer(ctx, peer.PeerID, int64((30 * time.Minute).Milliseconds())); err != nil {
		t.Fatalf("renewal AllowPeer: %v", err)
	}
	if teardowns.Load() != 0 {
		t.Fatalf("expected 0 teardowns on in-window renewal, got %d", teardowns.Load())
	}

	// Advance clock past expiry without letting timer fire, then re-allow.
	clkMu.Lock()
	cur = cur.Add(31 * time.Minute)
	clkMu.Unlock()
	view, err := d.AllowPeer(ctx, peer.PeerID, int64((15 * time.Minute).Milliseconds()))
	if err != nil {
		t.Fatalf("post-expiry AllowPeer: %v", err)
	}
	if view.AccessState != store.AccessStateGranted {
		t.Fatalf("expected granted after post-expiry allow, got %+v", view)
	}
	if teardowns.Load() != 1 {
		t.Fatalf("expected exactly 1 teardown for logically expired grant, got %d", teardowns.Load())
	}
}

// R3: While an expiry teardown is executing cancelPeerSessions, a concurrent Allow
// must queue behind per-peer serialization so the old expiry can never kill new-window work.
func TestExpireTeardownSerializesAgainstConcurrentAllow(t *testing.T) {
	var clkMu sync.Mutex
	cur := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return cur
	}

	d, stop := startTestDaemon(t, Config{
		Home:               t.TempDir(),
		Name:               "r3-host",
		NowFunc:            nowFn,
		GrantSweepInterval: time.Hour,
	})
	defer stop()

	peer := seedTempPeer(t, d, "sandbox")
	if _, err := d.AllowPeer(context.Background(), peer.PeerID, int64((30 * time.Minute).Milliseconds())); err != nil {
		t.Fatalf("AllowPeer: %v", err)
	}
	clkMu.Lock()
	cur = cur.Add(31 * time.Minute)
	clkMu.Unlock()

	expired := d.peers.ExpiredGrants()
	if len(expired) != 1 {
		t.Fatalf("expected 1 expired grant, got %+v", expired)
	}

	inTeardown := make(chan struct{})
	releaseTeardown := make(chan struct{})
	d.beforeCancelPeer = func(peerID string) {
		if peerID == peer.PeerID {
			close(inTeardown)
			<-releaseTeardown
		}
	}

	expireDone := make(chan struct{})
	go func() {
		defer close(expireDone)
		d.expireGrant(expired[0].PeerID, expired[0].Gen)
	}()

	select {
	case <-inTeardown:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for expiry teardown")
	}

	allowDone := make(chan error, 1)
	go func() {
		_, err := d.AllowPeer(context.Background(), peer.PeerID, int64((10 * time.Minute).Milliseconds()))
		allowDone <- err
	}()

	select {
	case err := <-allowDone:
		t.Fatalf("AllowPeer returned before expiry teardown finished (err=%v)", err)
	case <-time.After(80 * time.Millisecond):
		// Expected: AllowPeer is blocked on peerOpLock until teardown completes.
	}

	close(releaseTeardown)
	select {
	case <-expireDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for expireGrant to exit")
	}
	select {
	case err := <-allowDone:
		if err != nil {
			t.Fatalf("AllowPeer after teardown failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for AllowPeer to finish")
	}

	if !d.peers.IsActive(peer.PeerID, peer.Epoch) {
		t.Fatal("expected peer active after post-teardown AllowPeer")
	}
}

// P1-4: A queued AllowPeer whose caller context cancels/times out while waiting on teardown
// must NOT open a temporary grant after the lock is released.
func TestCancelledQueuedAllowDoesNotGrant(t *testing.T) {
	var clkMu sync.Mutex
	cur := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return cur
	}

	d, stop := startTestDaemon(t, Config{
		Home:               t.TempDir(),
		Name:               "p1-4-host",
		NowFunc:            nowFn,
		GrantSweepInterval: time.Hour,
	})
	defer stop()

	peer := seedTempPeer(t, d, "sandbox")
	if _, err := d.AllowPeer(context.Background(), peer.PeerID, int64((30 * time.Minute).Milliseconds())); err != nil {
		t.Fatalf("AllowPeer: %v", err)
	}
	clkMu.Lock()
	cur = cur.Add(31 * time.Minute)
	clkMu.Unlock()

	expired := d.peers.ExpiredGrants()
	inTeardown := make(chan struct{})
	releaseTeardown := make(chan struct{})
	d.beforeCancelPeer = func(peerID string) {
		if peerID == peer.PeerID {
			close(inTeardown)
			<-releaseTeardown
		}
	}

	expireDone := make(chan struct{})
	go func() {
		defer close(expireDone)
		d.expireGrant(expired[0].PeerID, expired[0].Gen)
	}()

	select {
	case <-inTeardown:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for teardown hook")
	}

	reqCtx, cancelReq := context.WithCancel(context.Background())
	allowDone := make(chan error, 1)
	go func() {
		_, err := d.AllowPeer(reqCtx, peer.PeerID, int64((30 * time.Minute).Milliseconds()))
		allowDone <- err
	}()

	// Give AllowPeer time to block on peerOpLock, then cancel its request context before releasing teardown.
	time.Sleep(40 * time.Millisecond)
	cancelReq()
	close(releaseTeardown)

	select {
	case <-expireDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for expireGrant")
	}
	select {
	case err := <-allowDone:
		var det *protocol.ErrorDetail
		if !errors.As(err, &det) || det.Code != protocol.ErrCancelled {
			t.Fatalf("expected CANCELLED error for cancelled AllowPeer, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cancelled AllowPeer")
	}

	if got := d.peers.CheckAccess(peer.PeerID, peer.Epoch); got != store.AccessLocked {
		t.Fatalf("cancelled AllowPeer unexpectedly left peer granted (state=%v)", got)
	}
}

// R4 + P1-5: Wall-clock sweeper reaps an expired peer even when another peer is continuously renewed
// faster than the sweep interval (no sweeper starvation).
func TestWallClockSweeperReapsAfterSleepWithoutStarvation(t *testing.T) {
	var clkMu sync.Mutex
	cur := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return cur
	}

	d, stop := startTestDaemon(t, Config{
		Home:               t.TempDir(),
		Name:               "r4-host",
		NowFunc:            nowFn,
		GrantSweepInterval: 30 * time.Millisecond,
	})
	defer stop()

	peerA := seedTempPeer(t, d, "mac-agent-a")
	peerB := seedTempPeer(t, d, "mac-agent-b")
	reapedA := make(chan struct{}, 1)
	d.beforeCancelPeer = func(peerID string) {
		if peerID == peerA.PeerID {
			select {
			case reapedA <- struct{}{}:
			default:
			}
		}
	}

	if _, err := d.AllowPeer(context.Background(), peerA.PeerID, int64((30 * time.Minute).Milliseconds())); err != nil {
		t.Fatalf("AllowPeer A: %v", err)
	}
	if _, err := d.AllowPeer(context.Background(), peerB.PeerID, int64((24 * time.Hour).Milliseconds())); err != nil {
		t.Fatalf("AllowPeer B: %v", err)
	}

	// Jump wall clock forward 4 hours: peerA is expired, peerB is still valid.
	clkMu.Lock()
	cur = cur.Add(4 * time.Hour)
	clkMu.Unlock()

	// Continuously renew peerB every 10ms (< 30ms sweep interval) to prove sweeper is not starved.
	renewCtx, stopRenew := context.WithCancel(context.Background())
	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		tk := time.NewTicker(10 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-renewCtx.Done():
				return
			case <-tk.C:
				_, _ = d.AllowPeer(context.Background(), peerB.PeerID, int64((24 * time.Hour).Milliseconds()))
			}
		}
	}()

	select {
	case <-reapedA:
	case <-time.After(2 * time.Second):
		stopRenew()
		<-renewDone
		t.Fatal("wall-clock sweeper starved or failed to reap peerA after simulated sleep")
	}
	stopRenew()
	<-renewDone

	if got := d.peers.CheckAccess(peerA.PeerID, peerA.Epoch); got != store.AccessLocked {
		t.Fatalf("expected peerA AccessLocked after sweep, got %v", got)
	}
	if !d.peers.IsActive(peerB.PeerID, peerB.Epoch) {
		t.Fatal("peerB should remain active while peerA is reaped")
	}
}

// R1 + P1-2: Verify legacy daemon compatibility on both /pair/open-temporary (404 -> reject)
// and GET /peers (missing access_mode/access_state -> normalized to always, never locked).
func TestOldDaemonCompatibility(t *testing.T) {
	home := t.TempDir()
	sockPath := control.SocketPath(home)
	if err := control.EnsureSocketDir(filepath.Dir(sockPath)); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	ctrlID, _ := identity.Generate()
	var oldPairHit atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("POST /pair/open", func(w http.ResponseWriter, _ *http.Request) {
		oldPairHit.Store(true)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /peers", func(w http.ResponseWriter, _ *http.Request) {
		// Legacy daemon emits Peer JSON without access_mode or access_state.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"peer_id":    ctrlID.DeviceID,
			"name":       "legacy-ctrl",
			"x25519_pub": ctrlID.X25519Pub,
			"epoch":      1,
			"added_at":   time.Now().UTC(),
		}})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	client := control.NewClient(home, 2*time.Second)

	// R1: --temporary pairing must fail loudly and never fall back to /pair/open.
	resp, err := client.OpenPair(context.Background(), control.OpenPairRequest{
		TTLSeconds:  60,
		AutoApprove: true,
		Temporary:   true,
	})
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected error when calling temporary pair on older daemon")
	}
	if oldPairHit.Load() {
		t.Fatal("temporary pair request must never hit legacy /pair/open")
	}
	var det *protocol.ErrorDetail
	if !errors.As(err, &det) || det.Code != protocol.ErrPermissionDenied {
		t.Fatalf("expected PERMISSION_DENIED error detail, got %v", err)
	}

	// P1-2: Legacy /peers entries must normalize to always (never misreported as temporary(locked)).
	peers, err := client.ListPeers()
	if err != nil {
		t.Fatalf("ListPeers against legacy daemon: %v", err)
	}
	if len(peers) != 1 || peers[0].AccessMode != store.AccessAlways || peers[0].AccessState != store.AccessStateAlways {
		t.Fatalf("legacy peer misclassified: %+v", peers)
	}
}
