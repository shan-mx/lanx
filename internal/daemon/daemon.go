package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/grandcat/zeroconf"
	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/forward"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/server"
	serverexec "github.com/shan-mx/lanx/internal/server/exec"
	serverforward "github.com/shan-mx/lanx/internal/server/forward"
	"github.com/shan-mx/lanx/internal/server/transfer"
	"github.com/shan-mx/lanx/internal/store"
	"github.com/shan-mx/lanx/internal/transport"
)

const (
	maxConcurrentSessions     = 64
	defaultGrantSweepInterval = 5 * time.Second
	maxAllowDurationMS        = math.MaxInt64 / int64(time.Millisecond)
)

// Config configures the foreground lanx daemon.
type Config struct {
	Home               string
	ListenAddr         string // "" -> default :54117, "none" -> control + forwards only (no LAN listener)
	Name               string
	EnableMDNS         bool
	Logger             *slog.Logger
	NowFunc            func() time.Time
	GrantSweepInterval time.Duration
}

type activeSession struct {
	cancel context.CancelFunc
	conn   *noise.Conn
}

// Daemon hosts the local control socket, optional LAN RPC listener, and persistent outbound forwards.
type Daemon struct {
	cfg    Config
	id     *identity.Identity
	logger *slog.Logger

	// Initialized only after acquiring the exclusive StateLock in Run().
	peers      *store.PeerStore
	router     *server.Router
	execCap    *serverexec.Handler
	forwardMgr *forward.Manager

	// Serializes per-peer authorization transitions (Allow, Lock, Expire, SetMode, Revoke, Re-pair).
	// Lock order: peerOpLock -> (peers.mu | d.mu). Never hold peers.mu or d.mu while waiting on teardown.
	// Entries are intentionally retained for the daemon's lifetime (never deleted on revoke) so concurrent
	// waiters on an existing peer mutex cannot diverge from a newly created mutex for the same PeerID.
	authMu      sync.Mutex
	peerOpLocks map[string]*sync.Mutex

	mu             sync.Mutex
	closing        bool
	ln             net.Listener
	mdnsServer     *zeroconf.Server
	mdnsActive     bool
	mdnsErr        string
	rawConns       map[net.Conn]struct{}
	sessions       map[string]map[string]activeSession // peerID -> sessionID -> activeSession
	totalSessions  int
	pairSlot       *pairingSlot
	grantTimers    map[string]*time.Timer // peerID -> active expiry timer
	grantSweepWake chan struct{}
	authWG         sync.WaitGroup

	// Optional test hook invoked immediately before cancelPeerSessions inside peerOpLock.
	beforeCancelPeer func(peerID string)
}

// New validates configuration and loads/creates the local device identity without
// reading mutable daemon-owned state (which is loaded only after taking the lock in Run).
func New(cfg Config) (*Daemon, error) {
	home, err := identity.CanonicalHome(cfg.Home)
	if err != nil {
		return nil, err
	}
	cfg.Home = home

	if strings.TrimSpace(cfg.Name) == "" {
		host, err := os.Hostname()
		if err != nil || strings.TrimSpace(host) == "" {
			cfg.Name = "lanx-host"
		} else {
			cfg.Name = host
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	id, _, err := identity.LoadOrCreate(cfg.Home)
	if err != nil {
		return nil, err
	}
	return &Daemon{
		cfg:            cfg,
		id:             id,
		logger:         logger,
		peerOpLocks:    make(map[string]*sync.Mutex),
		rawConns:       make(map[net.Conn]struct{}),
		sessions:       make(map[string]map[string]activeSession),
		grantTimers:    make(map[string]*time.Timer),
		grantSweepWake: make(chan struct{}, 1),
	}, nil
}

// Identity returns the daemon's device identity.
func (d *Daemon) Identity() *identity.Identity { return d.id }

// LANAddrs returns the active listening LAN addresses, or nil when listening is disabled.
func (d *Daemon) LANAddrs() []string {
	d.mu.Lock()
	ln := d.ln
	d.mu.Unlock()
	if ln == nil {
		return nil
	}
	addr := ln.Addr().(*net.TCPAddr)
	return transport.AdvertisedLANAddrs(addr.IP, addr.Port)
}

// Run acquires exclusive state ownership, loads mutable stores, starts listeners,
// and runs until parentCtx is cancelled.
func (d *Daemon) Run(parentCtx context.Context, onReady func(addrs []string)) error {
	lock, err := AcquireStateLock(d.cfg.Home)
	if err != nil {
		return err
	}
	defer lock.Close()

	// Load all mutable daemon-owned state strictly after acquiring the exclusive lock.
	peers, err := store.OpenPeerStore(d.cfg.Home)
	if err != nil {
		return err
	}
	if d.cfg.NowFunc != nil {
		peers.SetNowFunc(d.cfg.NowFunc)
	}
	fwdMgr, err := forward.NewManager(d.cfg.Home, d.id)
	if err != nil {
		return err
	}
	router := server.NewRouter(peers, d.logger)
	execHandler := serverexec.NewHandler(d.cfg.Home, peers, d.logger)
	transferHandler := transfer.NewHandler(d.cfg.Home, peers)
	fwdHandler := serverforward.NewHandler(peers)
	execHandler.Register(router)
	transferHandler.Register(router)
	fwdHandler.Register(router)

	if err := execHandler.RestoreJobs(); err != nil {
		return fmt.Errorf("restore jobs: %w", err)
	}
	transfer.CleanupAbandonedUploads(d.cfg.Home)

	d.mu.Lock()
	d.peers = peers
	d.router = router
	d.execCap = execHandler
	d.forwardMgr = fwdMgr
	d.mu.Unlock()

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	var (
		ln    net.Listener
		addrs []string
	)
	if !strings.EqualFold(strings.TrimSpace(d.cfg.ListenAddr), "none") {
		ln, addrs, err = transport.ListenLAN(d.cfg.ListenAddr)
		if err != nil {
			return fmt.Errorf("listen LAN TCP: %w", err)
		}
		d.mu.Lock()
		d.ln = ln
		d.mu.Unlock()
		defer ln.Close()

		if d.cfg.EnableMDNS {
			port := ln.Addr().(*net.TCPAddr).Port
			srv, merr := transport.AdvertiseMDNS(d.id.DeviceID, d.cfg.Name, port)
			d.mu.Lock()
			if merr == nil {
				d.mdnsServer = srv
				d.mdnsActive = true
				d.mdnsErr = ""
			} else {
				d.mdnsActive = false
				d.mdnsErr = merr.Error()
				d.logger.Warn("mDNS advertisement failed", "err", merr)
			}
			d.mu.Unlock()
			if srv != nil {
				defer srv.Shutdown()
			}
		}
	}

	sockPath := control.SocketPath(d.cfg.Home)
	if err := control.EnsureSocketDir(filepath.Dir(sockPath)); err != nil {
		return fmt.Errorf("prepare control socket dir: %w", err)
	}
	_ = os.Remove(sockPath)
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen control socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = unixLn.Close()
		return err
	}
	defer func() {
		_ = unixLn.Close()
		_ = os.Remove(sockPath)
	}()

	ctrlSrv := &http.Server{
		Handler:           control.NewHandler(d),
		ReadHeaderTimeout: control.DefaultTimeout,
	}
	ctrlDone := make(chan struct{})
	go func() {
		defer close(ctrlDone)
		_ = ctrlSrv.Serve(unixLn)
	}()

	fwdMgr.Start(ctx)

	sweeperDone := make(chan struct{})
	go func() {
		defer close(sweeperDone)
		d.runGrantSweeper(ctx)
	}()

	if onReady != nil {
		onReady(addrs)
	}

	go func() {
		<-ctx.Done()
		d.markClosingAndCloseAll()
		if ln != nil {
			_ = ln.Close()
		}
	}()

	var wg sync.WaitGroup
	if ln != nil {
		for {
			raw, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					break
				}
				continue
			}
			// Reserve and track synchronously before dispatching to avoid shutdown race.
			if !d.reserveSessionSlot(raw) {
				_ = raw.Close()
				continue
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer d.releaseSessionSlot(c)
				d.handleConn(ctx, c)
			}(raw)
		}
	} else {
		<-ctx.Done()
	}

	// Deterministic shutdown order before releasing .daemon.lock:
	// 1. Drain control-plane HTTP mutations; 2. Wait for sweep/timer/LAN handlers; 3. Stop forwards & jobs.
	d.markClosingAndCloseAll()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = ctrlSrv.Shutdown(shutCtx)
	shutCancel()
	<-ctrlDone
	<-sweeperDone
	d.authWG.Wait()

	wg.Wait()
	fwdMgr.Close()
	execHandler.Shutdown()
	return nil
}

func (d *Daemon) handleConn(ctx context.Context, raw net.Conn) {

	conn, mode, err := noise.Accept(raw, noise.AcceptConfig{
		Identity: d.id,
		PairingOpen: func() bool {
			d.mu.Lock()
			defer d.mu.Unlock()
			return d.pairSlot != nil && !d.pairSlot.consumed && time.Now().Before(d.pairSlot.expiresAt)
		},
		LookupPeerIK: func(x25519Pub []byte) bool {
			_, ok := d.peers.LookupByX25519(x25519Pub)
			return ok
		},
	})
	if err != nil {
		return
	}
	defer conn.Close()

	switch mode {
	case protocol.ModeXXPair:
		d.handlePairingConn(ctx, conn)
	case protocol.ModeIKRPC:
		peer, ok := d.peers.LookupByX25519(conn.RemoteStatic())
		if !ok {
			return
		}
		sessID := randomHex(8)
		sessCtx, cancelSess := context.WithCancel(ctx)
		defer cancelSess()
		d.registerSession(peer.PeerID, sessID, activeSession{cancel: cancelSess, conn: conn})
		defer d.unregisterSession(peer.PeerID, sessID)

		d.router.ServeConn(sessCtx, sessID, peer, d.cfg.Name, conn, d.hostInfo)
	}
}

func (d *Daemon) hostInfo() protocol.HostInfo {
	now := time.Now().UTC()
	return protocol.HostInfo{
		DeviceID: d.id.DeviceID,
		Name:     d.cfg.Name,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		LANAddrs: d.LANAddrs(),
		LastSeen: &now,
	}
}

// control.Backend methods:

func (d *Daemon) Status() control.Status {
	d.mu.Lock()
	pairing := d.pairSlot != nil && !d.pairSlot.consumed && time.Now().Before(d.pairSlot.expiresAt)
	mdnsActive := d.mdnsActive
	mdnsErr := d.mdnsErr
	d.mu.Unlock()

	var grants []control.TempGrantSummary
	if d.peers != nil {
		active := d.peers.ActiveGrants()
		if len(active) > 0 {
			grants = make([]control.TempGrantSummary, 0, len(active))
			for _, g := range active {
				if g.GrantExpiresAt == nil {
					continue
				}
				grants = append(grants, control.TempGrantSummary{
					PeerID:           g.PeerID,
					Name:             g.Name,
					ExpiresAt:        *g.GrantExpiresAt,
					RemainingSeconds: g.GrantRemainingSeconds,
				})
			}
		}
	}

	return control.Status{
		Running:       true,
		DeviceID:      d.id.DeviceID,
		Fingerprint:   identity.ShortFingerprint(d.id.X25519Pub),
		Name:          d.cfg.Name,
		PID:           os.Getpid(),
		ListenAddrs:   d.LANAddrs(),
		MDNSActive:    mdnsActive,
		MDNSError:     mdnsErr,
		PairingActive: pairing,
		TempGrants:    grants,
	}
}

func (d *Daemon) ListPeers() []store.PeerView {
	return d.peers.ListViews()
}

func (d *Daemon) RevokePeer(peer string) (store.Peer, error) {
	if !d.enterAuthOp() {
		return store.Peer{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "daemon is shutting down"}
	}
	defer d.authWG.Done()

	resolved, err := d.peers.Resolve(peer)
	if err != nil {
		return store.Peer{}, err
	}
	opMu := d.peerOpLock(resolved.PeerID)
	opMu.Lock()
	defer opMu.Unlock()

	removed, err := d.peers.RevokeByID(resolved.PeerID)
	if err != nil {
		return store.Peer{}, err
	}
	d.stopGrantTimer(removed.PeerID)
	d.cancelPeerSessions(removed.PeerID)
	d.logger.Info("revoked peer", "peer_id", removed.PeerID, "name", removed.Name)
	return removed, nil
}

func (d *Daemon) SetPeerMode(ctx context.Context, peer string, mode store.AccessMode) (store.PeerView, error) {
	if _, err := store.ParseAccessMode(string(mode)); err != nil {
		return store.PeerView{}, err
	}
	if mode == store.AccessAlways && ctx.Err() != nil {
		return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "request cancelled before applying mode change"}
	}
	if !d.enterAuthOp() {
		return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "daemon is shutting down"}
	}
	defer d.authWG.Done()

	resolved, err := d.peers.Resolve(peer)
	if err != nil {
		return store.PeerView{}, err
	}
	opMu := d.peerOpLock(resolved.PeerID)
	opMu.Lock()
	defer opMu.Unlock()

	if mode == store.AccessAlways && ctx.Err() != nil {
		return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "request cancelled before applying mode change"}
	}

	view, needsDisconnect, err := d.peers.SetModeByID(resolved.PeerID, mode)
	if err != nil {
		return store.PeerView{}, err
	}
	if mode == store.AccessAlways {
		d.stopGrantTimer(view.PeerID)
	}
	if needsDisconnect {
		d.stopGrantTimer(view.PeerID)
		d.cancelPeerSessions(view.PeerID)
	}
	d.logger.Info("updated peer access mode", "peer_id", view.PeerID, "name", view.Name, "mode", view.AccessMode)
	return view, nil
}

func (d *Daemon) AllowPeer(ctx context.Context, peer string, durationMS int64) (store.PeerView, error) {
	if durationMS < 1000 {
		return store.PeerView{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "--for must be at least 1s",
		}
	}
	if durationMS > maxAllowDurationMS {
		return store.PeerView{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "--for duration is too large",
		}
	}
	if ctx.Err() != nil {
		return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "request cancelled before granting temporary access"}
	}
	if !d.enterAuthOp() {
		return store.PeerView{}, &protocol.ErrorDetail{
			Code:    protocol.ErrCancelled,
			Message: "daemon is shutting down",
		}
	}
	defer d.authWG.Done()

	duration := time.Duration(durationMS) * time.Millisecond

	resolved, err := d.peers.Resolve(peer)
	if err != nil {
		return store.PeerView{}, err
	}
	opMu := d.peerOpLock(resolved.PeerID)
	opMu.Lock()
	defer opMu.Unlock()

	if d.isClosing() {
		return store.PeerView{}, &protocol.ErrorDetail{
			Code:    protocol.ErrCancelled,
			Message: "daemon is shutting down",
		}
	}
	if ctx.Err() != nil {
		return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "request cancelled before granting temporary access"}
	}

	view, gen, delay, needsCleanup, err := d.peers.AllowOrNeedsCleanup(resolved.PeerID, duration)
	if err != nil {
		return store.PeerView{}, err
	}
	if needsCleanup {
		// Prior grant already elapsed: complete session/job teardown before opening the new window.
		d.stopGrantTimer(resolved.PeerID)
		d.cancelPeerSessions(resolved.PeerID)
		if d.isClosing() {
			return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "daemon is shutting down"}
		}
		if ctx.Err() != nil {
			return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "request cancelled after cleaning up expired grant"}
		}
		view, gen, delay, needsCleanup, err = d.peers.AllowOrNeedsCleanup(resolved.PeerID, duration)
		if err != nil {
			return store.PeerView{}, err
		}
		if needsCleanup {
			return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrInternal, Message: "unexpected residual expired grant after cleanup"}
		}
	}

	if !d.armGrantTimer(view.PeerID, gen, delay) {
		_, _, _ = d.peers.Lock(view.PeerID)
		return store.PeerView{}, &protocol.ErrorDetail{
			Code:    protocol.ErrCancelled,
			Message: "daemon is shutting down",
		}
	}
	d.wakeGrantSweeper()
	d.logger.Info("granted temporary access", "peer_id", view.PeerID, "name", view.Name, "duration", duration.String(), "gen", gen)
	return view, nil
}

func (d *Daemon) LockPeer(peer string) (store.PeerView, error) {
	if !d.enterAuthOp() {
		return store.PeerView{}, &protocol.ErrorDetail{Code: protocol.ErrCancelled, Message: "daemon is shutting down"}
	}
	defer d.authWG.Done()

	resolved, err := d.peers.Resolve(peer)
	if err != nil {
		return store.PeerView{}, err
	}
	opMu := d.peerOpLock(resolved.PeerID)
	opMu.Lock()
	defer opMu.Unlock()

	view, _, err := d.peers.Lock(resolved.PeerID)
	if err != nil {
		return store.PeerView{}, err
	}
	d.stopGrantTimer(view.PeerID)
	d.cancelPeerSessions(view.PeerID)
	d.logger.Info("locked temporary access", "peer_id", view.PeerID, "name", view.Name)
	return view, nil
}

func (d *Daemon) ListForwards() []control.ForwardStatus {
	items := d.forwardMgr.List()
	out := make([]control.ForwardStatus, len(items))
	for i, it := range items {
		out[i] = control.ForwardStatus{
			ForwardRule: it.ForwardRule,
			State:       it.State,
			LastError:   it.LastError,
			LastErrorAt: it.LastErrorAt,
		}
	}
	return out
}

func (d *Daemon) AddForward(rule store.ForwardRule) (control.ForwardStatus, error) {
	st, err := d.forwardMgr.Add(rule)
	if err != nil {
		return control.ForwardStatus{}, err
	}
	return control.ForwardStatus{
		ForwardRule: st.ForwardRule,
		State:       st.State,
		LastError:   st.LastError,
		LastErrorAt: st.LastErrorAt,
	}, nil
}

func (d *Daemon) RemoveForward(target string) (store.ForwardRule, error) {
	return d.forwardMgr.Remove(target)
}

func (d *Daemon) peerOpLock(peerID string) *sync.Mutex {
	d.authMu.Lock()
	defer d.authMu.Unlock()
	mu, ok := d.peerOpLocks[peerID]
	if !ok {
		mu = &sync.Mutex{}
		d.peerOpLocks[peerID] = mu
	}
	return mu
}

func (d *Daemon) isClosing() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closing
}

func (d *Daemon) armGrantTimer(peerID string, gen uint64, delay time.Duration) bool {
	if delay < 0 {
		delay = 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing {
		return false
	}
	if prev, ok := d.grantTimers[peerID]; ok {
		prev.Stop()
	}
	d.grantTimers[peerID] = time.AfterFunc(delay, func() {
		d.onGrantTimer(peerID, gen)
	})
	return true
}

func (d *Daemon) stopGrantTimer(peerID string) {
	d.mu.Lock()
	t, ok := d.grantTimers[peerID]
	if ok {
		delete(d.grantTimers, peerID)
	}
	d.mu.Unlock()
	if ok {
		t.Stop()
	}
}

func (d *Daemon) enterAuthOp() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing {
		return false
	}
	d.authWG.Add(1)
	return true
}

func (d *Daemon) onGrantTimer(peerID string, gen uint64) {
	if !d.enterAuthOp() {
		return
	}
	defer d.authWG.Done()

	d.expireGrant(peerID, gen)
}

func (d *Daemon) expireGrant(peerID string, gen uint64) {
	if d.isClosing() {
		return
	}
	opMu := d.peerOpLock(peerID)
	opMu.Lock()
	defer opMu.Unlock()

	if d.isClosing() {
		return
	}
	expired, remaining := d.peers.ExpireGrantIfGen(peerID, gen)
	if !expired {
		if remaining > 0 {
			_ = d.armGrantTimer(peerID, gen, remaining)
		}
		return
	}
	d.stopGrantTimer(peerID)
	d.cancelPeerSessions(peerID)
	d.logger.Info("temporary access expired", "peer_id", peerID, "gen", gen)
}

func (d *Daemon) wakeGrantSweeper() {
	select {
	case d.grantSweepWake <- struct{}{}:
	default:
	}
}

// runGrantSweeper periodically checks wall-clock deadlines only while temporary grants exist,
// ensuring sessions and jobs are still reaped promptly after host sleep/suspend pauses monotonic timers.
// Once awake, a steady ticker drives sweeps so frequent renewals on other peers cannot starve expiry.
func (d *Daemon) runGrantSweeper(ctx context.Context) {
	interval := d.cfg.GrantSweepInterval
	if interval <= 0 {
		interval = defaultGrantSweepInterval
	}
	for {
		if d.peers == nil || !d.peers.HasGrants() {
			select {
			case <-d.grantSweepWake:
				continue
			case <-ctx.Done():
				return
			}
		}
		ticker := time.NewTicker(interval)
		for d.peers.HasGrants() {
			select {
			case <-ctx.Done():
				ticker.Stop()
				return
			case <-ticker.C:
				for _, eg := range d.peers.ExpiredGrants() {
					d.expireGrant(eg.PeerID, eg.Gen)
				}
			}
		}
		ticker.Stop()
	}
}

func (d *Daemon) cancelPeerSessions(peerID string) {
	if d.beforeCancelPeer != nil {
		d.beforeCancelPeer(peerID)
	}
	d.mu.Lock()
	sessMap := d.sessions[peerID]
	delete(d.sessions, peerID)
	d.mu.Unlock()

	for _, s := range sessMap {
		s.cancel()
		_ = s.conn.Close()
	}
	if d.execCap != nil {
		d.execCap.CancelPeer(peerID)
	}
}

func (d *Daemon) reserveSessionSlot(raw net.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing || d.totalSessions >= maxConcurrentSessions {
		return false
	}
	d.totalSessions++
	d.rawConns[raw] = struct{}{}
	return true
}

func (d *Daemon) releaseSessionSlot(raw net.Conn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.rawConns, raw)
	if d.totalSessions > 0 {
		d.totalSessions--
	}
}

func (d *Daemon) registerSession(peerID, sessID string, s activeSession) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sessions[peerID] == nil {
		d.sessions[peerID] = make(map[string]activeSession)
	}
	d.sessions[peerID][sessID] = s
}

func (d *Daemon) unregisterSession(peerID, sessID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if m := d.sessions[peerID]; m != nil {
		delete(m, sessID)
		if len(m) == 0 {
			delete(d.sessions, peerID)
		}
	}
}

func (d *Daemon) markClosingAndCloseAll() {
	d.mu.Lock()
	d.closing = true
	allSess := d.sessions
	d.sessions = make(map[string]map[string]activeSession)
	raws := make([]net.Conn, 0, len(d.rawConns))
	for c := range d.rawConns {
		raws = append(raws, c)
	}
	if d.pairSlot != nil {
		select {
		case d.pairSlot.decisionCh <- false:
		default:
		}
	}
	timers := make([]*time.Timer, 0, len(d.grantTimers))
	for _, t := range d.grantTimers {
		timers = append(timers, t)
	}
	clear(d.grantTimers)
	d.mu.Unlock()

	for _, t := range timers {
		t.Stop()
	}

	for _, m := range allSess {
		for _, s := range m {
			s.cancel()
			_ = s.conn.Close()
		}
	}
	for _, c := range raws {
		_ = c.Close()
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
