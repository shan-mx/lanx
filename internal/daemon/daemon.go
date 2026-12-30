package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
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

const maxConcurrentSessions = 64

// Config configures the foreground lanx daemon.
type Config struct {
	Home       string
	ListenAddr string // "" -> default :54117, "none" -> control + forwards only (no LAN listener)
	Name       string
	EnableMDNS bool
	Logger     *slog.Logger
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

	mu            sync.Mutex
	closing       bool
	ln            net.Listener
	mdnsServer    *zeroconf.Server
	mdnsActive    bool
	mdnsErr       string
	rawConns      map[net.Conn]struct{}
	sessions      map[string]map[string]activeSession // peerID -> sessionID -> activeSession
	totalSessions int
	pairSlot      *pairingSlot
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
		cfg:      cfg,
		id:       id,
		logger:   logger,
		rawConns: make(map[net.Conn]struct{}),
		sessions: make(map[string]map[string]activeSession),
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
	// 1. Drain control-plane HTTP mutations; 2. Wait for LAN handlers; 3. Stop forwards & jobs.
	d.markClosingAndCloseAll()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = ctrlSrv.Shutdown(shutCtx)
	shutCancel()
	<-ctrlDone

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

		if !d.peers.IsActive(peer.PeerID, peer.Epoch) {
			return
		}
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
	}
}

func (d *Daemon) ListPeers() []store.Peer {
	return d.peers.List()
}

func (d *Daemon) RevokePeer(peer string) (store.Peer, error) {
	removed, err := d.peers.Revoke(peer)
	if err != nil {
		return store.Peer{}, err
	}
	d.cancelPeerSessions(removed.PeerID)
	d.logger.Info("revoked peer", "peer_id", removed.PeerID, "name", removed.Name)
	return removed, nil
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

func (d *Daemon) cancelPeerSessions(peerID string) {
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
	d.mu.Unlock()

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
