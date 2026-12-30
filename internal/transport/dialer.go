package transport

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"golang.org/x/sync/singleflight"
)

const (
	defaultCacheHeadStart = 150 * time.Millisecond
	defaultMDNSTimeout    = 900 * time.Millisecond
	defaultDialTimeout    = 1500 * time.Millisecond
	maxDialConcurrency    = 4
	maxMDNSCandidates     = 8
	subnetDialTimeout     = 1350 * time.Millisecond
	maxSubnetDials        = 128
	subnetFailureCooldown = 3 * time.Second
)

// TargetEndpoint holds the immutable identity and cached LAN endpoints needed to dial a peer.
// Keeping this struct independent of store avoids coupling transport to persistence.
type TargetEndpoint struct {
	DeviceID  string
	Slug      string
	X25519Pub []byte
	LANAddrs  []string
}

// DialConfig configures LAN dialing with optional explicit --addr override.
type DialConfig struct {
	Local        *identity.Identity
	Target       TargetEndpoint
	ExplicitAddr string
	MDNSTimeout  time.Duration
	DialTimeout  time.Duration
	MDNSLookup   func(ctx context.Context, deviceID string) ([]string, error)
}

var (
	subnetRecoveryGroup singleflight.Group
	subnetBackoffMu     sync.Mutex
	subnetLastFailed    = make(map[string]time.Time)
)

// DialIK establishes a verified 1-RTT Noise_IK connection to cfg.Target.
//
// When ExplicitAddr is set, it dials that endpoint strictly without falling back to
// discovery so routing diagnostics stay predictable. Otherwise it tries cached LAN
// addresses, mDNS, and coalesced /24 private IPv4 subnet recovery, closing all losing
// connections before returning.
func DialIK(ctx context.Context, cfg DialConfig) (*noise.Conn, string, error) {
	return dialIK(ctx, cfg, dialOneIK)
}

type dialFunc func(context.Context, string, *identity.Identity, []byte, time.Duration, time.Duration) (*noise.Conn, error)

func dialIK(ctx context.Context, cfg DialConfig, dial dialFunc) (*noise.Conn, string, error) {
	if cfg.Local == nil {
		return nil, "", fmt.Errorf("local identity is required")
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	mdnsTimeout := cfg.MDNSTimeout
	if mdnsTimeout <= 0 {
		mdnsTimeout = defaultMDNSTimeout
	}

	// Explicit --addr connects strictly to the requested endpoint without silent fallback.
	if addr := strings.TrimSpace(cfg.ExplicitAddr); addr != "" {
		conn, err := dial(ctx, addr, cfg.Local, cfg.Target.X25519Pub, dialTimeout, dialTimeout)
		if err == nil {
			return conn, addr, nil
		}
		return nil, "", &protocol.ErrorDetail{
			Code:           protocol.ErrOffline,
			Target:         cfg.Target.Slug,
			ExecutionState: protocol.StateNotStarted,
			Message:        fmt.Sprintf("could not reach '%s' at explicit address %s", cfg.Target.Slug, addr),
			Diagnostics:    []string{fmt.Sprintf("--addr %s: %v", addr, err)},
			Next:           "verify the address/port or omit '--addr' to use automatic LAN discovery.",
		}
	}

	cfg.Target.LANAddrs = FilterLANCandidates(cfg.Target.LANAddrs)

	lookupFn := cfg.MDNSLookup
	if lookupFn == nil {
		lookupFn = func(lctx context.Context, id string) ([]string, error) {
			return LookupMDNS(lctx, id, mdnsTimeout, maxMDNSCandidates)
		}
	}

	start := time.Now()
	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	type dialWin struct {
		conn *noise.Conn
		addr string
	}
	winNotify := make(chan struct{})
	sem := make(chan struct{}, maxDialConcurrency)

	var (
		mu       sync.Mutex
		won      bool
		winner   dialWin
		tried    = make(map[string]struct{})
		diagList []string
		cachedWG sync.WaitGroup
		mdnsWG   sync.WaitGroup
	)

	closeWinner := func() {
		mu.Lock()
		c := winner.conn
		winner.conn = nil
		mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}

	recordWin := func(conn *noise.Conn, targetAddr string) {
		mu.Lock()
		if !won && ctx.Err() == nil {
			won = true
			winner = dialWin{conn: conn, addr: targetAddr}
			close(winNotify)
			mu.Unlock()
			cancelRace()
			return
		}
		mu.Unlock()
		_ = conn.Close()
	}

	launchTo := func(wg *sync.WaitGroup, addrs []string) {
		for _, addr := range addrs {
			addr := strings.TrimSpace(addr)
			if addr == "" {
				continue
			}
			mu.Lock()
			if won {
				mu.Unlock()
				return
			}
			if _, ok := tried[addr]; ok {
				mu.Unlock()
				continue
			}
			tried[addr] = struct{}{}
			mu.Unlock()

			wg.Add(1)
			go func(targetAddr string) {
				defer wg.Done()
				if len(addrs) > 0 && privateIPv4(addrs[0]) && !privateIPv4(targetAddr) {
					select {
					case <-time.After(defaultCacheHeadStart):
					case <-raceCtx.Done():
						return
					}
				}
				select {
				case sem <- struct{}{}:
				case <-raceCtx.Done():
					return
				}
				defer func() { <-sem }()

				conn, err := dial(raceCtx, targetAddr, cfg.Local, cfg.Target.X25519Pub, dialTimeout, dialTimeout)
				if err != nil {
					mu.Lock()
					diagList = append(diagList, fmt.Sprintf("%s: %v", targetAddr, err))
					mu.Unlock()
					return
				}
				recordWin(conn, targetAddr)
			}(addr)
		}
	}

	cachedDone := make(chan struct{})
	if len(cfg.Target.LANAddrs) > 0 {
		launchTo(&cachedWG, cfg.Target.LANAddrs)
		go func() {
			cachedWG.Wait()
			close(cachedDone)
		}()
		timer := time.NewTimer(defaultCacheHeadStart)
		select {
		case <-winNotify:
			timer.Stop()
			cachedWG.Wait()
			return winner.conn, winner.addr, nil
		case <-cachedDone:
			timer.Stop()
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			cachedWG.Wait()
			closeWinner()
			return nil, "", ctx.Err()
		}
	} else {
		close(cachedDone)
	}

	// Cache empty or head-start elapsed/failed: query mDNS and race fresh candidates.
	mdnsAddrs, mdnsErr := lookupFn(raceCtx, cfg.Target.DeviceID)
	mdnsAddrs = FilterLANCandidates(mdnsAddrs)
	if mdnsErr != nil {
		mu.Lock()
		diagList = append(diagList, fmt.Sprintf("mdns: %v", mdnsErr))
		mu.Unlock()
	} else if len(mdnsAddrs) == 0 {
		mu.Lock()
		diagList = append(diagList, "mdns: no candidates found")
		mu.Unlock()
	} else {
		launchTo(&mdnsWG, mdnsAddrs)
	}

	knownDone := make(chan struct{})
	go func() {
		<-cachedDone
		mdnsWG.Wait()
		close(knownDone)
	}()

	// Wait briefly for cached + mDNS attempts before starting active /24 recovery.
	candidates, subnetLabel := subnetCandidates(cfg.Target.LANAddrs)
	if len(candidates) > 0 {
		waitBudget := dialTimeout
		if len(mdnsAddrs) == 0 {
			waitBudget = dialTimeout - time.Since(start)
		}
		if waitBudget > 0 {
			timer := time.NewTimer(waitBudget)
			select {
			case <-winNotify:
				timer.Stop()
				<-knownDone
				return winner.conn, winner.addr, nil
			case <-knownDone:
				timer.Stop()
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				<-knownDone
				closeWinner()
				return nil, "", ctx.Err()
			}
		}

		if raceCtx.Err() == nil {
			mu.Lock()
			var queue []string
			for _, addr := range candidates {
				if _, ok := tried[addr]; !ok {
					queue = append(queue, addr)
				}
			}
			mu.Unlock()

			if len(queue) > 0 {
				discoveredAddr, probed, scanErr := coalescedSubnetProbe(raceCtx, cfg, queue, dial, dialTimeout)
				if scanErr == nil && discoveredAddr != "" {
					// Open a fresh authenticated connection for this caller to the discovered endpoint.
					conn, err := dial(raceCtx, discoveredAddr, cfg.Local, cfg.Target.X25519Pub, dialTimeout, dialTimeout)
					if err == nil {
						recordWin(conn, discoveredAddr)
					} else {
						mu.Lock()
						diagList = append(diagList, fmt.Sprintf("subnet %s (%s): %v", subnetLabel, discoveredAddr, err))
						mu.Unlock()
					}
				} else if probed > 0 {
					mu.Lock()
					diagList = append(diagList, fmt.Sprintf("subnet %s: no matching device found (%d probed)", subnetLabel, probed))
					mu.Unlock()
				} else if scanErr != nil {
					mu.Lock()
					diagList = append(diagList, fmt.Sprintf("subnet %s: %v", subnetLabel, scanErr))
					mu.Unlock()
				}
			}
		}
	}

	select {
	case <-winNotify:
		<-knownDone
		return winner.conn, winner.addr, nil
	case <-knownDone:
		mu.Lock()
		hasWin := won
		w := winner
		mu.Unlock()
		if hasWin {
			return w.conn, w.addr, nil
		}
	case <-ctx.Done():
		<-knownDone
		closeWinner()
		return nil, "", ctx.Err()
	}

	mu.Lock()
	diags := append([]string(nil), diagList...)
	mu.Unlock()
	return nil, "", &protocol.ErrorDetail{
		Code:           protocol.ErrOffline,
		Target:         cfg.Target.Slug,
		ExecutionState: protocol.StateNotStarted,
		Message:        fmt.Sprintf("could not reach '%s' over LAN", cfg.Target.Slug),
		Diagnostics:    diags,
		Next:           "verify target daemon is running ('lanx daemon status') or pass '--addr <host:port>'.",
	}
}

type subnetProbeResult struct {
	addr   string
	probed int
}

// coalescedSubnetProbe ensures concurrent callers (for example multiple local port-forward
// sockets) share a single /24 probe per device rather than launching parallel scan storms.
func coalescedSubnetProbe(ctx context.Context, cfg DialConfig, queue []string, dial dialFunc, dialTimeout time.Duration) (string, int, error) {
	key := cfg.Target.DeviceID
	if key == "" {
		key = cfg.Target.Slug
	}
	subnetBackoffMu.Lock()
	lastFail, ok := subnetLastFailed[key]
	subnetBackoffMu.Unlock()
	if ok && time.Since(lastFail) < subnetFailureCooldown {
		return "", 0, fmt.Errorf("recent subnet recovery cooldown active")
	}

	ch := subnetRecoveryGroup.DoChan(key, func() (any, error) {
		probeCtx, cancel := context.WithTimeout(context.Background(), max(dialTimeout*4, 6*time.Second))
		defer cancel()

		connectTimeout := min(subnetDialTimeout, dialTimeout)
		var (
			wg      sync.WaitGroup
			next    atomic.Int64
			mu      sync.Mutex
			found   string
			probedN atomic.Int64
		)
		workers := min(maxSubnetDials, len(queue))
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					if probeCtx.Err() != nil {
						return
					}
					idx := int(next.Add(1) - 1)
					if idx >= len(queue) {
						return
					}
					targetAddr := queue[idx]
					probedN.Add(1)
					conn, err := dial(probeCtx, targetAddr, cfg.Local, cfg.Target.X25519Pub, connectTimeout, dialTimeout)
					if err != nil {
						continue
					}
					_ = conn.Close()
					mu.Lock()
					if found == "" {
						found = targetAddr
						cancel()
					}
					mu.Unlock()
					return
				}
			}()
		}
		wg.Wait()
		if found == "" {
			subnetBackoffMu.Lock()
			subnetLastFailed[key] = time.Now()
			subnetBackoffMu.Unlock()
		} else {
			subnetBackoffMu.Lock()
			delete(subnetLastFailed, key)
			subnetBackoffMu.Unlock()
		}
		return subnetProbeResult{addr: found, probed: int(probedN.Load())}, nil
	})

	select {
	case res := <-ch:
		if res.Err != nil {
			return "", 0, res.Err
		}
		r := res.Val.(subnetProbeResult)
		return r.addr, r.probed, nil
	case <-ctx.Done():
		return "", 0, ctx.Err()
	}
}

// ResetSubnetBackoff clears cached subnet cooldown state (for deterministic tests).
func ResetSubnetBackoff() {
	subnetBackoffMu.Lock()
	clear(subnetLastFailed)
	subnetBackoffMu.Unlock()
}

// Only the first remembered private IPv4 supplies a subnet and port for recovery.
// Hosts are ordered outward from the last known host octet so nearby DHCP leases
// are probed in the first wave.
func subnetCandidates(addrs []string) ([]string, string) {
	for _, addr := range addrs {
		endpoint, err := netip.ParseAddrPort(addr)
		if err != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsPrivate() || endpoint.Port() == 0 {
			continue
		}
		prefix := netip.PrefixFrom(endpoint.Addr(), 24).Masked()
		base := prefix.Addr().As4()
		origin := int(endpoint.Addr().As4()[3])
		port := strconv.Itoa(int(endpoint.Port()))
		candidates := make([]string, 0, 254)
		for delta := 1; delta <= 254; delta++ {
			if low := origin - delta; low >= 1 && low <= 254 {
				base[3] = byte(low)
				candidates = append(candidates, net.JoinHostPort(netip.AddrFrom4(base).String(), port))
			}
			if high := origin + delta; high >= 1 && high <= 254 {
				base[3] = byte(high)
				candidates = append(candidates, net.JoinHostPort(netip.AddrFrom4(base).String(), port))
			}
		}
		return candidates, fmt.Sprintf("%s:%s", prefix.String(), port)
	}
	return nil, ""
}

func dialOneIK(ctx context.Context, addr string, local *identity.Identity, peerStatic []byte, connectTimeout, handshakeTimeout time.Duration) (*noise.Conn, error) {
	tcpCtx, tcpCancel := context.WithTimeout(ctx, connectTimeout)
	d := net.Dialer{KeepAlive: tcpKeepAlive}
	raw, err := d.DialContext(tcpCtx, "tcp", addr)
	tcpCancel()
	if err != nil {
		return nil, err
	}
	hsCtx, hsCancel := context.WithTimeout(ctx, handshakeTimeout)
	defer hsCancel()
	stopCancel := context.AfterFunc(hsCtx, func() {
		_ = raw.Close()
	})
	conn, err := noise.DialIK(raw, local, peerStatic)
	if !stopCancel() && err == nil {
		err = hsCtx.Err()
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}
