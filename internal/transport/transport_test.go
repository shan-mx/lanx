package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
)

func TestFilterLANCandidates(t *testing.T) {
	got := FilterLANCandidates([]string{
		"198.18.0.1:54117",
		"127.0.0.1:54117",
		"192.168.1.10:54117",
		"[fe80::1]:54117",
	})
	if len(got) != 2 || got[0] != "192.168.1.10:54117" || got[1] != "127.0.0.1:54117" {
		t.Fatalf("unexpected candidates: %v", got)
	}
}

func TestExplicitAddrDoesNotFallBack(t *testing.T) {
	localID, _ := identity.Generate()
	targetID, _ := identity.Generate()
	mdnsCalled := false
	_, _, err := dialIK(context.Background(), DialConfig{
		Local: localID,
		Target: TargetEndpoint{
			DeviceID:  targetID.DeviceID,
			Slug:      "macbook",
			X25519Pub: targetID.X25519Pub,
			LANAddrs:  []string{"192.168.1.10:54117"},
		},
		ExplicitAddr: "127.0.0.1:1",
		DialTimeout:  100 * time.Millisecond,
		MDNSLookup: func(context.Context, string) ([]string, error) {
			mdnsCalled = true
			return nil, nil
		},
	}, func(_ context.Context, _ string, _ *identity.Identity, _ []byte, _, _ time.Duration) (*noise.Conn, error) {
		return nil, errors.New("refused")
	})
	if err == nil {
		t.Fatal("expected explicit --addr failure")
	}
	if mdnsCalled {
		t.Fatal("explicit --addr must not fall back to mDNS discovery")
	}
}

func TestCoalescedSubnetRecovery(t *testing.T) {
	ResetSubnetBackoff()
	defer ResetSubnetBackoff()

	localID, _ := identity.Generate()
	targetID, _ := identity.Generate()

	// Spin up a real Noise_IK listener on loopback and intercept probes to 192.168.99.12:54117.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				conn, _, err := noise.Accept(c, noise.AcceptConfig{
					Identity:     targetID,
					LookupPeerIK: func([]byte) bool { return true },
				})
				if err == nil {
					defer conn.Close()
					_, _ = conn.Read(make([]byte, 1))
				}
			}(raw)
		}
	}()

	var subnetProbes atomic.Int64
	fakeDial := func(ctx context.Context, addr string, local *identity.Identity, pub []byte, ct, ht time.Duration) (*noise.Conn, error) {
		if addr == "192.168.99.12:54117" {
			return dialOneIK(ctx, ln.Addr().String(), local, pub, ct, ht)
		}
		if addr != "192.168.99.10:54117" {
			subnetProbes.Add(1)
			time.Sleep(15 * time.Millisecond)
		}
		return nil, errors.New("unreachable")
	}

	const callers = 6
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, addr, err := dialIK(context.Background(), DialConfig{
				Local: localID,
				Target: TargetEndpoint{
					DeviceID:  targetID.DeviceID,
					Slug:      "drifted",
					X25519Pub: targetID.X25519Pub,
					LANAddrs:  []string{"192.168.99.10:54117"},
				},
				DialTimeout: 80 * time.Millisecond,
				MDNSTimeout: 10 * time.Millisecond,
				MDNSLookup:  func(context.Context, string) ([]string, error) { return nil, nil },
			}, fakeDial)
			if err != nil {
				errs <- err
				return
			}
			_ = conn.Close()
			if addr != "192.168.99.12:54117" {
				errs <- &protocol.ErrorDetail{Code: protocol.ErrInternal, Message: "wrong recovered addr: " + addr}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("caller failed: %v", err)
	}
	// With 6 concurrent callers coalesced via singleflight, total non-winning probes must stay far below 6*250.
	if got := subnetProbes.Load(); got > 300 {
		t.Fatalf("expected coalesced subnet scan, got %d probes", got)
	}
}
