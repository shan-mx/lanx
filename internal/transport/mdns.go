package transport

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/grandcat/zeroconf"
)

const (
	MDNSService = "_lanx._tcp"
	MDNSDomain  = "local."
)

// AdvertiseMDNS registers deterministic instance <deviceID>._lanx._tcp.local.
func AdvertiseMDNS(deviceID, name string, port int) (*zeroconf.Server, error) {
	txt := []string{"v=1", "id=" + deviceID}
	if strings.TrimSpace(name) != "" {
		txt = append(txt, "name="+strings.TrimSpace(name))
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var active []net.Interface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 && iface.Flags&net.FlagMulticast != 0 && !virtualBridge(iface.Name) {
			active = append(active, iface)
		}
	}
	if len(active) == 0 {
		return nil, fmt.Errorf("no active LAN multicast interface")
	}
	return zeroconf.Register(deviceID, MDNSService, MDNSDomain, port, txt, active)
}

// LookupMDNS performs a bounded lookup for <deviceID>._lanx._tcp.local.
// Returned addresses are unverified candidates; callers MUST verify via Noise_IK before trusting.
func LookupMDNS(ctx context.Context, deviceID string, timeout time.Duration, maxCandidates int) ([]string, error) {
	if timeout <= 0 {
		timeout = 900 * time.Millisecond
	}
	if maxCandidates <= 0 {
		maxCandidates = 8
	}
	resolver, err := zeroconf.NewResolver(nil)
	if err != nil {
		return nil, fmt.Errorf("create mDNS resolver: %w", err)
	}

	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	entries := make(chan *zeroconf.ServiceEntry, 16)
	done := make(chan error, 1)
	go func() {
		done <- resolver.Lookup(lookupCtx, deviceID, MDNSService, MDNSDomain, entries)
	}()

	var candidates []string
	seen := make(map[string]struct{})
	addAddr := func(addr string) {
		if len(candidates) >= maxCandidates {
			return
		}
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		candidates = append(candidates, addr)
	}

	for {
		select {
		case entry, ok := <-entries:
			if !ok {
				return candidates, <-done
			}
			if entry == nil || entry.Port <= 0 || !matchesDeviceID(entry, deviceID) {
				continue
			}
			for _, a := range extractEntryAddrs(entry) {
				addAddr(a)
			}
			if len(candidates) >= maxCandidates {
				cancel()
			}
		case <-lookupCtx.Done():
			return candidates, nil
		}
	}
}

func extractEntryAddrs(entry *zeroconf.ServiceEntry) []string {
	portStr := strconv.Itoa(entry.Port)
	var out []string
	for _, ip := range entry.AddrIPv4 {
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		out = append(out, net.JoinHostPort(ip.String(), portStr))
	}
	for _, ip := range entry.AddrIPv6 {
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		out = append(out, net.JoinHostPort(ip.String(), portStr))
	}
	return FilterLANCandidates(out)
}

func matchesDeviceID(entry *zeroconf.ServiceEntry, deviceID string) bool {
	if entry == nil || deviceID == "" {
		return false
	}
	if entry.Instance == deviceID {
		return true
	}
	for _, t := range entry.Text {
		if v, ok := strings.CutPrefix(t, "id="); ok && v == deviceID {
			return true
		}
	}
	return false
}
