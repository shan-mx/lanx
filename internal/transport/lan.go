package transport

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultListenAddr is the fixed default LAN TCP port for lanx daemons.
	DefaultListenAddr = ":54117"
	tcpKeepAlive      = 15 * time.Second
)

// ListenLAN binds a TCP listener on listenAddr (or DefaultListenAddr if empty)
// and returns it alongside advertised LAN host:port addresses.
func ListenLAN(listenAddr string) (net.Listener, []string, error) {
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = DefaultListenAddr
	}
	lc := net.ListenConfig{KeepAlive: tcpKeepAlive}
	ln, err := lc.Listen(context.Background(), "tcp", listenAddr)
	if err != nil {
		return nil, nil, err
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, nil, fmt.Errorf("unexpected listener address type %T", ln.Addr())
	}
	addrs := AdvertisedLANAddrs(tcpAddr.IP, tcpAddr.Port)
	return ln, addrs, nil
}

// AdvertisedLANAddrs returns candidate host:port addresses reachable on the LAN.
// If bound to a specific non-unspecified IP, only that IP is advertised.
func AdvertisedLANAddrs(boundIP net.IP, port int) []string {
	portStr := strconv.Itoa(port)
	if boundIP != nil && !boundIP.IsUnspecified() {
		return []string{net.JoinHostPort(boundIP.String(), portStr)}
	}

	var v4, v6 []string
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || virtualBridge(iface.Name) {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsMulticast() {
					continue
				}
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					v4 = append(v4, net.JoinHostPort(ip4.String(), portStr))
				} else if !ipNet.IP.IsLinkLocalUnicast() {
					v6 = append(v6, net.JoinHostPort(ipNet.IP.String(), portStr))
				}
			}
		}
	}

	out := FilterLANCandidates(append(v4, v6...))
	if len(out) == 0 {
		out = append(out, net.JoinHostPort("127.0.0.1", portStr))
	}
	return out
}

// Identify virtual bridges by interface prefix rather than blanket exclusion of real 172.16/12 LANs.
func virtualBridge(name string) bool {
	for _, prefix := range []string{"docker", "br-", "veth", "virbr", "bridge", "orbstack"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

var benchmarkNet = netip.MustParsePrefix("198.18.0.0/15")

func privateIPv4(addr string) bool {
	ep, err := netip.ParseAddrPort(addr)
	return err == nil && ep.Addr().Is4() && ep.Addr().IsPrivate() && ep.Port() != 0
}

// FilterLANCandidates strips proxy benchmark ranges (198.18.0.0/15) and non-routable
// endpoints while placing private IPv4 addresses first.
func FilterLANCandidates(addrs []string) []string {
	var local, other []string
	for _, addr := range addrs {
		addr = strings.TrimSpace(addr)
		if ep, err := netip.ParseAddrPort(addr); err == nil {
			ip := ep.Addr().Unmap()
			if ep.Port() == 0 || benchmarkNet.Contains(ip) || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
				continue
			}
		}
		if privateIPv4(addr) {
			local = append(local, addr)
		} else if addr != "" {
			other = append(other, addr)
		}
	}
	return append(local, other...)
}

// PromoteLANAddr keeps the authenticated endpoint and, when needed, one private IPv4
// anchor for future /24 subnet recovery.
func PromoteLANAddr(existing []string, winner string) []string {
	out := FilterLANCandidates([]string{winner})
	if !privateIPv4(winner) {
		for _, addr := range existing {
			if privateIPv4(addr) {
				out = append(out, addr)
				break
			}
		}
	}
	return out
}
