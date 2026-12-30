package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shan-mx/lanx/internal/protocol"
)

const forwardsFileName = "forwards.json"

// ForwardRule is a persisted local->remote loopback port-forward entry in forwards.json.
type ForwardRule struct {
	ID         string    `json:"id"`
	DeviceID   string    `json:"device_id"`
	DeviceSlug string    `json:"device_slug"`
	ListenAddr string    `json:"listen_addr"`
	RemoteHost string    `json:"remote_host"`
	RemotePort int       `json:"remote_port"`
	CreatedAt  time.Time `json:"created_at"`
}

// ForwardSpec represents one parsed local->remote forwarding specification.
type ForwardSpec struct {
	LocalHost  string
	LocalPort  int
	RemoteHost string
	RemotePort int
}

func (s ForwardSpec) ListenAddr() string {
	return net.JoinHostPort(s.LocalHost, strconv.Itoa(s.LocalPort))
}

func (s ForwardSpec) RemoteAddr() string {
	return net.JoinHostPort(s.RemoteHost, strconv.Itoa(s.RemotePort))
}

// ParseForwardSpec parses PORT, LOCAL_PORT:REMOTE_PORT,
// LOCAL_HOST:LOCAL_PORT:REMOTE_PORT, or LOCAL_HOST:LOCAL_PORT:REMOTE_HOST:REMOTE_PORT.
func ParseForwardSpec(raw string, allowEphemeral bool) (ForwardSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: "forward spec must not be empty"}
	}
	parts, err := splitForwardSpec(raw)
	if err != nil {
		return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid forward spec %q: %v", raw, err)}
	}

	var spec ForwardSpec
	switch len(parts) {
	case 1:
		p, err := parsePort(parts[0], false)
		if err != nil {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid forward spec %q: %v", raw, err)}
		}
		spec = ForwardSpec{LocalHost: "127.0.0.1", LocalPort: p, RemoteHost: "127.0.0.1", RemotePort: p}
	case 2:
		lp, err := parsePort(parts[0], allowEphemeral)
		if err != nil {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid local port in %q: %v", raw, err)}
		}
		rp, err := parsePort(parts[1], false)
		if err != nil {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid remote port in %q: %v", raw, err)}
		}
		spec = ForwardSpec{LocalHost: "127.0.0.1", LocalPort: lp, RemoteHost: "127.0.0.1", RemotePort: rp}
	case 3:
		lh, ok := protocol.NormalizeLoopbackHost(parts[0])
		if !ok {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("local host %q must be loopback (127.0.0.1, ::1, or localhost)", parts[0])}
		}
		if lh == "localhost" {
			lh = "127.0.0.1"
		}
		lp, err := parsePort(parts[1], allowEphemeral)
		if err != nil {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid local port in %q: %v", raw, err)}
		}
		rp, err := parsePort(parts[2], false)
		if err != nil {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid remote port in %q: %v", raw, err)}
		}
		spec = ForwardSpec{LocalHost: lh, LocalPort: lp, RemoteHost: "127.0.0.1", RemotePort: rp}
	case 4:
		lh, ok := protocol.NormalizeLoopbackHost(parts[0])
		if !ok {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("local host %q must be loopback (127.0.0.1, ::1, or localhost)", parts[0])}
		}
		if lh == "localhost" {
			lh = "127.0.0.1"
		}
		lp, err := parsePort(parts[1], allowEphemeral)
		if err != nil {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid local port in %q: %v", raw, err)}
		}
		rh, ok := protocol.NormalizeLoopbackHost(parts[2])
		if !ok {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("remote host %q must be loopback (127.0.0.1, ::1, or localhost)", parts[2])}
		}
		rp, err := parsePort(parts[3], false)
		if err != nil {
			return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid remote port in %q: %v", raw, err)}
		}
		spec = ForwardSpec{LocalHost: lh, LocalPort: lp, RemoteHost: rh, RemotePort: rp}
	default:
		return ForwardSpec{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid forward spec %q", raw)}
	}
	return spec, nil
}

// PrepareForwardRule validates and normalizes a ForwardRule before persistence or activation.
func PrepareForwardRule(rule ForwardRule) (ForwardRule, error) {
	rule.DeviceID = strings.TrimSpace(rule.DeviceID)
	rule.DeviceSlug = strings.TrimSpace(rule.DeviceSlug)
	if rule.DeviceID == "" {
		return ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: "forward rule requires device_id"}
	}
	if rule.DeviceSlug == "" {
		rule.DeviceSlug = rule.DeviceID
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(rule.ListenAddr))
	if err != nil {
		return ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid listen address %q: %v", rule.ListenAddr, err)}
	}
	lh, ok := protocol.NormalizeLoopbackHost(host)
	if !ok {
		return ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("listen host %q must be loopback (127.0.0.1, ::1, or localhost)", host)}
	}
	if lh == "localhost" {
		lh = "127.0.0.1"
	}
	lp, err := parsePort(portStr, false)
	if err != nil {
		return ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid listen port in %q: %v", rule.ListenAddr, err)}
	}
	rule.ListenAddr = net.JoinHostPort(lh, strconv.Itoa(lp))

	rh, ok := protocol.NormalizeLoopbackHost(rule.RemoteHost)
	if !ok {
		return ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("remote host %q must be loopback (127.0.0.1, ::1, or localhost)", rule.RemoteHost)}
	}
	rule.RemoteHost = rh
	if rule.RemotePort < 1 || rule.RemotePort > 65535 {
		return ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("invalid remote port %d (must be 1..65535)", rule.RemotePort)}
	}
	if strings.TrimSpace(rule.ID) == "" {
		rule.ID = randomForwardID()
	}
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}
	return rule, nil
}

// LoadForwards reads and validates <home>/forwards.json (returning nil if absent).
func LoadForwards(home string) ([]ForwardRule, error) {
	path := filepath.Join(home, forwardsFileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var list []ForwardRule
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("corrupt %s: %w", path, err)
	}
	validated := make([]ForwardRule, 0, len(list))
	seenAddr := make(map[string]struct{}, len(list))
	seenID := make(map[string]struct{}, len(list))
	for _, r := range list {
		norm, err := PrepareForwardRule(r)
		if err != nil {
			return nil, fmt.Errorf("invalid forward rule in %s: %w", path, err)
		}
		if _, dup := seenAddr[norm.ListenAddr]; dup {
			return nil, fmt.Errorf("duplicate listen address %s in %s", norm.ListenAddr, path)
		}
		if _, dup := seenID[norm.ID]; dup {
			return nil, fmt.Errorf("duplicate forward id %s in %s", norm.ID, path)
		}
		seenAddr[norm.ListenAddr] = struct{}{}
		seenID[norm.ID] = struct{}{}
		validated = append(validated, norm)
	}
	return validated, nil
}

// SaveForwards atomically persists forwards.json sorted by listen_addr.
func SaveForwards(home string, rules []ForwardRule) error {
	sorted := slices.Clone(rules)
	slices.SortFunc(sorted, func(a, b ForwardRule) int {
		if cmp := strings.Compare(a.ListenAddr, b.ListenAddr); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.ID, b.ID)
	})
	return WriteJSONAtomic(home, filepath.Join(home, forwardsFileName), sorted)
}

// MatchForwardRule checks whether target matches a rule by ID, listen address, or local port.
func MatchForwardRule(r ForwardRule, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	if r.ID == target || r.ListenAddr == target {
		return true
	}
	_, port, err := net.SplitHostPort(r.ListenAddr)
	return err == nil && port == target
}

func splitForwardSpec(s string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inBrackets := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case '[':
			if inBrackets {
				return nil, errors.New("nested '['")
			}
			inBrackets = true
			cur.WriteByte(ch)
		case ']':
			if !inBrackets {
				return nil, errors.New("unmatched ']'")
			}
			inBrackets = false
			cur.WriteByte(ch)
		case ':':
			if inBrackets {
				cur.WriteByte(ch)
			} else {
				parts = append(parts, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if inBrackets {
		return nil, errors.New("unclosed '['")
	}
	parts = append(parts, cur.String())
	return parts, nil
}

func parsePort(raw string, allowZero bool) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	minPort := 1
	if allowZero {
		minPort = 0
	}
	if p < minPort || p > 65535 {
		return 0, fmt.Errorf("port %d out of range (%d..65535)", p, minPort)
	}
	return p, nil
}

func randomForwardID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "fwd_" + hex.EncodeToString(b[:])
}
