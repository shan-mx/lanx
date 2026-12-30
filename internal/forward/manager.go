package forward

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shan-mx/lanx/internal/client"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

const maxRuleConns = 64

// RuleStatus combines a persisted ForwardRule with live daemon runtime state.
type RuleStatus struct {
	store.ForwardRule
	State       string     `json:"state"` // listening | error | stopped
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
}

type runningRule struct {
	rule        store.ForwardRule
	ln          net.Listener
	cancel      context.CancelFunc
	state       string
	lastError   string
	lastErrorAt *time.Time
}

// Manager hosts persistent outbound loopback port forwards inside the local lanx daemon.
type Manager struct {
	home    string
	localID *identity.Identity
	devices *store.DeviceStore

	mu      sync.Mutex
	baseCtx context.Context
	closed  bool
	rules   map[string]*runningRule // keyed by ForwardRule.ID
	wg      sync.WaitGroup
}

// NewManager loads and validates persisted forwards from <home>/forwards.json without binding yet.
// Must be called while holding the daemon exclusive lock.
func NewManager(home string, localID *identity.Identity) (*Manager, error) {
	list, err := store.LoadForwards(home)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		home:    home,
		localID: localID,
		devices: store.OpenDeviceStore(home),
		rules:   make(map[string]*runningRule, len(list)),
	}
	for _, r := range list {
		m.rules[r.ID] = &runningRule{rule: r, state: "stopped"}
	}
	return m, nil
}

// Start binds and serves all persisted forward rules. Per-rule bind failures are recorded
// on the rule status without aborting daemon startup.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	m.baseCtx = ctx
	items := make([]*runningRule, 0, len(m.rules))
	for _, rr := range m.rules {
		items = append(items, rr)
	}
	m.mu.Unlock()

	for _, rr := range items {
		ln, err := net.Listen("tcp", rr.rule.ListenAddr)
		if err != nil {
			now := time.Now().UTC()
			m.mu.Lock()
			rr.state = "error"
			rr.lastError = fmt.Sprintf("listen %s: %v", rr.rule.ListenAddr, err)
			rr.lastErrorAt = &now
			m.mu.Unlock()
			continue
		}
		m.mu.Lock()
		if m.rules[rr.rule.ID] != rr {
			m.mu.Unlock()
			_ = ln.Close()
			continue
		}
		m.startRuleLocked(rr, ln)
		m.mu.Unlock()
	}
}

// Close stops all active forward listeners and waits for active relay goroutines to finish.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	for _, rr := range m.rules {
		if rr.cancel != nil {
			rr.cancel()
		}
		if rr.ln != nil {
			_ = rr.ln.Close()
			rr.ln = nil
		}
		if rr.state == "listening" {
			rr.state = "stopped"
		}
	}
	m.mu.Unlock()
	m.wg.Wait()
}

// List returns all configured rules with their live status, sorted by listen_addr.
func (m *Manager) List() []RuleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RuleStatus, 0, len(m.rules))
	for _, rr := range m.rules {
		out = append(out, snapshotRule(rr))
	}
	slices.SortFunc(out, func(a, b RuleStatus) int {
		if cmp := strings.Compare(a.ListenAddr, b.ListenAddr); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Add validates, binds, persists, and starts a new persistent forward rule.
func (m *Manager) Add(rule store.ForwardRule) (RuleStatus, error) {
	rule, err := store.PrepareForwardRule(rule)
	if err != nil {
		return RuleStatus{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return RuleStatus{}, &protocol.ErrorDetail{
			Code:    protocol.ErrCancelled,
			Message: "daemon is shutting down",
		}
	}
	for _, existing := range m.rules {
		if existing.rule.ListenAddr == rule.ListenAddr {
			return RuleStatus{}, &protocol.ErrorDetail{
				Code:    protocol.ErrAlreadyExists,
				Message: fmt.Sprintf("listen address %s is already forwarded (%s)", rule.ListenAddr, existing.rule.ID),
			}
		}
	}

	ln, err := net.Listen("tcp", rule.ListenAddr)
	if err != nil {
		return RuleStatus{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInternal,
			Message: fmt.Sprintf("listen %s: %v", rule.ListenAddr, err),
		}
	}
	rule.ListenAddr = ln.Addr().String()

	rr := &runningRule{rule: rule, state: "stopped"}
	m.rules[rule.ID] = rr
	if err := m.persistLocked(); err != nil {
		delete(m.rules, rule.ID)
		_ = ln.Close()
		return RuleStatus{}, err
	}
	if m.baseCtx != nil {
		m.startRuleLocked(rr, ln)
	} else {
		_ = ln.Close()
	}
	return snapshotRule(rr), nil
}

// Remove stops and deletes a rule matching target (rule ID, listen_addr, or local port).
func (m *Manager) Remove(target string) (store.ForwardRule, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return store.ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: "forward target (port, listen_addr, or id) is required"}
	}

	m.mu.Lock()
	var matches []*runningRule
	for _, rr := range m.rules {
		if store.MatchForwardRule(rr.rule, target) {
			matches = append(matches, rr)
		}
	}
	if len(matches) == 0 {
		m.mu.Unlock()
		return store.ForwardRule{}, &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Message: fmt.Sprintf("no forward matching %q", target),
		}
	}
	if len(matches) > 1 {
		m.mu.Unlock()
		return store.ForwardRule{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: fmt.Sprintf("forward target %q matches %d rules; specify listen_addr or id", target, len(matches)),
		}
	}
	rr := matches[0]
	delete(m.rules, rr.rule.ID)
	if err := m.persistLocked(); err != nil {
		m.rules[rr.rule.ID] = rr
		m.mu.Unlock()
		return store.ForwardRule{}, err
	}
	cancel := rr.cancel
	ln := rr.ln
	rr.ln = nil
	rr.state = "stopped"
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	return rr.rule, nil
}

func (m *Manager) startRuleLocked(rr *runningRule, ln net.Listener) {
	ruleCtx, cancel := context.WithCancel(m.baseCtx)
	rr.ln = ln
	rr.cancel = cancel
	rr.state = "listening"
	rr.lastError = ""
	rr.lastErrorAt = nil

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.serveListener(ruleCtx, rr, ln)
	}()
}

func (m *Manager) serveListener(ctx context.Context, rr *runningRule, ln net.Listener) {
	sem := make(chan struct{}, maxRuleConns)
	stopClose := context.AfterFunc(ctx, func() {
		_ = ln.Close()
	})
	defer stopClose()

	var connWG sync.WaitGroup
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		connWG.Add(1)
		go func(localConn net.Conn) {
			defer connWG.Done()
			defer func() { <-sem }()
			defer localConn.Close()
			if err := client.DialAndRelayForward(
				ctx, m.localID, m.devices,
				rr.rule.DeviceID, "", rr.rule.RemoteHost, rr.rule.RemotePort,
				localConn,
			); err != nil && ctx.Err() == nil {
				now := time.Now().UTC()
				m.mu.Lock()
				rr.lastError = err.Error()
				rr.lastErrorAt = &now
				m.mu.Unlock()
			}
		}(c)
	}
	connWG.Wait()
}

func (m *Manager) persistLocked() error {
	list := make([]store.ForwardRule, 0, len(m.rules))
	for _, rr := range m.rules {
		list = append(list, rr.rule)
	}
	return store.SaveForwards(m.home, list)
}

func snapshotRule(rr *runningRule) RuleStatus {
	st := RuleStatus{
		ForwardRule: rr.rule,
		State:       rr.state,
		LastError:   rr.lastError,
	}
	if rr.lastErrorAt != nil {
		t := *rr.lastErrorAt
		st.LastErrorAt = &t
	}
	return st
}
