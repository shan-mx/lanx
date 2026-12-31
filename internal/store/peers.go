package store

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
)

const peersFileName = "authorized_peers.json"

// AccessMode controls whether a paired controller is always allowed or requires
// explicit time-bounded temporary grants.
type AccessMode string

const (
	AccessAlways    AccessMode = "always"
	AccessTemporary AccessMode = "temporary"
)

// AccessState reports the live effective authorization state of a peer.
type AccessState string

const (
	AccessStateAlways  AccessState = "always"
	AccessStateLocked  AccessState = "locked"
	AccessStateGranted AccessState = "granted"
)

// AccessCheckResult distinguishes active authorization from locked temporary access and revocation.
type AccessCheckResult int

const (
	AccessOK AccessCheckResult = iota
	AccessLocked
	AccessRevoked
)

// ParseAccessMode validates a user-supplied access mode ("always" or "temporary").
func ParseAccessMode(raw string) (AccessMode, error) {
	switch AccessMode(strings.TrimSpace(raw)) {
	case AccessAlways:
		return AccessAlways, nil
	case AccessTemporary:
		return AccessTemporary, nil
	default:
		return "", &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: fmt.Sprintf("invalid access mode %q (expected 'always' or 'temporary')", raw),
		}
	}
}

func normalizeDiskAccessMode(mode AccessMode) (AccessMode, error) {
	switch mode {
	case "", AccessAlways:
		return AccessAlways, nil
	case AccessTemporary:
		return AccessTemporary, nil
	default:
		return "", fmt.Errorf("invalid access_mode %q", mode)
	}
}

// Peer represents a paired controller trusted by the target daemon.
type Peer struct {
	PeerID     string     `json:"peer_id"`
	Name       string     `json:"name"`
	X25519Pub  []byte     `json:"x25519_pub"`
	Epoch      uint64     `json:"epoch"`
	AddedAt    time.Time  `json:"added_at"`
	AccessMode AccessMode `json:"access_mode,omitempty"`
}

// PeerView augments a persisted Peer with its live runtime access state.
type PeerView struct {
	Peer
	AccessState           AccessState `json:"access_state"`
	GrantExpiresAt        *time.Time  `json:"grant_expires_at,omitempty"`
	GrantRemainingSeconds int64       `json:"grant_remaining_seconds,omitempty"`
}

// ExpiredGrant identifies a temporary grant that has passed its deadline.
type ExpiredGrant struct {
	PeerID string
	Gen    uint64
}

type tempGrant struct {
	wallDeadline time.Time
	monoDeadline time.Time
	gen          uint64
}

func (g tempGrant) remaining(now time.Time) time.Duration {
	wallRem := g.wallDeadline.Sub(now.Round(0))
	monoRem := g.monoDeadline.Sub(now)
	if wallRem < monoRem {
		return wallRem
	}
	return monoRem
}

type peersDiskState struct {
	NextEpoch uint64 `json:"next_epoch"`
	Peers     []Peer `json:"peers"`
}

// PeerStore is the single-writer trusted-peer store owned by the target daemon
// (or mutated offline while holding the daemon state lock).
type PeerStore struct {
	home         string
	mu           sync.RWMutex
	now          func() time.Time
	nextEpoch    uint64
	nextGrantGen uint64
	peers        map[string]Peer      // keyed by PeerID
	grants       map[string]tempGrant // in-memory only; keyed by PeerID
}

// OpenPeerStore loads <home>/authorized_peers.json (creating empty state if absent).
func OpenPeerStore(home string) (*PeerStore, error) {
	if err := os.MkdirAll(home, dirMode); err != nil {
		return nil, fmt.Errorf("ensure state dir: %w", err)
	}
	s := &PeerStore{
		home:         home,
		now:          time.Now,
		nextEpoch:    1,
		nextGrantGen: 1,
		peers:        make(map[string]Peer),
		grants:       make(map[string]tempGrant),
	}
	path := filepath.Join(home, peersFileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read authorized peers: %w", err)
	}
	var disk peersDiskState
	if err := json.Unmarshal(raw, &disk); err != nil {
		return nil, fmt.Errorf("corrupt %s: %w", path, err)
	}
	maxEpoch := disk.NextEpoch
	for _, p := range disk.Peers {
		mode, merr := normalizeDiskAccessMode(p.AccessMode)
		if p.PeerID == "" || len(p.X25519Pub) != 32 || p.Epoch == 0 || p.PeerID != identity.DeriveDeviceID(p.X25519Pub) || merr != nil {
			return nil, fmt.Errorf("invalid peer entry in %s", path)
		}
		p.AccessMode = mode
		if p.Epoch >= maxEpoch {
			maxEpoch = p.Epoch + 1
		}
		s.peers[p.PeerID] = clonePeer(p)
	}
	if maxEpoch == 0 {
		maxEpoch = 1
	}
	s.nextEpoch = maxEpoch
	return s, nil
}

// SetNowFunc overrides the clock used for grant expiration checks (for deterministic tests).
func (s *PeerStore) SetNowFunc(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.now = time.Now
		return
	}
	s.now = fn
}

// LookupByX25519 resolves an authorized peer strictly by the verified Noise handshake static key.
func (s *PeerStore) LookupByX25519(x25519Pub []byte) (Peer, bool) {
	if len(x25519Pub) != 32 {
		return Peer{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.peers {
		if len(p.X25519Pub) == 32 && subtle.ConstantTimeCompare(p.X25519Pub, x25519Pub) == 1 {
			return clonePeer(p), true
		}
	}
	return Peer{}, false
}

// Resolve finds a peer by PeerID or unique Name.
func (s *PeerStore) Resolve(idOrName string) (Peer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, p, err := s.findPeerLocked(idOrName)
	if err != nil {
		return Peer{}, err
	}
	return clonePeer(p), nil
}

// CheckAccess reports whether peerID at epoch is currently authorized to execute RPCs.
func (s *PeerStore) CheckAccess(peerID string, epoch uint64) AccessCheckResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checkAccessLocked(peerID, epoch, s.now())
}

// IsActive returns true iff peerID is still authorized at the exact captured epoch
// (and within an active temporary grant when in temporary access mode).
func (s *PeerStore) IsActive(peerID string, epoch uint64) bool {
	return s.CheckAccess(peerID, epoch) == AccessOK
}

// RunIfActive holds the PeerStore read lock across the authorization check and fn,
// serializing irreversible side effects (process start, PTY start, file commit)
// against concurrent Revoke, SetMode, Lock, Expire, or AddOrUpdate calls.
// fn must be fast and must not re-enter PeerStore.
func (s *PeerStore) RunIfActive(peerID string, epoch uint64, fn func() error) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.checkAccessLocked(peerID, epoch, s.now()) != AccessOK {
		return false, nil
	}
	return true, fn()
}

func (s *PeerStore) checkAccessLocked(peerID string, epoch uint64, now time.Time) AccessCheckResult {
	p, ok := s.peers[peerID]
	if !ok || p.Epoch != epoch {
		return AccessRevoked
	}
	if p.AccessMode == AccessTemporary {
		g, ok := s.grants[peerID]
		if !ok || g.remaining(now) <= 0 {
			return AccessLocked
		}
	}
	return AccessOK
}

// List returns a snapshot of all authorized peers sorted by PeerID.
func (s *PeerStore) List() []Peer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, clonePeer(p))
	}
	slices.SortFunc(out, func(a, b Peer) int {
		return strings.Compare(a.PeerID, b.PeerID)
	})
	return out
}

// ListViews returns a sorted snapshot of all authorized peers with their live access state.
func (s *PeerStore) ListViews() []PeerView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	out := make([]PeerView, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, s.viewLocked(p, now))
	}
	slices.SortFunc(out, func(a, b PeerView) int {
		return strings.Compare(a.PeerID, b.PeerID)
	})
	return out
}

// ActiveGrants returns sorted views of all temporary-mode peers currently within an active grant.
func (s *PeerStore) ActiveGrants() []PeerView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	var out []PeerView
	for peerID, g := range s.grants {
		p, ok := s.peers[peerID]
		if !ok || p.AccessMode != AccessTemporary {
			continue
		}
		if g.remaining(now) > 0 {
			out = append(out, s.viewLocked(p, now))
		}
	}
	slices.SortFunc(out, func(a, b PeerView) int {
		return strings.Compare(a.PeerID, b.PeerID)
	})
	return out
}

// HasGrants reports whether any in-memory temporary grant entries exist (including ones pending sweep).
func (s *PeerStore) HasGrants() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.grants) > 0
}

// ExpiredGrants returns all in-memory grants whose wall or monotonic deadline has elapsed.
func (s *PeerStore) ExpiredGrants() []ExpiredGrant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	var out []ExpiredGrant
	for peerID, g := range s.grants {
		if g.remaining(now) <= 0 {
			out = append(out, ExpiredGrant{PeerID: peerID, Gen: g.gen})
		}
	}
	return out
}

// AddOrUpdate atomically adds or re-pairs a peer with a fresh monotonically increasing epoch.
// When re-pairing an existing temporary-mode peer without explicitly requesting temporary mode,
// the temporary restriction is preserved so normal re-pairing never silently escalates access.
// Any in-memory temporary grant for the peer is cleared.
func (s *PeerStore) AddOrUpdate(peer Peer) (Peer, bool, error) {
	if len(peer.X25519Pub) != 32 {
		return Peer{}, false, errors.New("invalid peer x25519 public key")
	}
	if peer.PeerID == "" {
		peer.PeerID = identity.DeriveDeviceID(peer.X25519Pub)
	}
	if peer.PeerID != identity.DeriveDeviceID(peer.X25519Pub) {
		return Peer{}, false, errors.New("peer_id does not match x25519_pub")
	}
	if peer.AccessMode != "" && peer.AccessMode != AccessAlways && peer.AccessMode != AccessTemporary {
		return Peer{}, false, fmt.Errorf("invalid access mode %q", peer.AccessMode)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev, existed := s.peers[peer.PeerID]
	prevNext := s.nextEpoch
	prevGrant, hadGrant := s.grants[peer.PeerID]

	if peer.AddedAt.IsZero() {
		if existed && !prev.AddedAt.IsZero() {
			peer.AddedAt = prev.AddedAt
		} else {
			peer.AddedAt = s.now().UTC()
		}
	}
	switch peer.AccessMode {
	case "":
		if existed && prev.AccessMode == AccessTemporary {
			peer.AccessMode = AccessTemporary
		} else {
			peer.AccessMode = AccessAlways
		}
	case AccessAlways:
		if existed && prev.AccessMode == AccessTemporary {
			peer.AccessMode = AccessTemporary
		}
	}
	peer.Epoch = s.nextEpoch
	s.nextEpoch++

	s.peers[peer.PeerID] = clonePeer(peer)
	delete(s.grants, peer.PeerID)
	if err := s.persistLocked(); err != nil {
		s.nextEpoch = prevNext
		if existed {
			s.peers[peer.PeerID] = prev
		} else {
			delete(s.peers, peer.PeerID)
		}
		if hadGrant {
			s.grants[peer.PeerID] = prevGrant
		}
		return Peer{}, false, err
	}
	return clonePeer(peer), existed, nil
}

// SetMode changes a peer's persistent access mode ("always" or "temporary") by PeerID or unique Name.
// Switching always -> temporary advances Epoch, clears any grant, and returns needsDisconnect=true.
// Switching temporary -> always when a prior grant already elapsed also returns needsDisconnect=true
// so stale sessions from the ended window are torn down.
// Setting an already-matching mode is a no-op (preserving any active temporary grant).
func (s *PeerStore) SetMode(idOrName string, mode AccessMode) (PeerView, bool, error) {
	if mode != AccessAlways && mode != AccessTemporary {
		return PeerView{}, false, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: fmt.Sprintf("invalid access mode %q (expected 'always' or 'temporary')", mode),
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key, prev, err := s.findPeerLocked(idOrName)
	if err != nil {
		return PeerView{}, false, err
	}
	return s.setModeLocked(key, prev, mode)
}

// SetModeByID changes a peer's persistent access mode strictly by immutable PeerID.
func (s *PeerStore) SetModeByID(peerID string, mode AccessMode) (PeerView, bool, error) {
	if mode != AccessAlways && mode != AccessTemporary {
		return PeerView{}, false, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: fmt.Sprintf("invalid access mode %q (expected 'always' or 'temporary')", mode),
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev, ok := s.peers[peerID]
	if !ok {
		return PeerView{}, false, &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Message: fmt.Sprintf("peer %q not found", peerID),
			Next:    "run 'lanx peers list' to inspect authorized peers.",
		}
	}
	return s.setModeLocked(peerID, prev, mode)
}

func (s *PeerStore) setModeLocked(key string, prev Peer, mode AccessMode) (PeerView, bool, error) {
	now := s.now()
	if prev.AccessMode == mode {
		return s.viewLocked(prev, now), false, nil
	}

	prevNext := s.nextEpoch
	prevGrant, hadGrant := s.grants[key]

	updated := clonePeer(prev)
	updated.AccessMode = mode
	needsDisconnect := false
	if mode == AccessTemporary {
		updated.Epoch = s.nextEpoch
		s.nextEpoch++
		needsDisconnect = true
	} else if hadGrant && prevGrant.remaining(now) <= 0 {
		// Prior temporary window already ended; ensure stale sessions/jobs are torn down.
		needsDisconnect = true
	}

	s.peers[key] = updated
	delete(s.grants, key)
	if err := s.persistLocked(); err != nil {
		s.nextEpoch = prevNext
		s.peers[key] = prev
		if hadGrant {
			s.grants[key] = prevGrant
		}
		return PeerView{}, false, err
	}
	return s.viewLocked(updated, now), needsDisconnect, nil
}

// AllowOrNeedsCleanup atomically evaluates the peer's current grant against a single clock reading.
// If a prior grant has already elapsed, it clears that grant and returns needsCleanup=true without
// opening the new window so the caller can complete session/job teardown before re-calling.
// Otherwise it opens or resets the temporary grant in place and returns needsCleanup=false.
func (s *PeerStore) AllowOrNeedsCleanup(peerID string, duration time.Duration) (PeerView, uint64, time.Duration, bool, error) {
	if duration < time.Second {
		return PeerView{}, 0, 0, false, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "--for must be at least 1s",
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	p, ok := s.peers[peerID]
	if !ok {
		return PeerView{}, 0, 0, false, &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Message: fmt.Sprintf("peer %q not found", peerID),
			Next:    "run 'lanx peers list' to inspect authorized peers.",
		}
	}
	if p.AccessMode != AccessTemporary {
		return PeerView{}, 0, 0, false, alwaysModeError(p)
	}

	now := s.now()
	if prev, hasGrant := s.grants[peerID]; hasGrant && prev.remaining(now) <= 0 {
		delete(s.grants, peerID)
		return s.viewLocked(p, now), 0, 0, true, nil
	}

	gen := s.nextGrantGen
	s.nextGrantGen++
	g := tempGrant{
		wallDeadline: now.Round(0).Add(duration),
		monoDeadline: now.Add(duration),
		gen:          gen,
	}
	s.grants[peerID] = g
	return s.viewLocked(p, now), gen, g.remaining(now), false, nil
}

// Lock immediately clears a temporary-mode peer's in-memory access window (idempotent).
func (s *PeerStore) Lock(peerID string) (PeerView, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	p, ok := s.peers[peerID]
	if !ok {
		return PeerView{}, false, &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Message: fmt.Sprintf("peer %q not found", peerID),
			Next:    "run 'lanx peers list' to inspect authorized peers.",
		}
	}
	if p.AccessMode != AccessTemporary {
		return PeerView{}, false, alwaysModeError(p)
	}
	_, hadGrant := s.grants[peerID]
	delete(s.grants, peerID)
	return s.viewLocked(p, s.now()), hadGrant, nil
}

// ExpireGrantIfGen removes peerID's grant if its generation matches gen and its deadline has elapsed.
// If the generation matches but time remains, it returns (false, remaining) so the caller can re-arm the timer.
func (s *PeerStore) ExpireGrantIfGen(peerID string, gen uint64) (bool, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.grants[peerID]
	if !ok || g.gen != gen {
		return false, 0
	}
	if rem := g.remaining(s.now()); rem > 0 {
		return false, rem
	}
	delete(s.grants, peerID)
	return true, 0
}

// Revoke removes a peer by PeerID or unique Name and persists atomically before returning.
func (s *PeerStore) Revoke(idOrName string) (Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key, removed, err := s.findPeerLocked(idOrName)
	if err != nil {
		return Peer{}, err
	}
	return s.revokeLocked(key, removed)
}

// RevokeByID removes a peer strictly by immutable PeerID and persists atomically before returning.
func (s *PeerStore) RevokeByID(peerID string) (Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	removed, ok := s.peers[peerID]
	if !ok {
		return Peer{}, &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Message: fmt.Sprintf("peer %q not found", peerID),
			Next:    "run 'lanx peers list' to inspect authorized peers.",
		}
	}
	return s.revokeLocked(peerID, removed)
}

func (s *PeerStore) revokeLocked(key string, removed Peer) (Peer, error) {
	prevGrant, hadGrant := s.grants[key]

	delete(s.peers, key)
	delete(s.grants, key)
	if err := s.persistLocked(); err != nil {
		s.peers[key] = removed
		if hadGrant {
			s.grants[key] = prevGrant
		}
		return Peer{}, err
	}
	return clonePeer(removed), nil
}

func (s *PeerStore) viewLocked(p Peer, now time.Time) PeerView {
	v := PeerView{
		Peer: clonePeer(p),
	}
	if p.AccessMode != AccessTemporary {
		v.AccessMode = AccessAlways
		v.AccessState = AccessStateAlways
		return v
	}
	if g, ok := s.grants[p.PeerID]; ok {
		if rem := g.remaining(now); rem > 0 {
			exp := now.Round(0).Add(rem).UTC()
			v.AccessState = AccessStateGranted
			v.GrantExpiresAt = &exp
			// Overflow-safe ceiling division for positive durations up to math.MaxInt64.
			v.GrantRemainingSeconds = int64((rem-1)/time.Second) + 1
			return v
		}
	}
	v.AccessState = AccessStateLocked
	return v
}

func alwaysModeError(p Peer) error {
	return &protocol.ErrorDetail{
		Code:    protocol.ErrInvalidArgs,
		Message: fmt.Sprintf("peer %q (%s) uses 'always' access mode and does not use temporary grants", p.Name, p.PeerID),
		Next:    fmt.Sprintf("run 'lanx peers mode %s temporary' first to require temporary access.", p.PeerID),
	}
}

func (s *PeerStore) findPeerLocked(idOrName string) (string, Peer, error) {
	idOrName = strings.TrimSpace(idOrName)
	if idOrName == "" {
		return "", Peer{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "peer id or name is required",
		}
	}
	var targetKey string
	var matches []Peer
	for k, p := range s.peers {
		if p.PeerID == idOrName {
			return k, p, nil
		}
		if p.Name == idOrName {
			targetKey = k
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 {
		return "", Peer{}, &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Message: fmt.Sprintf("peer %q not found", idOrName),
			Next:    "run 'lanx peers list' to inspect authorized peers.",
		}
	}
	if len(matches) > 1 {
		return "", Peer{}, &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: fmt.Sprintf("peer name %q is ambiguous (%d peers match); specify peer_id instead", idOrName, len(matches)),
		}
	}
	return targetKey, matches[0], nil
}

func (s *PeerStore) persistLocked() error {
	list := make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		list = append(list, clonePeer(p))
	}
	slices.SortFunc(list, func(a, b Peer) int {
		return strings.Compare(a.PeerID, b.PeerID)
	})
	return WriteJSONAtomic(s.home, filepath.Join(s.home, peersFileName), peersDiskState{
		NextEpoch: s.nextEpoch,
		Peers:     list,
	})
}

func clonePeer(p Peer) Peer {
	p.X25519Pub = append([]byte(nil), p.X25519Pub...)
	return p
}
