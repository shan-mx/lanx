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

// Peer represents a paired controller trusted by the target daemon.
type Peer struct {
	PeerID    string    `json:"peer_id"`
	Name      string    `json:"name"`
	X25519Pub []byte    `json:"x25519_pub"`
	Epoch     uint64    `json:"epoch"`
	AddedAt   time.Time `json:"added_at"`
}

type peersDiskState struct {
	NextEpoch uint64 `json:"next_epoch"`
	Peers     []Peer `json:"peers"`
}

// PeerStore is the single-writer trusted-peer store owned by the target daemon
// (or mutated offline while holding the daemon state lock).
type PeerStore struct {
	home      string
	mu        sync.RWMutex
	nextEpoch uint64
	peers     map[string]Peer // keyed by PeerID
}

// OpenPeerStore loads <home>/authorized_peers.json (creating empty state if absent).
func OpenPeerStore(home string) (*PeerStore, error) {
	if err := os.MkdirAll(home, dirMode); err != nil {
		return nil, fmt.Errorf("ensure state dir: %w", err)
	}
	s := &PeerStore{
		home:      home,
		nextEpoch: 1,
		peers:     make(map[string]Peer),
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
		if p.PeerID == "" || len(p.X25519Pub) != 32 || p.Epoch == 0 || p.PeerID != identity.DeriveDeviceID(p.X25519Pub) {
			return nil, fmt.Errorf("invalid peer entry in %s", path)
		}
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

// IsActive returns true iff peerID is still authorized at the exact captured epoch.
func (s *PeerStore) IsActive(peerID string, epoch uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.peers[peerID]
	return ok && p.Epoch == epoch
}

// RunIfActive holds the PeerStore read lock across the epoch check and fn,
// serializing irreversible side effects (process start, PTY start, file commit)
// against concurrent Revoke or AddOrUpdate calls. fn must be fast and must not
// re-enter PeerStore.
func (s *PeerStore) RunIfActive(peerID string, epoch uint64, fn func() error) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.peers[peerID]
	if !ok || p.Epoch != epoch {
		return false, nil
	}
	return true, fn()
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

// AddOrUpdate atomically adds or re-pairs a peer with a fresh monotonically increasing epoch.
// Returns the saved peer and whether an existing peer entry was replaced.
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

	s.mu.Lock()
	defer s.mu.Unlock()

	prev, existed := s.peers[peer.PeerID]
	prevNext := s.nextEpoch

	if peer.AddedAt.IsZero() {
		if existed && !prev.AddedAt.IsZero() {
			peer.AddedAt = prev.AddedAt
		} else {
			peer.AddedAt = time.Now().UTC()
		}
	}
	peer.Epoch = s.nextEpoch
	s.nextEpoch++

	s.peers[peer.PeerID] = clonePeer(peer)
	if err := s.persistLocked(); err != nil {
		s.nextEpoch = prevNext
		if existed {
			s.peers[peer.PeerID] = prev
		} else {
			delete(s.peers, peer.PeerID)
		}
		return Peer{}, false, err
	}
	return clonePeer(peer), existed, nil
}

// Revoke removes a peer by PeerID or unique Name and persists atomically before returning.
func (s *PeerStore) Revoke(idOrName string) (Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key, removed, err := s.findPeerLocked(idOrName)
	if err != nil {
		return Peer{}, err
	}

	delete(s.peers, key)
	if err := s.persistLocked(); err != nil {
		s.peers[key] = removed
		return Peer{}, err
	}
	return clonePeer(removed), nil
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
