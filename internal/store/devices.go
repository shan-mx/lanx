package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
)

const (
	devicesFileName = "devices.json"
	devicesLockName = ".devices.lock"
)

// Device represents a paired target machine stored in the controller's devices.json.
type Device struct {
	DeviceID  string     `json:"device_id"`
	Slug      string     `json:"slug"`
	Name      string     `json:"name"`
	OS        string     `json:"os,omitempty"`
	Arch      string     `json:"arch,omitempty"`
	X25519Pub []byte     `json:"x25519_pub"`
	LANAddrs  []string   `json:"lan_addrs"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

// DeviceStore manages <home>/devices.json safely across concurrent CLI processes via flock.
type DeviceStore struct {
	home string
}

// OpenDeviceStore returns a controller-side device store rooted at home.
func OpenDeviceStore(home string) *DeviceStore {
	return &DeviceStore{home: home}
}

func (s *DeviceStore) List() ([]Device, error) {
	var list []Device
	err := s.withLock(false, func(curr []Device) ([]Device, bool, error) {
		list = curr
		return nil, false, nil
	})
	return list, err
}

func (s *DeviceStore) Get(slugOrID string) (Device, error) {
	var found Device
	err := s.withLock(false, func(curr []Device) ([]Device, bool, error) {
		for _, d := range curr {
			if d.Slug == slugOrID || d.DeviceID == slugOrID {
				found = d
				return nil, false, nil
			}
		}
		return nil, false, &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Target:  slugOrID,
			Message: fmt.Sprintf("device %q is not paired", slugOrID),
			Next:    "run 'lanx devices' to list paired devices or 'lanx pair join' to add one.",
		}
	})
	return found, err
}

// Upsert inserts or updates a paired device record, assigning a unique local slug.
func (s *DeviceStore) Upsert(dev Device) (Device, error) {
	if dev.DeviceID == "" || len(dev.X25519Pub) != 32 {
		return Device{}, errors.New("invalid device identity")
	}
	if dev.DeviceID != identity.DeriveDeviceID(dev.X25519Pub) {
		return Device{}, errors.New("device_id does not match x25519_pub")
	}
	var saved Device
	err := s.withLock(true, func(curr []Device) ([]Device, bool, error) {
		baseSlug := strings.TrimSpace(dev.Slug)
		if baseSlug == "" {
			baseSlug = strings.TrimSpace(dev.Name)
		}
		baseSlug = sanitizeSlug(baseSlug)
		if baseSlug == "" {
			baseSlug = sanitizeSlug(dev.DeviceID)
		}

		idx := -1
		for i, d := range curr {
			if d.DeviceID == dev.DeviceID {
				idx = i
				break
			}
		}
		if idx >= 0 && dev.Slug == "" && curr[idx].Slug != "" {
			dev.Slug = curr[idx].Slug
		} else {
			dev.Slug = uniqueSlug(baseSlug, dev.DeviceID, curr)
		}
		if idx >= 0 {
			curr[idx] = dev
		} else {
			curr = append(curr, dev)
		}
		saved = dev
		return curr, true, nil
	})
	return saved, err
}

// RefreshLANAddrs updates cached LAN addresses and LastSeen under flock.
// Must ONLY be called after a verified Noise_IK handshake.
func (s *DeviceStore) RefreshLANAddrs(deviceID string, addrs []string) error {
	now := time.Now().UTC()
	return s.withLock(true, func(curr []Device) ([]Device, bool, error) {
		for i := range curr {
			if curr[i].DeviceID == deviceID {
				if len(addrs) > 0 {
					curr[i].LANAddrs = slices.Clone(addrs)
				}
				curr[i].LastSeen = &now
				return curr, true, nil
			}
		}
		return nil, false, nil
	})
}

func (s *DeviceStore) Rename(oldSlugOrID, newSlug string) error {
	newSlug = sanitizeSlug(newSlug)
	if newSlug == "" {
		return &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: "new slug must not be empty"}
	}
	return s.withLock(true, func(curr []Device) ([]Device, bool, error) {
		targetIdx := -1
		for i, d := range curr {
			if d.Slug == newSlug && d.DeviceID != oldSlugOrID && d.Slug != oldSlugOrID {
				return nil, false, &protocol.ErrorDetail{
					Code:    protocol.ErrAlreadyExists,
					Message: fmt.Sprintf("slug %q is already assigned to %s", newSlug, d.DeviceID),
				}
			}
			if d.Slug == oldSlugOrID || d.DeviceID == oldSlugOrID {
				targetIdx = i
			}
		}
		if targetIdx < 0 {
			return nil, false, &protocol.ErrorDetail{
				Code:    protocol.ErrNotFound,
				Message: fmt.Sprintf("device %q not found", oldSlugOrID),
			}
		}
		curr[targetIdx].Slug = newSlug
		return curr, true, nil
	})
}

func (s *DeviceStore) Remove(slugOrID string) (Device, error) {
	var removed Device
	err := s.withLock(true, func(curr []Device) ([]Device, bool, error) {
		for i, d := range curr {
			if d.Slug == slugOrID || d.DeviceID == slugOrID {
				removed = d
				curr = append(curr[:i], curr[i+1:]...)
				return curr, true, nil
			}
		}
		return nil, false, &protocol.ErrorDetail{
			Code:    protocol.ErrNotFound,
			Message: fmt.Sprintf("device %q not found", slugOrID),
		}
	})
	return removed, err
}

func (s *DeviceStore) withLock(write bool, fn func([]Device) ([]Device, bool, error)) error {
	lockPath := filepath.Join(s.home, devicesLockName)
	return WithFileLock(lockPath, write, func() error {
		path := filepath.Join(s.home, devicesFileName)
		var curr []Device
		raw, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &curr); err != nil {
				return fmt.Errorf("corrupt %s: %w", path, err)
			}
		}
		next, changed, err := fn(curr)
		if err != nil || !changed {
			return err
		}
		return WriteJSONAtomic(s.home, path, next)
	})
}

func sanitizeSlug(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.TrimSuffix(raw, ".local")
	var b strings.Builder
	prevDash := false
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

func uniqueSlug(base, deviceID string, existing []Device) string {
	taken := func(candidate string) bool {
		for _, d := range existing {
			if d.Slug == candidate && d.DeviceID != deviceID {
				return true
			}
		}
		return false
	}
	if !taken(base) {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !taken(cand) {
			return cand
		}
	}
}
