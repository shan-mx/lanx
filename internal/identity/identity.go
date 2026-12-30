package identity

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	identityFileName = "identity.json"
	lockFileName     = ".identity.lock"
	dirMode          = 0o700
	fileMode         = 0o600

	domainDeviceID = "lanx-id-v1"
	domainSAS      = "lanx-sas-v1"
)

var deviceIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Identity holds a device's single long-term X25519 static keypair and derived DeviceID.
type Identity struct {
	DeviceID  string `json:"device_id"`
	X25519Pub []byte `json:"x25519_pub"`
	X25519Sec []byte `json:"x25519_sec"`
}

// DefaultHome resolves the lanx state directory, honoring LANX_HOME.
func DefaultHome() (string, error) {
	if env := strings.TrimSpace(os.Getenv("LANX_HOME")); env != "" {
		return filepath.Clean(env), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return filepath.Join(home, ".lanx"), nil
}

// CanonicalHome resolves and canonicalizes a home directory path so locks,
// sockets, and service labels always derive from the same path.
func CanonicalHome(homeFlag string) (string, error) {
	dir := strings.TrimSpace(homeFlag)
	if dir == "" {
		var err error
		dir, err = DefaultHome()
		if err != nil {
			return "", err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if eval, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(eval), nil
	}
	return filepath.Clean(abs), nil
}

// Path returns the identity.json path inside the given home directory.
func Path(home string) string {
	return filepath.Join(home, identityFileName)
}

// DeriveDeviceID deterministically derives dev_<base32(sha256(domain || x25519Pub)[:16])>.
func DeriveDeviceID(x25519Pub []byte) string {
	h := sha256.New()
	h.Write([]byte(domainDeviceID))
	h.Write(x25519Pub)
	sum := h.Sum(nil)
	return "dev_" + strings.ToLower(deviceIDEncoding.EncodeToString(sum[:16]))
}

// Fingerprint returns the full lowercase hex SHA-256 fingerprint of an X25519 public key.
func Fingerprint(x25519Pub []byte) string {
	sum := sha256.Sum256(x25519Pub)
	return hex.EncodeToString(sum[:])
}

// ShortFingerprint returns an 8-hex-char uppercase fingerprint formatted as XXXX-XXXX.
func ShortFingerprint(x25519Pub []byte) string {
	sum := sha256.Sum256(x25519Pub)
	return formatShortHex(sum[:4])
}

// FormatSAS derives a deterministic XXXX-XXXX Short Authentication String from a Noise handshake hash.
func FormatSAS(handshakeHash []byte) string {
	h := sha256.New()
	h.Write([]byte(domainSAS))
	h.Write(handshakeHash)
	sum := h.Sum(nil)
	return formatShortHex(sum[:4])
}

func formatShortHex(fourBytes []byte) string {
	hx := strings.ToUpper(hex.EncodeToString(fourBytes))
	return hx[:4] + "-" + hx[4:]
}

// Generate creates a fresh long-term X25519 device identity.
func Generate() (*Identity, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate x25519 keypair: %w", err)
	}
	pub := append([]byte(nil), xPriv.PublicKey().Bytes()...)
	return &Identity{
		DeviceID:  DeriveDeviceID(pub),
		X25519Pub: pub,
		X25519Sec: append([]byte(nil), xPriv.Bytes()...),
	}, nil
}

// LoadOrCreate loads <home>/identity.json or atomically initializes it under an flock.
// If identity.json exists but is corrupt or invalid, it fails loudly without regenerating.
func LoadOrCreate(home string) (*Identity, bool, error) {
	if err := ensureHomeDir(home); err != nil {
		return nil, false, err
	}

	lockPath := filepath.Join(home, lockFileName)
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, fileMode)
	if err != nil {
		return nil, false, fmt.Errorf("open identity lock: %w", err)
	}
	defer lockFile.Close()

	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return nil, false, fmt.Errorf("acquire identity lock: %w", err)
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	target := Path(home)
	id, err := Load(home)
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	id, err = Generate()
	if err != nil {
		return nil, false, err
	}
	if err := writeAtomic(home, target, id); err != nil {
		return nil, false, err
	}
	return id, true, nil
}

// Load reads and verifies <home>/identity.json without creating or modifying it.
func Load(home string) (*Identity, error) {
	raw, err := os.ReadFile(Path(home))
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(raw, &id); err != nil {
		return nil, fmt.Errorf("corrupt identity file %s: %w", Path(home), err)
	}
	if err := validateIdentity(&id); err != nil {
		return nil, fmt.Errorf("invalid identity file %s: %w", Path(home), err)
	}
	return &id, nil
}

func validateIdentity(id *Identity) error {
	if id == nil {
		return errors.New("identity must not be nil")
	}
	if len(id.X25519Sec) != 32 || len(id.X25519Pub) != 32 {
		return errors.New("invalid x25519 key size")
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(id.X25519Sec)
	if err != nil || subtle.ConstantTimeCompare(xPriv.PublicKey().Bytes(), id.X25519Pub) != 1 {
		return errors.New("x25519 public key does not match private key")
	}
	if id.DeviceID != DeriveDeviceID(id.X25519Pub) {
		return errors.New("device_id does not match x25519 public key")
	}
	return nil
}

func ensureHomeDir(home string) error {
	if err := os.MkdirAll(home, dirMode); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if err := os.Chmod(home, dirMode); err != nil {
		return fmt.Errorf("chmod state directory: %w", err)
	}
	return nil
}

func writeAtomic(home, target string, id *Identity) error {
	raw, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal identity: %w", err)
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(home, ".identity-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp identity file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(fileMode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp identity file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp identity file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp identity file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp identity file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("rename identity file: %w", err)
	}
	cleanup = false
	return nil
}
