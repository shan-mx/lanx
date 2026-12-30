package noise

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"
	"github.com/shan-mx/lanx/internal/identity"
)

const (
	// MaxPlaintextChunk leaves room for the 16-byte Poly1305 AEAD tag inside Noise's 65535-byte limit.
	MaxPlaintextChunk = 60 * 1024
	HandshakeTimeout  = 10 * time.Second
)

var (
	cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
	// ErrConnPoisoned indicates the Noise connection failed an AEAD or framing invariant and was closed.
	ErrConnPoisoned = errors.New("noise connection poisoned and closed")
)

// Conn wraps a raw net.Conn with Noise transport encryption and serialized cipher states.
type Conn struct {
	raw          net.Conn
	sendCS       *noise.CipherState
	recvCS       *noise.CipherState
	remoteStatic []byte
	sas          string

	readMu   sync.Mutex
	writeMu  sync.Mutex
	readBuf  []byte
	poisoned atomic.Bool
}

// RemoteStatic returns a copy of the verified remote static X25519 public key.
func (c *Conn) RemoteStatic() []byte {
	return append([]byte(nil), c.remoteStatic...)
}

// SAS returns the deterministic Short Authentication String bound to this Noise handshake.
func (c *Conn) SAS() string {
	return c.sas
}

func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.poisoned.Load() {
		return 0, ErrConnPoisoned
	}
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		if n < len(c.readBuf) {
			copy(c.readBuf, c.readBuf[n:])
			c.readBuf = c.readBuf[:len(c.readBuf)-n]
		} else {
			c.readBuf = c.readBuf[:0]
		}
		return n, nil
	}

	for {
		ct, err := readFramedMsg(c.raw, noise.MaxMsgLen)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				c.poison()
			}
			return 0, err
		}
		pt, err := c.recvCS.Decrypt(nil, nil, ct)
		if err != nil {
			c.poison()
			return 0, fmt.Errorf("noise decrypt: %w", err)
		}
		if len(pt) == 0 {
			continue
		}
		n := copy(p, pt)
		if n < len(pt) {
			c.readBuf = append(c.readBuf[:0], pt[n:]...)
		}
		return n, nil
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.poisoned.Load() {
		return 0, ErrConnPoisoned
	}
	if len(p) == 0 {
		return 0, nil
	}

	total := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > MaxPlaintextChunk {
			chunkLen = MaxPlaintextChunk
		}
		ct, err := c.sendCS.Encrypt(nil, nil, p[:chunkLen])
		if err != nil {
			c.poison()
			return total, fmt.Errorf("noise encrypt: %w", err)
		}
		if err := writeFramedMsg(c.raw, ct); err != nil {
			c.poison()
			return total, err
		}
		total += chunkLen
		p = p[chunkLen:]
	}
	return total, nil
}

func (c *Conn) Close() error {
	c.poisoned.Store(true)
	return c.raw.Close()
}

func (c *Conn) poison() {
	c.poisoned.Store(true)
	_ = c.raw.Close()
}

func (c *Conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

func writeFramedMsg(w io.Writer, msg []byte) error {
	if len(msg) > noise.MaxMsgLen {
		return fmt.Errorf("noise message length %d exceeds %d", len(msg), noise.MaxMsgLen)
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	return writeAll(w, msg)
}

func readFramedMsg(r io.Reader, maxLen int) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > maxLen {
		return nil, fmt.Errorf("invalid framed message length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func staticKeypair(id *identity.Identity) noise.DHKey {
	return noise.DHKey{
		Private: append([]byte(nil), id.X25519Sec...),
		Public:  append([]byte(nil), id.X25519Pub...),
	}
}
