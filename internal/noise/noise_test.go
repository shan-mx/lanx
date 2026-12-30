package noise

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
)

func TestXXPairingAndFingerprintMismatch(t *testing.T) {
	targetID, _ := identity.Generate()
	ctrlID, _ := identity.Generate()

	t.Run("valid pairing matches SAS", func(t *testing.T) {
		c1, c2 := net.Pipe()
		srvCh := make(chan *Conn, 1)
		errCh := make(chan error, 1)
		go func() {
			conn, mode, err := Accept(c2, AcceptConfig{
				Identity:    targetID,
				PairingOpen: func() bool { return true },
			})
			if err != nil {
				errCh <- err
				return
			}
			if mode != protocol.ModeXXPair {
				errCh <- errors.New("wrong mode")
				return
			}
			srvCh <- conn
		}()

		cliConn, err := DialXX(c1, ctrlID, targetID.DeviceID, identity.Fingerprint(targetID.X25519Pub))
		if err != nil {
			t.Fatalf("DialXX: %v", err)
		}
		defer cliConn.Close()

		select {
		case err := <-errCh:
			t.Fatalf("Accept: %v", err)
		case srvConn := <-srvCh:
			defer srvConn.Close()
			if cliConn.SAS() != srvConn.SAS() {
				t.Fatalf("SAS mismatch: %s vs %s", cliConn.SAS(), srvConn.SAS())
			}
			if !bytes.Equal(srvConn.RemoteStatic(), ctrlID.X25519Pub) {
				t.Fatal("responder did not observe controller static key")
			}
		}
	})

	t.Run("wrong fingerprint aborts before msg3", func(t *testing.T) {
		c1, c2 := net.Pipe()
		go func() {
			_, _, _ = Accept(c2, AcceptConfig{
				Identity:    targetID,
				PairingOpen: func() bool { return true },
			})
		}()
		otherID, _ := identity.Generate()
		_, err := DialXX(c1, ctrlID, targetID.DeviceID, identity.Fingerprint(otherID.X25519Pub))
		var det *protocol.ErrorDetail
		if !errors.As(err, &det) || det.Code != protocol.ErrFingerprintMismatch {
			t.Fatalf("expected FINGERPRINT_MISMATCH, got %v", err)
		}
	})
}

func TestIKRoundTripAndUnauthorizedReject(t *testing.T) {
	targetID, _ := identity.Generate()
	ctrlID, _ := identity.Generate()

	t.Run("authorized peer exchanges encrypted payload", func(t *testing.T) {
		c1, c2 := net.Pipe()
		done := make(chan error, 1)
		go func() {
			conn, mode, err := Accept(c2, AcceptConfig{
				Identity: targetID,
				LookupPeerIK: func(pub []byte) bool {
					return subtle.ConstantTimeCompare(pub, ctrlID.X25519Pub) == 1
				},
			})
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			if mode != protocol.ModeIKRPC {
				done <- errors.New("wrong mode")
				return
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(conn, buf); err != nil {
				done <- err
				return
			}
			_, err = conn.Write(bytes.ToUpper(buf))
			done <- err
		}()

		cliConn, err := DialIK(c1, ctrlID, targetID.X25519Pub)
		if err != nil {
			t.Fatalf("DialIK: %v", err)
		}
		defer cliConn.Close()

		if _, err := cliConn.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 5)
		if _, err := io.ReadFull(cliConn, reply); err != nil {
			t.Fatal(err)
		}
		if string(reply) != "HELLO" {
			t.Fatalf("got %q want HELLO", reply)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("unauthorized peer rejected", func(t *testing.T) {
		c1, c2 := net.Pipe()
		go func() {
			_, _, _ = Accept(c2, AcceptConfig{
				Identity:     targetID,
				LookupPeerIK: func([]byte) bool { return false },
			})
		}()
		if _, err := DialIK(c1, ctrlID, targetID.X25519Pub); err == nil {
			t.Fatal("expected unauthorized handshake to fail")
		}
	})
}
