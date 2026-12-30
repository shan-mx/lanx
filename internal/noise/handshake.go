package noise

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/flynn/noise"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
)

// AcceptConfig configures responder-side LNX1 + Noise XX/IK handshakes.
type AcceptConfig struct {
	Identity     *identity.Identity
	PairingOpen  func() bool
	LookupPeerIK func(x25519Pub []byte) bool
}

// DialXX performs a Noise_XX handshake for pairing. It verifies expectedFP right after
// receiving msg2 (before releasing msg3 or any pairing code).
func DialXX(raw net.Conn, local *identity.Identity, expectedDeviceID, expectedFP string) (*Conn, error) {
	if local == nil {
		return nil, errors.New("local identity is required")
	}
	hdr, err := protocol.EncodeWireHeader(protocol.ModeXXPair)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer func() { _ = raw.SetDeadline(time.Time{}) }()

	if err := writeAll(raw, hdr[:]); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("write wire header: %w", err)
	}

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeXX,
		Initiator:     true,
		StaticKeypair: staticKeypair(local),
		Prologue:      hdr[:],
	})
	if err != nil {
		_ = raw.Close()
		return nil, err
	}

	// Msg 1: -> e
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := writeFramedMsg(raw, msg1); err != nil {
		_ = raw.Close()
		return nil, err
	}

	// Msg 2: <- e, ee, s, es
	msg2, err := readFramedMsg(raw, noise.MaxMsgLen)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	p2, _, _, err := hs.ReadMessage(nil, msg2)
	if err != nil || len(p2) != 0 {
		_ = raw.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("unexpected payload in XX msg2")
	}

	remoteStatic := hs.PeerStatic()
	if expectedFP != "" && identity.Fingerprint(remoteStatic) != expectedFP {
		_ = raw.Close()
		return nil, &protocol.ErrorDetail{
			Code:           protocol.ErrFingerprintMismatch,
			Target:         expectedDeviceID,
			ExecutionState: protocol.StateNotStarted,
			Message:        fmt.Sprintf("remote static key does not match the pairing invite for '%s'; connection aborted", expectedDeviceID),
		}
	}

	// Msg 3: -> s, se
	msg3, csSend, csRecv, err := hs.WriteMessage(nil, nil)
	if err != nil || csSend == nil || csRecv == nil {
		_ = raw.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("incomplete XX handshake")
	}
	if err := writeFramedMsg(raw, msg3); err != nil {
		_ = raw.Close()
		return nil, err
	}

	return &Conn{
		raw:          raw,
		sendCS:       csSend,
		recvCS:       csRecv,
		remoteStatic: append([]byte(nil), remoteStatic...),
		sas:          identity.FormatSAS(hs.ChannelBinding()),
	}, nil
}

// DialIK performs a 1-RTT Noise_IK handshake against a pinned target static X25519 key.
// Msg 1 always carries an empty payload.
func DialIK(raw net.Conn, local *identity.Identity, peerStaticX25519 []byte) (*Conn, error) {
	if local == nil || len(peerStaticX25519) != 32 {
		return nil, errors.New("valid local identity and 32-byte peer X25519 public key required")
	}
	hdr, err := protocol.EncodeWireHeader(protocol.ModeIKRPC)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer func() { _ = raw.SetDeadline(time.Time{}) }()

	if err := writeAll(raw, hdr[:]); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("write wire header: %w", err)
	}

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		StaticKeypair: staticKeypair(local),
		PeerStatic:    append([]byte(nil), peerStaticX25519...),
		Prologue:      hdr[:],
	})
	if err != nil {
		_ = raw.Close()
		return nil, err
	}

	// Msg 1: -> e, es, s, ss (empty payload)
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := writeFramedMsg(raw, msg1); err != nil {
		_ = raw.Close()
		return nil, err
	}

	// Msg 2: <- e, ee, se
	msg2, err := readFramedMsg(raw, noise.MaxMsgLen)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	p2, csSend, csRecv, err := hs.ReadMessage(nil, msg2)
	if err != nil || len(p2) != 0 || csSend == nil || csRecv == nil {
		_ = raw.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("invalid IK msg2")
	}

	return &Conn{
		raw:          raw,
		sendCS:       csSend,
		recvCS:       csRecv,
		remoteStatic: append([]byte(nil), peerStaticX25519...),
		sas:          identity.FormatSAS(hs.ChannelBinding()),
	}, nil
}

// Accept reads the LNX1 wire header and completes either ModeXXPair or ModeIKRPC.
func Accept(raw net.Conn, cfg AcceptConfig) (*Conn, byte, error) {
	if cfg.Identity == nil {
		_ = raw.Close()
		return nil, 0, errors.New("responder identity is required")
	}
	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer func() { _ = raw.SetDeadline(time.Time{}) }()

	hdr, mode, err := protocol.ReadWireHeader(raw)
	if err != nil {
		_ = raw.Close()
		return nil, 0, err
	}

	switch mode {
	case protocol.ModeXXPair:
		if cfg.PairingOpen == nil || !cfg.PairingOpen() {
			_ = raw.Close()
			return nil, 0, &protocol.ErrorDetail{
				Code:    protocol.ErrPermissionDenied,
				Message: "pairing window is not open",
			}
		}
		conn, err := acceptXX(raw, cfg.Identity, hdr[:])
		return conn, mode, err
	case protocol.ModeIKRPC:
		conn, err := acceptIK(raw, cfg.Identity, hdr[:], cfg.LookupPeerIK)
		return conn, mode, err
	default:
		_ = raw.Close()
		return nil, 0, fmt.Errorf("unsupported wire mode 0x%02x", mode)
	}
}

func acceptXX(raw net.Conn, local *identity.Identity, prologue []byte) (*Conn, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeXX,
		Initiator:     false,
		StaticKeypair: staticKeypair(local),
		Prologue:      prologue,
	})
	if err != nil {
		_ = raw.Close()
		return nil, err
	}

	msg1, err := readFramedMsg(raw, noise.MaxMsgLen)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	p1, _, _, err := hs.ReadMessage(nil, msg1)
	if err != nil || len(p1) != 0 {
		_ = raw.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("unexpected payload in XX msg1")
	}

	msg2, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := writeFramedMsg(raw, msg2); err != nil {
		_ = raw.Close()
		return nil, err
	}

	msg3, err := readFramedMsg(raw, noise.MaxMsgLen)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	p3, csRecv, csSend, err := hs.ReadMessage(nil, msg3)
	if err != nil || len(p3) != 0 || csRecv == nil || csSend == nil {
		_ = raw.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("invalid XX msg3")
	}

	return &Conn{
		raw:          raw,
		sendCS:       csSend,
		recvCS:       csRecv,
		remoteStatic: append([]byte(nil), hs.PeerStatic()...),
		sas:          identity.FormatSAS(hs.ChannelBinding()),
	}, nil
}

func acceptIK(raw net.Conn, local *identity.Identity, prologue []byte, lookup func([]byte) bool) (*Conn, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeIK,
		Initiator:     false,
		StaticKeypair: staticKeypair(local),
		Prologue:      prologue,
	})
	if err != nil {
		_ = raw.Close()
		return nil, err
	}

	msg1, err := readFramedMsg(raw, noise.MaxMsgLen)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	p1, _, _, err := hs.ReadMessage(nil, msg1)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if len(p1) != 0 {
		_ = raw.Close()
		return nil, errors.New("non-empty IK msg1 payload rejected")
	}

	remoteStatic := hs.PeerStatic()
	if lookup != nil && !lookup(remoteStatic) {
		_ = raw.Close()
		return nil, &protocol.ErrorDetail{
			Code:    protocol.ErrPermissionDenied,
			Message: "unknown or unauthorized peer static key",
		}
	}

	msg2, csRecv, csSend, err := hs.WriteMessage(nil, nil)
	if err != nil || csRecv == nil || csSend == nil {
		_ = raw.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("incomplete IK handshake")
	}
	if err := writeFramedMsg(raw, msg2); err != nil {
		_ = raw.Close()
		return nil, err
	}

	return &Conn{
		raw:          raw,
		sendCS:       csSend,
		recvCS:       csRecv,
		remoteStatic: append([]byte(nil), remoteStatic...),
		sas:          identity.FormatSAS(hs.ChannelBinding()),
	}, nil
}
