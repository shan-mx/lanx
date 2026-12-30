package protocol

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Wire header constants bound into the Noise handshake prologue.
const (
	WireVersion1 byte = 0x01
	ModeXXPair   byte = 0x01
	ModeIKRPC    byte = 0x02

	WireHeaderLen = 6

	MaxJSONLineBytes   = 64 * 1024
	MaxTLVPayloadBytes = 1 << 20
)

// WireMagic identifies the lanx v1 wire protocol.
var WireMagic = [4]byte{'L', 'N', 'X', '1'}

// 5-byte TLV tags for exec.run and exec.pty streams.
const (
	TagStdin    byte = 0x00
	TagStdout   byte = 0x01
	TagStderr   byte = 0x02
	TagStdinEOF byte = 0x03
	TagSignal   byte = 0x04
	TagResult   byte = 0x05
)

// 5-byte TLV tags for forward.dial streams.
const (
	TagForwardData byte = 0x10
	TagForwardEOF  byte = 0x11
)

// EncodeWireHeader builds the 6-byte LNX1 wire header used as the Noise prologue.
func EncodeWireHeader(mode byte) ([WireHeaderLen]byte, error) {
	var hdr [WireHeaderLen]byte
	if mode != ModeXXPair && mode != ModeIKRPC {
		return hdr, fmt.Errorf("unsupported wire mode 0x%02x", mode)
	}
	copy(hdr[:4], WireMagic[:])
	hdr[4] = WireVersion1
	hdr[5] = mode
	return hdr, nil
}

// ReadWireHeader reads and strictly validates the 6-byte LNX1 wire header.
func ReadWireHeader(r io.Reader) ([WireHeaderLen]byte, byte, error) {
	var hdr [WireHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return hdr, 0, fmt.Errorf("read wire header: %w", err)
	}
	if !bytes.Equal(hdr[:4], WireMagic[:]) {
		return hdr, 0, errors.New("invalid wire magic")
	}
	if hdr[4] != WireVersion1 {
		return hdr, 0, fmt.Errorf("unsupported wire version %d", hdr[4])
	}
	if hdr[5] != ModeXXPair && hdr[5] != ModeIKRPC {
		return hdr, 0, fmt.Errorf("unsupported wire mode 0x%02x", hdr[5])
	}
	return hdr, hdr[5], nil
}

// WriteJSONLine serializes v as a single newline-delimited JSON frame within MaxJSONLineBytes.
func WriteJSONLine(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal json line: %w", err)
	}
	if len(raw)+1 > MaxJSONLineBytes {
		return fmt.Errorf("json line exceeds max size (%d > %d)", len(raw)+1, MaxJSONLineBytes)
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

// ReadJSONLine reads one newline-delimited JSON line up to maxBytes from br without
// consuming buffered bytes past the newline delimiter.
func ReadJSONLine(br *bufio.Reader, dst any, maxBytes int) error {
	if maxBytes <= 0 {
		maxBytes = MaxJSONLineBytes
	}
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line)+len(chunk) > maxBytes {
			return fmt.Errorf("json line exceeds max size (%d)", maxBytes)
		}
		line = append(line, chunk...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return err
	}
	line = bytes.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return errors.New("empty json line")
	}
	if err := json.Unmarshal(line, dst); err != nil {
		return fmt.Errorf("decode json line: %w", err)
	}
	return nil
}

// WriteTLV writes one [1B tag][4B big-endian length][payload] frame.
func WriteTLV(w io.Writer, tag byte, payload []byte) error {
	if len(payload) > MaxTLVPayloadBytes {
		return fmt.Errorf("tlv payload exceeds max size (%d > %d)", len(payload), MaxTLVPayloadBytes)
	}
	var hdr [5]byte
	hdr[0] = tag
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadTLV reads one 5-byte TLV frame bounded by maxLen.
func ReadTLV(r io.Reader, maxLen int) (byte, []byte, error) {
	if maxLen <= 0 {
		maxLen = MaxTLVPayloadBytes
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:]))
	if n > maxLen {
		return 0, nil, fmt.Errorf("tlv payload exceeds max size (%d > %d)", n, maxLen)
	}
	if n == 0 {
		return hdr[0], nil, nil
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}
