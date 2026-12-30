package protocol

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

func TestWireHeaderRoundTrip(t *testing.T) {
	for _, mode := range []byte{ModeXXPair, ModeIKRPC} {
		hdr, err := EncodeWireHeader(mode)
		if err != nil {
			t.Fatalf("EncodeWireHeader(0x%02x): %v", mode, err)
		}
		gotHdr, gotMode, err := ReadWireHeader(bytes.NewReader(hdr[:]))
		if err != nil {
			t.Fatalf("ReadWireHeader: %v", err)
		}
		if gotHdr != hdr || gotMode != mode {
			t.Fatalf("mismatch: got (%x, 0x%02x) want (%x, 0x%02x)", gotHdr, gotMode, hdr, mode)
		}
	}
	if _, _, err := ReadWireHeader(bytes.NewReader([]byte{'A', 'V', 'H', '1', 1, 2})); err == nil {
		t.Fatal("expected bad magic error")
	}
}

func TestJSONLineAndTLV(t *testing.T) {
	var buf bytes.Buffer
	type sample struct {
		A string `json:"a"`
	}
	if err := WriteJSONLine(&buf, sample{A: "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteTLV(&buf, TagStdout, []byte("payload")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(&buf)
	var got sample
	if err := ReadJSONLine(br, &got, MaxJSONLineBytes); err != nil {
		t.Fatal(err)
	}
	if got.A != "hello" {
		t.Fatalf("got %q want hello", got.A)
	}
	tag, payload, err := ReadTLV(br, MaxTLVPayloadBytes)
	if err != nil {
		t.Fatal(err)
	}
	if tag != TagStdout || string(payload) != "payload" {
		t.Fatalf("got (%d, %q)", tag, string(payload))
	}
}

func TestNormalizeLoopbackHost(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "127.0.0.1", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"[::1]", "::1", true},
		{"LOCALHOST", "localhost", true},
		{"192.168.1.10", "", false},
		{"example.com", "", false},
	} {
		got, ok := NormalizeLoopbackHost(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("NormalizeLoopbackHost(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRelayLoopbackCleanHalfCloseVsUnexpectedEOF(t *testing.T) {
	t.Run("clean half-close via TagForwardEOF", func(t *testing.T) {
		streamA, streamB := net.Pipe()
		tcpA, tcpB := net.Pipe()
		defer streamA.Close()
		defer streamB.Close()
		defer tcpA.Close()
		defer tcpB.Close()

		done := make(chan error, 1)
		go func() {
			done <- RelayLoopback(context.Background(), bufio.NewReader(streamA), streamA, tcpA)
		}()

		go func() {
			// Send data + explicit EOF from stream side, read back echoed data + EOF.
			_ = WriteTLV(streamB, TagForwardData, []byte("ping"))
			_ = WriteTLV(streamB, TagForwardEOF, nil)
			br := bufio.NewReader(streamB)
			tag, data, err := ReadTLV(br, MaxTLVPayloadBytes)
			if err != nil || tag != TagForwardData || string(data) != "pong" {
				t.Errorf("unexpected response frame: tag=%d data=%q err=%v", tag, data, err)
			}
			tag, _, err = ReadTLV(br, MaxTLVPayloadBytes)
			if err != nil || tag != TagForwardEOF {
				t.Errorf("expected TagForwardEOF, got tag=%d err=%v", tag, err)
			}
		}()

		buf := make([]byte, 4)
		if _, err := io.ReadFull(tcpB, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("tcpB read: %q %v", buf, err)
		}
		if _, err := tcpB.Write([]byte("pong")); err != nil {
			t.Fatal(err)
		}
		_ = tcpB.Close()

		if err := <-done; err != nil {
			t.Fatalf("expected clean relay completion, got %v", err)
		}
	})

	t.Run("unexpected underlying stream EOF returns error", func(t *testing.T) {
		streamA, streamB := net.Pipe()
		tcpA, tcpB := net.Pipe()
		defer tcpB.Close()

		done := make(chan error, 1)
		go func() {
			done <- RelayLoopback(context.Background(), bufio.NewReader(streamA), streamA, tcpA)
		}()
		// Close remote stream without sending TagForwardEOF.
		_ = streamB.Close()
		err := <-done
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
		}
	})
}
