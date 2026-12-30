package protocol

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
)

const relayChunkBytes = 32 * 1024

// RelayLoopback pumps bytes bidirectionally between an authenticated RPC stream
// (reading via br, writing to stream) and a TCP connection using TLV frames to
// preserve TCP half-close semantics.
//
// Only an explicit TagForwardEOF frame is treated as a clean half-close from the
// remote peer; an unexpected underlying EOF returns io.ErrUnexpectedEOF.
func RelayLoopback(ctx context.Context, br *bufio.Reader, stream io.ReadWriteCloser, tcpConn net.Conn) error {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = tcpConn.Close()
		_ = stream.Close()
	})
	defer stopCancel()

	errCh := make(chan error, 2)

	// TCP -> stream (TLV data + explicit EOF)
	go func() {
		buf := make([]byte, relayChunkBytes)
		for {
			n, rerr := tcpConn.Read(buf)
			if n > 0 {
				if werr := WriteTLV(stream, TagForwardData, buf[:n]); werr != nil {
					errCh <- werr
					return
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					errCh <- WriteTLV(stream, TagForwardEOF, nil)
					return
				}
				errCh <- rerr
				return
			}
		}
	}()

	// stream (TLV data + explicit EOF) -> TCP
	go func() {
		for {
			tag, payload, rerr := ReadTLV(br, MaxTLVPayloadBytes)
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					errCh <- io.ErrUnexpectedEOF
					return
				}
				errCh <- rerr
				return
			}
			switch tag {
			case TagForwardData:
				if err := writeAll(tcpConn, payload); err != nil {
					errCh <- err
					return
				}
			case TagForwardEOF:
				closeWrite(tcpConn)
				errCh <- nil
				return
			default:
				errCh <- fmt.Errorf("unexpected forward TLV tag 0x%02x", tag)
				return
			}
		}
	}()

	firstErr := <-errCh
	if firstErr != nil {
		_ = tcpConn.Close()
		_ = stream.Close()
		<-errCh
		return firstErr
	}
	secondErr := <-errCh
	_ = tcpConn.Close()
	_ = stream.Close()
	return secondErr
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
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
