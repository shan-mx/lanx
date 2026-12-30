package client

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/shan-mx/lanx/internal/protocol"
)

// TransferResult summarizes a completed upload or download.
type TransferResult struct {
	Direction string `json:"direction"` // upload | download
	Device    string `json:"device"`
	Addr      string `json:"addr"`
	Local     string `json:"local"`
	Remote    string `json:"remote"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
}

// ProgressFunc receives cumulative transferred bytes and total size.
type ProgressFunc func(done, total int64)

type progressWriter struct {
	total int64
	done  int64
	cb    ProgressFunc
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	if p.cb != nil {
		p.cb(p.done, p.total)
	}
	return len(b), nil
}

// Upload streams localPath to remotePath on targetSlug with end-to-end SHA-256 verification.
func Upload(ctx context.Context, home, targetSlug, explicitAddr, localPath, remotePath string, noClobber bool, progress ProgressFunc) (*TransferResult, error) {
	info, err := os.Stat(localPath)
	if err != nil {
		return nil, &protocol.ErrorDetail{Code: protocol.ErrNotFound, Message: fmt.Sprintf("open local file %q: %v", localPath, err)}
	}
	if !info.Mode().IsRegular() {
		return nil, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("local path %q is not a regular file", localPath)}
	}
	f, err := os.Open(localPath)
	if err != nil {
		return nil, &protocol.ErrorDetail{Code: protocol.ErrInternal, Message: fmt.Sprintf("open local file %q: %v", localPath, err)}
	}
	defer f.Close()

	dialCtx, cancel := context.WithTimeout(ctx, DefaultDialTimeout)
	res, err := DialTarget(dialCtx, home, targetSlug, explicitAddr)
	cancel()
	if err != nil {
		return nil, err
	}
	defer res.Conn.Close()

	stopCancel := context.AfterFunc(ctx, func() { _ = res.Conn.Close() })
	defer stopCancel()

	paramsRaw, _ := json.Marshal(protocol.PutParams{
		Path:      remotePath,
		Size:      info.Size(),
		Mode:      uint32(info.Mode().Perm()),
		NoClobber: noClobber,
	})
	reqID := RandomRequestID()
	br := bufio.NewReader(res.Conn)
	var ready protocol.BasicResponse
	if err := RPCJSONLine(res.Conn, br, protocol.Request{
		Method:    protocol.MethodTransferPut,
		RequestID: reqID,
		Params:    paramsRaw,
	}, &ready, res.Device.Slug, reqID, protocol.StateNotStarted); err != nil {
		return nil, err
	}
	if !ready.OK {
		if ready.Error != nil {
			return nil, ready.Error
		}
		return nil, &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "remote target rejected upload"}
	}

	hasher := sha256.New()
	writers := []io.Writer{res.Conn, hasher}
	if progress != nil {
		writers = append(writers, &progressWriter{total: info.Size(), cb: progress})
	}
	if info.Size() > 0 {
		n, err := io.CopyN(io.MultiWriter(writers...), f, info.Size())
		if err != nil || n != info.Size() {
			return nil, &protocol.ErrorDetail{
				Code:           protocol.ErrConnectionLost,
				Target:         res.Device.Slug,
				ExecutionState: protocol.StateNotStarted,
				RequestID:      reqID,
				Message:        fmt.Sprintf("upload interrupted after %d/%d bytes: %v", n, info.Size(), err),
			}
		}
	}
	digest := hasher.Sum(nil)
	if _, err := res.Conn.Write(digest); err != nil {
		return nil, &protocol.ErrorDetail{
			Code:           protocol.ErrConnectionLost,
			Target:         res.Device.Slug,
			ExecutionState: protocol.StateUnknown,
			RequestID:      reqID,
			Message:        fmt.Sprintf("failed to send SHA-256 trailer: %v", err),
		}
	}

	var commit protocol.PutCommitResponse
	if err := protocol.ReadJSONLine(br, &commit, protocol.MaxJSONLineBytes); err != nil {
		return nil, &protocol.ErrorDetail{
			Code:           protocol.ErrConnectionLost,
			Target:         res.Device.Slug,
			ExecutionState: protocol.StateUnknown,
			RequestID:      reqID,
			Message:        fmt.Sprintf("lost connection awaiting commit acknowledgment: %v", err),
			Next:           "verify remote file state before retrying.",
		}
	}
	if !commit.OK {
		if commit.Error != nil {
			return nil, commit.Error
		}
		return nil, &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "remote upload commit failed"}
	}
	return &TransferResult{
		Direction: "upload",
		Device:    res.Device.Slug,
		Addr:      res.Addr,
		Local:     localPath,
		Remote:    commit.Path,
		Bytes:     commit.Bytes,
		SHA256:    commit.SHA256,
	}, nil
}

// Download streams remotePath from targetSlug to localPath with SHA-256 verification and atomic commit.
func Download(ctx context.Context, home, targetSlug, explicitAddr, remotePath, localPath string, noClobber bool, progress ProgressFunc) (*TransferResult, error) {
	if noClobber {
		if _, err := os.Lstat(localPath); err == nil {
			return nil, &protocol.ErrorDetail{
				Code:           protocol.ErrAlreadyExists,
				ExecutionState: protocol.StateNotStarted,
				Message:        fmt.Sprintf("local destination %q already exists (-n/--no-clobber)", localPath),
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, DefaultDialTimeout)
	res, err := DialTarget(dialCtx, home, targetSlug, explicitAddr)
	cancel()
	if err != nil {
		return nil, err
	}
	defer res.Conn.Close()

	stopCancel := context.AfterFunc(ctx, func() { _ = res.Conn.Close() })
	defer stopCancel()

	paramsRaw, _ := json.Marshal(protocol.GetParams{Path: remotePath})
	reqID := RandomRequestID()
	br := bufio.NewReader(res.Conn)
	var ready protocol.GetReadyResponse
	if err := RPCJSONLine(res.Conn, br, protocol.Request{
		Method:    protocol.MethodTransferGet,
		RequestID: reqID,
		Params:    paramsRaw,
	}, &ready, res.Device.Slug, reqID, protocol.StateNotStarted); err != nil {
		return nil, err
	}
	if !ready.OK {
		if ready.Error != nil {
			return nil, ready.Error
		}
		return nil, &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "remote target rejected download"}
	}
	if ready.Size < 0 {
		return nil, &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "invalid negative remote file size"}
	}

	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	tmpPath := filepath.Join(filepath.Dir(localPath), ".lanx-tmp-"+hex.EncodeToString(suffix[:]))
	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	writers := []io.Writer{tmpFile, hasher}
	if progress != nil {
		writers = append(writers, &progressWriter{total: ready.Size, cb: progress})
	}
	if ready.Size > 0 {
		n, err := io.CopyN(io.MultiWriter(writers...), br, ready.Size)
		if err != nil || n != ready.Size {
			return nil, &protocol.ErrorDetail{
				Code:           protocol.ErrConnectionLost,
				Target:         res.Device.Slug,
				ExecutionState: protocol.StateNotStarted,
				RequestID:      reqID,
				Message:        fmt.Sprintf("download interrupted after %d/%d bytes: %v", n, ready.Size, err),
			}
		}
	}

	var expectedHash [sha256.Size]byte
	if _, err := io.ReadFull(br, expectedHash[:]); err != nil {
		return nil, &protocol.ErrorDetail{
			Code:           protocol.ErrConnectionLost,
			Target:         res.Device.Slug,
			ExecutionState: protocol.StateNotStarted,
			RequestID:      reqID,
			Message:        fmt.Sprintf("missing SHA-256 trailer: %v", err),
		}
	}
	actualHash := hasher.Sum(nil)
	if subtle.ConstantTimeCompare(actualHash, expectedHash[:]) != 1 {
		return nil, &protocol.ErrorDetail{
			Code:           protocol.ErrConnectionLost,
			Target:         res.Device.Slug,
			ExecutionState: protocol.StateNotStarted,
			RequestID:      reqID,
			Message:        "SHA-256 checksum mismatch",
		}
	}

	mode := fs.FileMode(ready.Mode).Perm()
	if mode == 0 {
		mode = 0o644
	}
	if err := tmpFile.Chmod(mode); err != nil {
		return nil, err
	}
	if err := tmpFile.Sync(); err != nil {
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return nil, err
	}
	tmpFile = nil

	if noClobber {
		err := os.Link(tmpPath, localPath)
		_ = os.Remove(tmpPath)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return nil, &protocol.ErrorDetail{
					Code:           protocol.ErrAlreadyExists,
					ExecutionState: protocol.StateNotStarted,
					Message:        fmt.Sprintf("local destination %q already exists (-n/--no-clobber)", localPath),
				}
			}
			return nil, err
		}
	} else if err := os.Rename(tmpPath, localPath); err != nil {
		return nil, err
	}
	committed = true

	return &TransferResult{
		Direction: "download",
		Device:    res.Device.Slug,
		Addr:      res.Addr,
		Local:     localPath,
		Remote:    ready.Path,
		Bytes:     ready.Size,
		SHA256:    hex.EncodeToString(actualHash),
	}, nil
}
