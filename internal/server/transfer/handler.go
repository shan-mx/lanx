package transfer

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
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/shan-mx/lanx/internal/noise"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/server"
	"github.com/shan-mx/lanx/internal/store"
)

var uploadTmpName = regexp.MustCompile(`^\.lanx-tmp-[0-9a-f]{12}$`)

// Handler serves integrity-checked binary file uploads and downloads (transfer.put / transfer.get).
type Handler struct {
	peers     *store.PeerStore
	uploadDir string
}

// NewHandler constructs a file transfer handler storing abandoned-upload receipts under home/uploads.
func NewHandler(home string, peers *store.PeerStore) *Handler {
	return &Handler{
		peers:     peers,
		uploadDir: filepath.Join(home, "uploads"),
	}
}

// Register binds transfer.put and transfer.get onto the server router.
func (h *Handler) Register(r *server.Router) {
	r.Handle(protocol.MethodTransferPut, h.handlePut)
	r.Handle(protocol.MethodTransferGet, h.handleGet)
}

func (h *Handler) handlePut(ctx context.Context, rctx server.RequestContext, req protocol.Request, br *bufio.Reader, conn *noise.Conn) (string, string) {
	var params protocol.PutParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Path == "" || params.Size < 0 {
		msg := "invalid transfer.put parameters"
		if err != nil {
			msg = fmt.Sprintf("invalid transfer.put parameters: %v", err)
		}
		writeError(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, msg)
		return "error", string(protocol.ErrInvalidArgs)
	}

	dstPath, err := resolveFilePath(params.Path, true)
	if err != nil {
		code := writeMappedError(conn, rctx.TargetName, err)
		return "error", code
	}

	if params.NoClobber {
		if _, err := os.Lstat(dstPath); err == nil {
			writeError(conn, rctx.TargetName, protocol.ErrAlreadyExists, protocol.StateNotStarted, fmt.Sprintf("destination %q already exists (-n/--no-clobber)", dstPath))
			return "error", string(protocol.ErrAlreadyExists)
		}
	}

	tmpFile, tmpPath, err := createTempBeside(dstPath)
	if err != nil {
		code := writeMappedError(conn, rctx.TargetName, err)
		return "error", code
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

	receipt, err := h.trackUpload(tmpPath, tmpFile)
	if err != nil {
		code := writeMappedError(conn, rctx.TargetName, err)
		return "error", code
	}
	if receipt != "" {
		defer os.Remove(receipt)
	}

	if err := protocol.WriteJSONLine(conn, protocol.BasicResponse{OK: true}); err != nil {
		return "error", string(protocol.ErrConnectionLost)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	hasher := sha256.New()
	if params.Size > 0 {
		n, err := io.CopyN(io.MultiWriter(tmpFile, hasher), br, params.Size)
		if err != nil || n != params.Size {
			writeError(conn, rctx.TargetName, protocol.ErrConnectionLost, protocol.StateNotStarted, fmt.Sprintf("incomplete file stream (%d/%d bytes): %v", n, params.Size, err))
			return "error", string(protocol.ErrConnectionLost)
		}
	}

	var expectedHash [sha256.Size]byte
	if _, err := io.ReadFull(br, expectedHash[:]); err != nil {
		writeError(conn, rctx.TargetName, protocol.ErrConnectionLost, protocol.StateNotStarted, fmt.Sprintf("missing SHA-256 trailer: %v", err))
		return "error", string(protocol.ErrConnectionLost)
	}

	actualHash := hasher.Sum(nil)
	if subtle.ConstantTimeCompare(actualHash, expectedHash[:]) != 1 {
		writeError(conn, rctx.TargetName, protocol.ErrConnectionLost, protocol.StateNotStarted, "SHA-256 checksum mismatch")
		return "error", string(protocol.ErrConnectionLost)
	}

	sanMode := sanitizeFileMode(fs.FileMode(params.Mode))
	if err := tmpFile.Chmod(sanMode); err != nil {
		writeError(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, fmt.Sprintf("chmod temp file: %v", err))
		return "error", string(protocol.ErrInternal)
	}
	if err := tmpFile.Sync(); err != nil {
		writeError(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, fmt.Sprintf("sync temp file: %v", err))
		return "error", string(protocol.ErrInternal)
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		writeError(conn, rctx.TargetName, protocol.ErrInternal, protocol.StateNotStarted, fmt.Sprintf("close temp file: %v", err))
		return "error", string(protocol.ErrInternal)
	}
	tmpFile = nil

	var (
		active    = true
		commitErr error
	)
	if h.peers != nil {
		active, commitErr = h.peers.RunIfActive(rctx.Peer.PeerID, rctx.CapturedEpoch, func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return commitTempFile(tmpPath, dstPath, params.NoClobber)
		})
	} else {
		commitErr = commitTempFile(tmpPath, dstPath, params.NoClobber)
	}
	if !active {
		writeError(conn, rctx.TargetName, protocol.ErrPermissionDenied, protocol.StateNotStarted, "peer authorization revoked before file commit")
		return "deny", string(protocol.ErrPermissionDenied)
	}
	if commitErr != nil {
		code := writeMappedError(conn, rctx.TargetName, commitErr)
		return "error", code
	}
	committed = true

	if err := protocol.WriteJSONLine(conn, protocol.PutCommitResponse{
		OK:     true,
		Path:   dstPath,
		Bytes:  params.Size,
		SHA256: hex.EncodeToString(actualHash),
	}); err != nil {
		return "ok", string(protocol.ErrConnectionLost)
	}
	return "ok", ""
}

func (h *Handler) handleGet(ctx context.Context, rctx server.RequestContext, req protocol.Request, _ *bufio.Reader, conn *noise.Conn) (string, string) {
	var params protocol.GetParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Path == "" {
		writeError(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, "invalid transfer.get parameters")
		return "error", string(protocol.ErrInvalidArgs)
	}

	srcPath, err := resolveFilePath(params.Path, false)
	if err != nil {
		code := writeMappedError(conn, rctx.TargetName, err)
		return "error", code
	}

	info, err := os.Stat(srcPath)
	if err != nil {
		code := writeMappedError(conn, rctx.TargetName, err)
		return "error", code
	}
	if !info.Mode().IsRegular() {
		writeError(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, fmt.Sprintf("path %q is not a regular file", srcPath))
		return "error", string(protocol.ErrInvalidArgs)
	}

	f, err := os.Open(srcPath)
	if err != nil {
		code := writeMappedError(conn, rctx.TargetName, err)
		return "error", code
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		writeError(conn, rctx.TargetName, protocol.ErrInvalidArgs, protocol.StateNotStarted, fmt.Sprintf("path %q is not a regular file", srcPath))
		return "error", string(protocol.ErrInvalidArgs)
	}

	if ctx.Err() != nil || (h.peers != nil && !h.peers.IsActive(rctx.Peer.PeerID, rctx.CapturedEpoch)) {
		writeError(conn, rctx.TargetName, protocol.ErrPermissionDenied, protocol.StateNotStarted, "peer authorization revoked")
		return "deny", string(protocol.ErrPermissionDenied)
	}

	if err := protocol.WriteJSONLine(conn, protocol.GetReadyResponse{
		OK:   true,
		Path: srcPath,
		Size: st.Size(),
		Mode: uint32(sanitizeFileMode(st.Mode())),
	}); err != nil {
		return "error", string(protocol.ErrConnectionLost)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	hasher := sha256.New()
	if st.Size() > 0 {
		n, err := io.CopyN(io.MultiWriter(conn, hasher), f, st.Size())
		if err != nil || n != st.Size() {
			return "error", string(protocol.ErrConnectionLost)
		}
	}
	if _, err := conn.Write(hasher.Sum(nil)); err != nil {
		return "error", string(protocol.ErrConnectionLost)
	}
	return "ok", ""
}

func (h *Handler) trackUpload(tmpPath string, f *os.File) (string, error) {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return "", err
	}
	if err := os.MkdirAll(h.uploadDir, 0o700); err != nil {
		return "", err
	}
	receipt := filepath.Join(h.uploadDir, filepath.Base(tmpPath))
	if err := os.WriteFile(receipt, []byte(tmpPath), 0o600); err != nil {
		return "", err
	}
	return receipt, nil
}

// CleanupAbandonedUploads removes unlocked, owner-matching .lanx-tmp-* files older than
// one hour tracked under home/uploads. Must be called under the daemon lock.
func CleanupAbandonedUploads(home string) {
	cutoff := time.Now().Add(-time.Hour)
	receipts := filepath.Join(home, "uploads")
	entries, err := os.ReadDir(receipts)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !uploadTmpName.MatchString(e.Name()) {
			continue
		}
		receiptPath := filepath.Join(receipts, e.Name())
		raw, err := os.ReadFile(receiptPath)
		if err != nil {
			continue
		}
		targetPath := strings.TrimSpace(string(raw))
		if !filepath.IsAbs(targetPath) || filepath.Base(targetPath) != e.Name() {
			_ = os.Remove(receiptPath)
			continue
		}
		if removeStaleTemp(targetPath, cutoff) {
			_ = os.Remove(receiptPath)
		}
	}
}

func removeStaleTemp(path string, cutoff time.Time) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) || st.Uid != uint32(os.Geteuid()) {
		return false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	current, err := f.Stat()
	return err == nil && os.SameFile(info, current) && current.ModTime().Before(cutoff) && os.Remove(path) == nil
}

func resolveFilePath(reqPath string, ensureParent bool) (string, error) {
	reqPath = strings.TrimSpace(reqPath)
	if reqPath == "" || strings.ContainsRune(reqPath, 0) {
		return "", &protocol.ErrorDetail{
			Code:           protocol.ErrInvalidArgs,
			ExecutionState: protocol.StateNotStarted,
			Message:        "path must be non-empty and contain no NUL bytes",
		}
	}
	expanded := expandTilde(reqPath)
	if !filepath.IsAbs(expanded) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		expanded = filepath.Join(home, expanded)
	}
	cleaned := filepath.Clean(expanded)
	base := filepath.Base(cleaned)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return "", &protocol.ErrorDetail{
			Code:           protocol.ErrInvalidArgs,
			ExecutionState: protocol.StateNotStarted,
			Message:        fmt.Sprintf("path %q must refer to a file", reqPath),
		}
	}
	if ensureParent {
		if err := os.MkdirAll(filepath.Dir(cleaned), 0o755); err != nil {
			return "", err
		}
	}
	return cleaned, nil
}

func expandTilde(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func createTempBeside(dstPath string) (*os.File, string, error) {
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, "", err
	}
	tmpPath := filepath.Join(filepath.Dir(dstPath), ".lanx-tmp-"+hex.EncodeToString(suffix[:]))
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, "", err
	}
	return f, tmpPath, nil
}

func commitTempFile(tmpPath, dstPath string, noClobber bool) error {
	if noClobber {
		err := os.Link(tmpPath, dstPath)
		_ = os.Remove(tmpPath)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return &protocol.ErrorDetail{
					Code:           protocol.ErrAlreadyExists,
					ExecutionState: protocol.StateNotStarted,
					Message:        fmt.Sprintf("destination %q already exists (-n/--no-clobber)", dstPath),
				}
			}
			return err
		}
		return nil
	}
	return os.Rename(tmpPath, dstPath)
}

func sanitizeFileMode(mode fs.FileMode) fs.FileMode {
	perm := mode.Perm()
	if perm == 0 {
		return 0o644
	}
	return perm & 0o777
}

func writeError(conn *noise.Conn, targetName string, code protocol.ErrorCode, state protocol.ExecutionState, msg string) {
	_ = protocol.WriteJSONLine(conn, protocol.BasicResponse{
		OK: false,
		Error: &protocol.ErrorDetail{
			Code:           code,
			Target:         targetName,
			ExecutionState: state,
			Message:        msg,
		},
	})
}

func writeMappedError(conn *noise.Conn, targetName string, err error) string {
	var det *protocol.ErrorDetail
	if errors.As(err, &det) {
		if det.Target == "" {
			det.Target = targetName
		}
		_ = protocol.WriteJSONLine(conn, protocol.BasicResponse{OK: false, Error: det})
		return string(det.Code)
	}
	code := protocol.ErrInternal
	if errors.Is(err, os.ErrNotExist) {
		code = protocol.ErrNotFound
	} else if errors.Is(err, os.ErrPermission) {
		code = protocol.ErrPermissionDenied
	} else if errors.Is(err, os.ErrExist) {
		code = protocol.ErrAlreadyExists
	}
	writeError(conn, targetName, code, protocol.StateNotStarted, err.Error())
	return string(code)
}
