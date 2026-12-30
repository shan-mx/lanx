package protocol

import (
	"encoding/json"
	"strings"
	"time"
)

// RPC method names inside an authenticated Noise_IK connection.
const (
	MethodStatus      = "host.status"
	MethodExecRun     = "exec.run"
	MethodExecPTY     = "exec.pty"
	MethodJobsList    = "jobs.list"
	MethodJobsStatus  = "jobs.status"
	MethodJobsLogs    = "jobs.logs"
	MethodJobsKill    = "jobs.kill"
	MethodTransferPut = "transfer.put"
	MethodTransferGet = "transfer.get"
	MethodForwardDial = "forward.dial"
)

// Request is the bounded JSON header sent as the first line on an IK RPC connection.
type Request struct {
	Method    string          `json:"method"`
	RequestID string          `json:"request_id,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
}

// HostInfo describes a live target host returned by host.status and pairing acceptance.
type HostInfo struct {
	DeviceID string     `json:"device_id"`
	Name     string     `json:"name"`
	OS       string     `json:"os"`
	Arch     string     `json:"arch"`
	LANAddrs []string   `json:"lan_addrs"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
}

// StatusResponse is returned by host.status.
type StatusResponse struct {
	OK    bool         `json:"ok"`
	Host  HostInfo     `json:"host,omitempty"`
	Error *ErrorDetail `json:"error,omitempty"`
}

// PairRequest is sent by the controller inside the Noise_XX pairing channel.
// The controller's static X25519 key is authenticated directly by the Noise_XX handshake.
type PairRequest struct {
	PairCode string `json:"pair_code"`
	Name     string `json:"name"`
}

// PairAccept is returned by the target inside the Noise_XX pairing channel.
type PairAccept struct {
	OK    bool         `json:"ok"`
	Error *ErrorDetail `json:"error,omitempty"`
	Host  HostInfo     `json:"host,omitempty"`
}

// ExecParams configures an exec.run RPC.
type ExecParams struct {
	Mode       string            `json:"mode"` // argv | shell
	Argv       []string          `json:"argv,omitempty"`
	ShellCmd   string            `json:"shell_cmd,omitempty"`
	Login      bool              `json:"login,omitempty"`
	Cwd        string            `json:"cwd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	TimeoutSec int               `json:"timeout_sec,omitempty"`
	Detach     bool              `json:"detach,omitempty"`
	StdinOpen  bool              `json:"stdin_open,omitempty"`
}

// ExecReady is the initial JSON response to exec.run before TLV streaming (or immediate detached return).
type ExecReady struct {
	OK           bool         `json:"ok"`
	JobID        string       `json:"job_id,omitempty"`
	Status       string       `json:"status,omitempty"`
	ExitCode     *int         `json:"exit_code,omitempty"`
	Deduplicated bool         `json:"deduplicated,omitempty"`
	Error        *ErrorDetail `json:"error,omitempty"`
}

// ExecResult is the payload of a TagResult TLV frame at command completion.
type ExecResult struct {
	JobID      string `json:"job_id"`
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
}

// PTYParams configures an exec.pty interactive shell session.
type PTYParams struct {
	Cols uint16   `json:"cols"`
	Rows uint16   `json:"rows"`
	Term string   `json:"term,omitempty"`
	Cwd  string   `json:"cwd,omitempty"`
	Argv []string `json:"argv,omitempty"`
}

// PTYSignal encodes resize or POSIX signal control frames over TagSignal.
type PTYSignal struct {
	Type string `json:"type"` // resize | signal
	Cols uint16 `json:"cols,omitempty"`
	Rows uint16 `json:"rows,omitempty"`
	Sig  string `json:"sig,omitempty"`
}

// JobSummary is the wire representation of a remote managed job.
type JobSummary struct {
	JobID        string     `json:"job_id"`
	RequestID    string     `json:"request_id,omitempty"`
	Mode         string     `json:"mode"`
	Command      []string   `json:"command"`
	Cwd          string     `json:"cwd"`
	Status       string     `json:"status"` // running | exited | killed | timed_out | failed | interrupted
	ExitCode     *int       `json:"exit_code,omitempty"`
	StartedAt    time.Time  `json:"started_at"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	LogTruncated bool       `json:"log_truncated,omitempty"`
}

// JobIDParams identifies a job by job_id or request_id.
type JobIDParams struct {
	ID string `json:"id"`
}

// JobLogsParams requests tailed log bytes for a job.
type JobLogsParams struct {
	ID        string `json:"id"`
	TailBytes int    `json:"tail_bytes,omitempty"`
}

// JobsListResponse is returned by jobs.list.
type JobsListResponse struct {
	OK    bool         `json:"ok"`
	Jobs  []JobSummary `json:"jobs,omitempty"`
	Error *ErrorDetail `json:"error,omitempty"`
}

// JobStatusResponse is returned by jobs.status and jobs.kill.
type JobStatusResponse struct {
	OK    bool         `json:"ok"`
	Job   *JobSummary  `json:"job,omitempty"`
	Error *ErrorDetail `json:"error,omitempty"`
}

// JobLogsResponse is returned by jobs.logs.
type JobLogsResponse struct {
	OK        bool         `json:"ok"`
	JobID     string       `json:"job_id,omitempty"`
	Status    string       `json:"status,omitempty"`
	Output    string       `json:"output"`
	Truncated bool         `json:"truncated"`
	Error     *ErrorDetail `json:"error,omitempty"`
}

// PutParams configures a transfer.put upload.
type PutParams struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Mode      uint32 `json:"mode,omitempty"`
	NoClobber bool   `json:"no_clobber,omitempty"`
}

// PutCommitResponse is returned after SHA-256 verification and atomic commit.
type PutCommitResponse struct {
	OK     bool         `json:"ok"`
	Path   string       `json:"path,omitempty"`
	Bytes  int64        `json:"bytes,omitempty"`
	SHA256 string       `json:"sha256,omitempty"`
	Error  *ErrorDetail `json:"error,omitempty"`
}

// GetParams configures a transfer.get download.
type GetParams struct {
	Path string `json:"path"`
}

// GetReadyResponse precedes raw file bytes and trailing 32-byte SHA-256 on transfer.get.
type GetReadyResponse struct {
	OK    bool         `json:"ok"`
	Path  string       `json:"path,omitempty"`
	Size  int64        `json:"size,omitempty"`
	Mode  uint32       `json:"mode,omitempty"`
	Error *ErrorDetail `json:"error,omitempty"`
}

// BasicResponse is a generic ok/error JSON line response.
type BasicResponse struct {
	OK    bool         `json:"ok"`
	Error *ErrorDetail `json:"error,omitempty"`
}

// ForwardDialParams configures a loopback-only forward.dial RPC.
type ForwardDialParams struct {
	Host string `json:"host,omitempty"`
	Port int    `json:"port"`
}

// ForwardDialResponse is returned when the target connects to its local loopback endpoint.
type ForwardDialResponse struct {
	OK         bool         `json:"ok"`
	RemoteAddr string       `json:"remote_addr,omitempty"`
	Error      *ErrorDetail `json:"error,omitempty"`
}

// NormalizeLoopbackHost validates that raw is empty or a loopback literal (127.0.0.1, ::1, localhost).
// Empty defaults to "127.0.0.1". No DNS lookup is performed.
func NormalizeLoopbackHost(raw string) (string, bool) {
	host := strings.ToLower(strings.TrimSpace(raw))
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	switch host {
	case "", "127.0.0.1":
		return "127.0.0.1", true
	case "::1":
		return "::1", true
	case "localhost":
		return "localhost", true
	default:
		return "", false
	}
}
