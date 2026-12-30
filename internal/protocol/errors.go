package protocol

import (
	"fmt"
	"strings"
)

// ErrorCode identifies stable machine-readable error categories.
type ErrorCode string

const (
	ErrFingerprintMismatch ErrorCode = "FINGERPRINT_MISMATCH"
	ErrPermissionDenied    ErrorCode = "PERMISSION_DENIED"
	ErrOffline             ErrorCode = "OFFLINE"
	ErrConnectionLost      ErrorCode = "CONNECTION_LOST"
	ErrAlreadyExists       ErrorCode = "ALREADY_EXISTS"
	ErrNotFound            ErrorCode = "NOT_FOUND"
	ErrInvalidArgs         ErrorCode = "INVALID_ARGS"
	ErrRequestIDConflict   ErrorCode = "REQUEST_ID_CONFLICT"
	ErrTimeout             ErrorCode = "TIMEOUT"
	ErrCancelled           ErrorCode = "CANCELLED"
	ErrInternal            ErrorCode = "INTERNAL_ERROR"
)

// ExecutionState clarifies whether a remote side effect could have started before a failure.
type ExecutionState string

const (
	StateNotStarted ExecutionState = "not_started"
	StateUnknown    ExecutionState = "unknown"
)

// ErrorDetail carries structured diagnostics returned over RPC and CLI errors.
type ErrorDetail struct {
	Code           ErrorCode      `json:"code"`
	Message        string         `json:"message"`
	Target         string         `json:"target,omitempty"`
	ExecutionState ExecutionState `json:"execution_state,omitempty"`
	RequestID      string         `json:"request_id,omitempty"`
	JobID          string         `json:"job_id,omitempty"`
	Diagnostics    []string       `json:"diagnostics,omitempty"`
	Next           string         `json:"next,omitempty"`
}

func (e *ErrorDetail) Error() string {
	var parts []string
	if e.ExecutionState != "" {
		parts = append(parts, "execution_state: "+string(e.ExecutionState))
	}
	if e.RequestID != "" {
		parts = append(parts, "request_id: "+e.RequestID)
	}
	if e.JobID != "" {
		parts = append(parts, "job_id: "+e.JobID)
	}
	if len(e.Diagnostics) > 0 {
		parts = append(parts, "diagnostics: "+strings.Join(e.Diagnostics, "; "))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "ERROR [%s]: %s", e.Code, e.Message)
	if len(parts) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(parts, ", "))
	}
	if e.Next != "" {
		fmt.Fprintf(&b, " Next: %s", e.Next)
	}
	return b.String()
}
