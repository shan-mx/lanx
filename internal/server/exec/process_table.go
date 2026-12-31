package exec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

const (
	maxJobLogBytes       = 2 * 1024 * 1024
	maxRetainedCompleted = 100
	jobRetentionAge      = 24 * time.Hour
)

// JobRecord is the server-internal persisted record for a managed job.
type JobRecord struct {
	JobID        string     `json:"job_id"`
	OwnerPeerID  string     `json:"owner_peer_id"`
	RequestID    string     `json:"request_id,omitempty"`
	RequestHash  string     `json:"request_hash,omitempty"`
	Mode         string     `json:"mode"`
	Command      []string   `json:"command"`
	Cwd          string     `json:"cwd"`
	Status       string     `json:"status"` // running | exited | killed | timed_out | failed | interrupted
	ExitCode     *int       `json:"exit_code,omitempty"`
	StartedAt    time.Time  `json:"started_at"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	PGID         int        `json:"pgid,omitempty"`
	LogTruncated bool       `json:"log_truncated,omitempty"`
}

// Summary projects JobRecord onto the public wire schema.
func (r JobRecord) Summary() protocol.JobSummary {
	cp := cloneRecord(r)
	return protocol.JobSummary{
		JobID:        cp.JobID,
		RequestID:    cp.RequestID,
		Mode:         cp.Mode,
		Command:      cp.Command,
		Cwd:          cp.Cwd,
		Status:       cp.Status,
		ExitCode:     cp.ExitCode,
		StartedAt:    cp.StartedAt,
		EndedAt:      cp.EndedAt,
		LogTruncated: cp.LogTruncated,
	}
}

type reqKey struct {
	peerID    string
	requestID string
}

type jobLog struct {
	mu        sync.Mutex
	f         *os.File
	written   int64
	truncated bool
	closed    bool
}

func openJobLog(dir, jobID string) (*jobLog, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, jobID+".log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return nil, "", err
	}
	return &jobLog{f: f}, path, nil
}

func (l *jobLog) Write(p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.f == nil || len(p) == 0 {
		return
	}
	rem := maxJobLogBytes - l.written
	if rem <= 0 {
		l.truncated = true
		return
	}
	toWrite := p
	if int64(len(toWrite)) > rem {
		toWrite = toWrite[:rem]
		l.truncated = true
	}
	if n, err := l.f.Write(toWrite); err == nil {
		l.written += int64(n)
	}
}

func (l *jobLog) Truncated() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.truncated
}

func (l *jobLog) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}

type jobEntry struct {
	record  JobRecord
	logPath string
	log     *jobLog
	proc    *managedProc
	cancel  func(reason string)
	done    chan struct{}
}

type activePTY struct {
	id          string
	ownerPeerID string
	proc        *managedProc
	closeFn     func()
}

// ProcessTable tracks active and retained jobs as well as active interactive PTY sessions.
type ProcessTable struct {
	jobsDir string
	logger  *slog.Logger

	mu           sync.Mutex
	jobs         map[string]*jobEntry
	byReq        map[reqKey]*jobEntry
	reservations map[reqKey]chan struct{}
	activePTY    map[string]*activePTY
}

func NewProcessTable(home string, logger *slog.Logger) *ProcessTable {
	if logger == nil {
		logger = slog.Default()
	}
	return &ProcessTable{
		jobsDir:      filepath.Join(home, "jobs"),
		logger:       logger,
		jobs:         make(map[string]*jobEntry),
		byReq:        make(map[reqKey]*jobEntry),
		reservations: make(map[reqKey]chan struct{}),
		activePTY:    make(map[string]*activePTY),
	}
}

func (pt *ProcessTable) metadataPath(jobID string) string {
	return filepath.Join(pt.jobsDir, jobID+".json")
}

func (pt *ProcessTable) persist(rec JobRecord) error {
	return store.WriteJSONAtomic(pt.jobsDir, pt.metadataPath(rec.JobID), rec)
}

// Restore loads persisted job records from disk, marking any stale "running" records
// left behind by a daemon crash as "interrupted", and prunes expired records.
func (pt *ProcessTable) Restore() error {
	entries, err := os.ReadDir(pt.jobsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(pt.jobsDir, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var rec JobRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.JobID == "" {
			pt.logger.Warn("ignoring corrupt job record", "path", path, "err", err)
			continue
		}
		if rec.Status == "running" {
			rec.Status = "interrupted"
			rec.EndedAt = &now
			if err := pt.persist(rec); err != nil {
				return err
			}
		}
		pt.AddJob(rec, nil, nil, filepath.Join(pt.jobsDir, rec.JobID+".log"), nil)
	}
	pt.mu.Lock()
	pt.pruneLocked(now)
	pt.mu.Unlock()
	return nil
}

func newJobID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

// AcquireRequestSlot atomically deduplicates concurrent (peerID, requestID) executions.
func (pt *ProcessTable) AcquireRequestSlot(ctx context.Context, peerID, requestID string) (existing JobRecord, found bool, release func(), err error) {
	if requestID == "" {
		return JobRecord{}, false, func() {}, nil
	}
	key := reqKey{peerID: peerID, requestID: requestID}
	for {
		pt.mu.Lock()
		if e, ok := pt.byReq[key]; ok {
			rec := cloneRecord(e.record)
			pt.mu.Unlock()
			return rec, true, nil, nil
		}
		if waitCh, pending := pt.reservations[key]; pending {
			pt.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return JobRecord{}, false, nil, ctx.Err()
			}
		}
		waitCh := make(chan struct{})
		pt.reservations[key] = waitCh
		pt.mu.Unlock()

		var once sync.Once
		rel := func() {
			once.Do(func() {
				pt.mu.Lock()
				if cur, ok := pt.reservations[key]; ok && cur == waitCh {
					delete(pt.reservations, key)
					close(waitCh)
				}
				pt.mu.Unlock()
			})
		}
		return JobRecord{}, false, rel, nil
	}
}

func (pt *ProcessTable) AddJob(rec JobRecord, proc *managedProc, jl *jobLog, logPath string, cancelFn func(reason string)) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	entry := &jobEntry{
		record:  cloneRecord(rec),
		logPath: logPath,
		log:     jl,
		proc:    proc,
		cancel:  cancelFn,
		done:    make(chan struct{}),
	}
	pt.jobs[rec.JobID] = entry
	if rec.RequestID != "" {
		pt.byReq[reqKey{peerID: rec.OwnerPeerID, requestID: rec.RequestID}] = entry
	}
}

func (pt *ProcessTable) FinishJob(jobID, status string, exitCode int, logTruncated bool) {
	now := time.Now().UTC()
	pt.mu.Lock()
	defer pt.mu.Unlock()
	e, ok := pt.jobs[jobID]
	if !ok {
		return
	}
	e.record.Status = status
	codeCopy := exitCode
	e.record.ExitCode = &codeCopy
	e.record.EndedAt = &now
	if logTruncated {
		e.record.LogTruncated = true
	}
	if err := pt.persist(e.record); err != nil {
		pt.logger.Warn("persist job completion failed", "job_id", jobID, "err", err)
	}
	e.cancel = nil
	if e.done != nil {
		select {
		case <-e.done:
		default:
			close(e.done)
		}
	}
	pt.pruneLocked(now)
}

func (pt *ProcessTable) ListForPeer(peerID string) []JobRecord {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	pt.pruneLocked(time.Now().UTC())
	out := make([]JobRecord, 0)
	for _, e := range pt.jobs {
		if e.record.OwnerPeerID == peerID {
			out = append(out, cloneRecord(e.record))
		}
	}
	slices.SortFunc(out, func(a, b JobRecord) int {
		return b.StartedAt.Compare(a.StartedAt)
	})
	return out
}

func (pt *ProcessTable) getLocked(peerID, idOrReqID string) (*jobEntry, bool) {
	if e, ok := pt.jobs[idOrReqID]; ok && e.record.OwnerPeerID == peerID {
		return e, true
	}
	if e, ok := pt.byReq[reqKey{peerID: peerID, requestID: idOrReqID}]; ok && e.record.OwnerPeerID == peerID {
		return e, true
	}
	return nil, false
}

func (pt *ProcessTable) GetForPeer(peerID, idOrReqID string) (JobRecord, string, bool) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	e, ok := pt.getLocked(peerID, idOrReqID)
	if !ok {
		return JobRecord{}, "", false
	}
	return cloneRecord(e.record), e.logPath, true
}

// KillTarget captures the cancellation handles for a specific job without waiting for exit.
type KillTarget struct {
	jobID    string
	proc     *managedProc
	cancelFn func(reason string)
	doneCh   chan struct{}
	rec      JobRecord
}

// ResolveKillTarget looks up a peer-owned job without blocking on process termination.
func (pt *ProcessTable) ResolveKillTarget(peerID, idOrReqID string) (KillTarget, bool) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	e, ok := pt.getLocked(peerID, idOrReqID)
	if !ok {
		return KillTarget{}, false
	}
	return KillTarget{
		jobID:    e.record.JobID,
		proc:     e.proc,
		cancelFn: e.cancel,
		doneCh:   e.done,
		rec:      cloneRecord(e.record),
	}, true
}

// ExecuteKill terminates a previously resolved target job and waits for completion.
func (pt *ProcessTable) ExecuteKill(t KillTarget) JobRecord {
	if t.rec.Status != "running" {
		return t.rec
	}
	if t.cancelFn != nil {
		t.cancelFn("killed")
	} else if t.proc != nil {
		t.proc.Terminate()
	}
	if t.doneCh != nil {
		<-t.doneCh
	}

	pt.mu.Lock()
	rec := t.rec
	if cur, ok := pt.jobs[t.jobID]; ok {
		rec = cloneRecord(cur.record)
	}
	pt.mu.Unlock()
	return rec
}

func (pt *ProcessTable) KillForPeer(peerID, idOrReqID string) (JobRecord, bool) {
	t, ok := pt.ResolveKillTarget(peerID, idOrReqID)
	if !ok {
		return JobRecord{}, false
	}
	return pt.ExecuteKill(t), true
}

func (pt *ProcessTable) RegisterPTY(id, ownerPeerID string, proc *managedProc, closeFn func()) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	pt.activePTY[id] = &activePTY{
		id:          id,
		ownerPeerID: ownerPeerID,
		proc:        proc,
		closeFn:     closeFn,
	}
}

func (pt *ProcessTable) UnregisterPTY(id string) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	delete(pt.activePTY, id)
}

func (pt *ProcessTable) CancelPeer(peerID string) {
	pt.mu.Lock()
	cancels, closers, procs, dones := pt.collectActiveLocked(func(owner string) bool { return owner == peerID })
	pt.mu.Unlock()
	terminateBatch(cancels, closers, procs, dones)
}

func (pt *ProcessTable) Shutdown() {
	pt.mu.Lock()
	cancels, closers, procs, dones := pt.collectActiveLocked(func(string) bool { return true })
	pt.mu.Unlock()
	terminateBatch(cancels, closers, procs, dones)
}

func (pt *ProcessTable) collectActiveLocked(matchOwner func(string) bool) (cancels []func(string), closers []func(), procs []*managedProc, dones []chan struct{}) {
	for _, e := range pt.jobs {
		if e.record.Status == "running" && matchOwner(e.record.OwnerPeerID) {
			if e.cancel != nil {
				cancels = append(cancels, e.cancel)
			} else if e.proc != nil {
				procs = append(procs, e.proc)
			}
			if e.done != nil {
				dones = append(dones, e.done)
			}
		}
	}
	for _, p := range pt.activePTY {
		if matchOwner(p.ownerPeerID) {
			if p.closeFn != nil {
				closers = append(closers, p.closeFn)
			}
			if p.proc != nil {
				procs = append(procs, p.proc)
			}
		}
	}
	return cancels, closers, procs, dones
}

func terminateBatch(cancels []func(string), closers []func(), procs []*managedProc, dones []chan struct{}) {
	for _, fn := range closers {
		fn()
	}
	var wg sync.WaitGroup
	for _, fn := range cancels {
		wg.Add(1)
		go func(cancel func(string)) {
			defer wg.Done()
			cancel("killed")
		}(fn)
	}
	for _, proc := range procs {
		wg.Add(1)
		go func(p *managedProc) {
			defer wg.Done()
			p.Terminate()
		}(proc)
	}
	wg.Wait()
	for _, ch := range dones {
		<-ch
	}
}

func (pt *ProcessTable) pruneLocked(now time.Time) {
	var completed []*jobEntry
	for _, e := range pt.jobs {
		if e.record.Status == "running" {
			continue
		}
		if e.record.EndedAt != nil && now.Sub(*e.record.EndedAt) > jobRetentionAge {
			pt.removeEntryLocked(e)
			continue
		}
		completed = append(completed, e)
	}
	if len(completed) <= maxRetainedCompleted {
		return
	}
	slices.SortFunc(completed, func(a, b *jobEntry) int {
		return a.record.StartedAt.Compare(b.record.StartedAt)
	})
	excess := len(completed) - maxRetainedCompleted
	for i := 0; i < excess; i++ {
		pt.removeEntryLocked(completed[i])
	}
}

func (pt *ProcessTable) removeEntryLocked(e *jobEntry) {
	if err := os.Remove(pt.metadataPath(e.record.JobID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		pt.logger.Warn("prune job metadata failed", "job_id", e.record.JobID, "err", err)
		return
	}
	delete(pt.jobs, e.record.JobID)
	if e.record.RequestID != "" {
		k := reqKey{peerID: e.record.OwnerPeerID, requestID: e.record.RequestID}
		if pt.byReq[k] == e {
			delete(pt.byReq, k)
		}
	}
	if e.log != nil {
		e.log.Close()
	}
	if e.logPath != "" {
		_ = os.Remove(e.logPath)
	}
}

func cloneRecord(r JobRecord) JobRecord {
	cp := r
	cp.Command = append([]string(nil), r.Command...)
	if r.ExitCode != nil {
		v := *r.ExitCode
		cp.ExitCode = &v
	}
	if r.EndedAt != nil {
		t := *r.EndedAt
		cp.EndedAt = &t
	}
	return cp
}

func readLogTailBytes(path string, tailBytes int) ([]byte, bool, error) {
	if tailBytes <= 0 {
		tailBytes = 64 * 1024
	}
	if tailBytes > 1<<20 {
		tailBytes = 1 << 20
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	text, truncated := utf8Tail(data, tailBytes)
	return []byte(text), truncated, nil
}

func exitCodeFromErr(err error) (int, string) {
	if err == nil {
		return 0, "exited"
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), "killed"
		}
		return ee.ExitCode(), "exited"
	}
	return 1, "failed"
}
