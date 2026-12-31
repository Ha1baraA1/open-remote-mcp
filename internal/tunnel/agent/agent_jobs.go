package agent

import (
	"context"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// Keep recently completed IDs as well as running and unacknowledged jobs,
// so a repeated dispatch does not immediately execute its side effects again.
const (
	recentAgentJobIDs    = 4096
	progressDrainTimeout = 100 * time.Millisecond
	// Covers a short terminal frame, even with a maximally escaped ID and stats.
	jobReceiptBytes = 2 << 10
)

type agentJobs struct {
	ctx      context.Context
	deviceID string
	executor device.Executor
	log      *slog.Logger
	wg       sync.WaitGroup

	mu           sync.Mutex
	connection   *proto.Channel
	active       map[string]*agentJob
	pending      map[string]*agentPendingResult
	pendingOrder []string
	pendingBytes int
	recent       map[string]struct{}
	recentOrder  []string
}

type agentJob struct {
	// cancel is guarded by agentJobs.mu; it becomes nil when Execute returns.
	cancel          context.CancelFunc
	cancelRequested bool

	progressMu sync.Mutex
	finished   bool
	queued     int64
	dropped    int64
	unreported int64
	inFlight   chan struct{}
	drained    chan struct{}
}

// The frame is cleared when acknowledged, including when an
// outgoing queue still holds a reference to this entry. Guarded by jobs.mu.
type agentPendingResult struct {
	frame []byte
}

func newAgentJobs(ctx context.Context, deviceID string, executor device.Executor, log *slog.Logger) *agentJobs {
	return &agentJobs{
		ctx: ctx, deviceID: deviceID, executor: executor, log: log,
		active: make(map[string]*agentJob), pending: make(map[string]*agentPendingResult),
		recent: make(map[string]struct{}),
	}
}

func (j *agentJobs) wait() { j.wg.Wait() }

// snapshot and attach cover completion races around the register handshake:
// a job completing after snapshot is still replayed after register_ack.
func (j *agentJobs) snapshot() (active, pending []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Sorted(maps.Keys(j.active)), slices.Clone(j.pendingOrder)
}

func (j *agentJobs) attach(c *proto.Channel) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.connection = c
	for _, id := range j.pendingOrder {
		if !j.sendResultLocked(c, j.pending[id]) {
			break
		}
	}
}

func (j *agentJobs) detach(c *proto.Channel) {
	type droppedLog struct {
		id      string
		dropped int64
	}
	var droppedLogs []droppedLog
	j.mu.Lock()
	if j.connection == c {
		j.connection = nil
		// The writer has stopped and no new progress can be queued on c.
		for id, job := range j.active {
			job.progressMu.Lock()
			if !job.finished && job.queued > 0 {
				job.dropProgressLocked(job.queued)
				job.queued = 0
				droppedLogs = append(droppedLogs, droppedLog{id: id, dropped: job.dropped})
				job.notifyDrainedLocked()
			}
			job.progressMu.Unlock()
		}
	}
	j.mu.Unlock()
	for _, entry := range droppedLogs {
		j.log.Debug("agent job progress dropped on disconnect", "device_id", j.deviceID, "job_id", entry.id, "dropped", entry.dropped)
	}
}

func (j *agentJobs) start(id string, call *proto.JobStart) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, acked := j.recent[id]; acked || j.active[id] != nil {
		return true
	}
	if pending, ok := j.pending[id]; ok {
		if j.connection != nil {
			j.sendResultLocked(j.connection, pending)
		}
		return true
	}
	// Each accepted job reserves its terminal receipt. Leave room for a
	// rejection receipt as well, so a peer can learn why the next job can't start.
	if !j.canKeepResultsLocked(2, 2*jobReceiptBytes) {
		return j.rejectLocked(id, "device job result buffer is full")
	}
	// Active jobs hold their slot through progress draining and result encoding.
	if len(j.active) >= limits.JobSlots {
		return j.rejectLocked(id, "device job limit reached")
	}
	timeout := time.Duration(call.TimeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(j.ctx, timeout)
	ctx = device.WithCallInfo(ctx, device.CallInfo{RequestID: call.Trace.RequestID, GrantID: call.Trace.GrantID})
	job := &agentJob{cancel: cancel}
	j.active[id] = job
	request := device.ExecRequest{
		Name: call.Name, Args: call.Args, Timeout: timeout,
		ApprovalFingerprint: call.ApprovalFingerprint,
		Sink:                func(stream, chunk string) { j.progress(id, job, stream, chunk) },
	}
	j.wg.Go(func() { j.execute(ctx, cancel, id, request, job) })
	return true
}

func (j *agentJobs) canKeepResultsLocked(count, bytes int) bool {
	return len(j.active)+len(j.pending)+count <= limits.JobPendingResults &&
		j.pendingBytes+len(j.active)*jobReceiptBytes+bytes <= limits.JobPendingResultBytes
}

func (j *agentJobs) rejectLocked(id, message string) bool {
	result := device.StatusFailure(device.StatusBusy, message)
	_, frame, err := proto.EncodeToolResult(proto.KindJobResult, id, result, nil)
	if err != nil {
		return false
	}
	if !j.canKeepResultsLocked(1, len(frame)) {
		// Reconnect to replay the unacknowledged receipts. Closing on
		// backpressure preserves all previously accepted jobs and refusals.
		if j.connection != nil {
			j.connection.CancelWithReason(proto.CloseQueueFull, nil)
		}
		return false
	}
	j.storeResultLocked(id, frame)
	return true
}

func (j *agentJobs) cancel(id string) {
	j.mu.Lock()
	j.active[id].requestCancel()
	j.mu.Unlock()
}

func (j *agentJobs) cancelAll() {
	j.mu.Lock()
	for _, job := range j.active {
		job.requestCancel()
	}
	j.mu.Unlock()
}

func (job *agentJob) requestCancel() {
	if job != nil && job.cancel != nil {
		job.cancelRequested = true
		job.cancel()
	}
}

func (j *agentJobs) ack(id string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	entry, ok := j.pending[id]
	if !ok {
		return
	}
	// Active and pending jobs already protect their IDs. Start their bounded
	// deduplication window when the peer acknowledges the retained result.
	j.rememberLocked(id)
	j.pendingBytes -= len(entry.frame)
	entry.frame = nil
	delete(j.pending, id)
	if i := slices.Index(j.pendingOrder, id); i >= 0 {
		j.pendingOrder = slices.Delete(j.pendingOrder, i, i+1)
	}
}

func (j *agentJobs) rememberLocked(id string) {
	if len(j.recentOrder) == recentAgentJobIDs {
		delete(j.recent, j.recentOrder[0])
		j.recentOrder = j.recentOrder[1:]
	}
	j.recent[id] = struct{}{}
	j.recentOrder = append(j.recentOrder, id)
}

func (j *agentJobs) storeResultLocked(id string, frame []byte) {
	entry := &agentPendingResult{frame: frame}
	j.pending[id] = entry
	j.pendingOrder = append(j.pendingOrder, id)
	j.pendingBytes += len(frame)
	if j.connection != nil {
		j.sendResultLocked(j.connection, entry)
	}
}

func (j *agentJobs) sendResultLocked(c *proto.Channel, entry *agentPendingResult) bool {
	return c.SendFrameSource(func() []byte {
		j.mu.Lock()
		defer j.mu.Unlock()
		return entry.frame
	})
}

func (j *agentJobs) execute(ctx context.Context, cancel context.CancelFunc, id string, req device.ExecRequest, job *agentJob) {
	started := time.Now()
	ctx, result, executed := runTool(ctx, j.executor, req, j.log, j.deviceID, proto.KindJobStart, id)
	elapsed := time.Since(started)
	processMs := result.ProcessMs
	// Ignore a late job_cancel after the executor has returned, matching the
	// synchronous protocol. Read the context before calling our own cancel.
	j.mu.Lock()
	err := ctx.Err()
	if job.cancelRequested || j.ctx.Err() == context.Canceled {
		// job_cancel or Agent shutdown can arrive after the job context's
		// deadline, whose Err is already fixed as DeadlineExceeded.
		err = context.Canceled
	}
	job.cancel = nil
	j.mu.Unlock()
	cancel()
	if executed {
		diagnostics.LogAgentResult(ctx, result)
	}
	var outcome string
	switch {
	case err == nil:
		job.drainProgress()
	case executed && device.IsConditionalFileTool(req.Name):
		// A deadline can pass during directory sync. The executor knows whether it already published.
	case err == context.DeadlineExceeded && result.IsError && result.Meta != nil && result.Meta.Status == device.StatusCommandTimeout:
		// Keep the earlier command timeout and partial output if cleanup crossed the job deadline.
	case err == context.DeadlineExceeded && executed && req.Name == device.ToolRunCommand:
		result = device.StatusFailure(device.StatusTimeout, device.CommandTimeoutError(err).Error())
		outcome = device.StatusTimeout
	default:
		result, outcome = proto.CallCancelled(err)
	}
	droppedProgress := job.finishProgress()
	var stats *proto.ExecStats
	if executed {
		stats = executionStats(elapsed, processMs, droppedProgress)
	}
	wire, frame, encodeErr := encodeExecution(proto.KindJobResult, id, result, stats)
	j.mu.Lock()
	// Keep the active slot reserved until the final frame fits alongside older receipts.
	for encodeErr == nil && len(frame) > jobReceiptBytes && !j.canKeepResultsLocked(0, len(frame)) {
		fields, ok := wire.Result.Value.(map[string]any)
		if req.Name != device.ToolReadFile || !ok || fields["file_revision"] == nil {
			summary := jobResultSummary(req.Name, result)
			wire, frame, encodeErr = proto.EncodeToolResult(proto.KindJobResult, id, summary, stats)
			break
		}
		// Try the full page without optional metadata before falling back to a receipt.
		j.mu.Unlock()
		page := maps.Clone(fields)
		delete(page, "file_revision")
		wire.Result.Value = page
		wire, frame, encodeErr = encodeExecution(proto.KindJobResult, id, wire.Result, stats)
		j.mu.Lock()
	}
	delete(j.active, id)
	if encodeErr == nil {
		j.storeResultLocked(id, frame)
	} else {
		// Execution may have committed side effects even without a wire receipt.
		j.rememberLocked(id)
	}
	connection := j.connection
	j.mu.Unlock()
	if encodeErr != nil {
		j.log.ErrorContext(ctx, "agent job result encoding failed", "device_id", j.deviceID, "job_id", id)
		if connection != nil {
			connection.CancelWithReason(proto.CloseProtocolError, encodeErr)
		}
		return
	}
	if outcome == "" {
		outcome = resultOutcome(wire.Result)
	}
	info := device.CallInfoFrom(ctx)
	attrs := []any{
		"event", "audit", "audit_type", "mcp.job", "job_id", id,
		"request_id", info.RequestID, "grant_id", info.GrantID, "device_id", j.deviceID,
		"tool_name", loggedToolName(req.Name), "outcome", outcome, "duration_ms", elapsed.Milliseconds(), "progress_dropped", droppedProgress,
	}
	j.log.InfoContext(ctx, "agent job execution", appendResultAttrs(attrs, wire.Result, stats)...)
}

// Use the original executor result. A discarded diff must not turn a published write into a failure.
func jobResultSummary(tool string, result device.Result) device.Result {
	if device.IsConditionalFileTool(tool) {
		if !result.IsError {
			revision := result.Value.(map[string]any)["file_revision"]
			return device.Result{
				Value: map[string]any{"file_revision": revision, "truncated": true},
				Meta:  &device.ResultMeta{Truncated: true},
			}
		}
		if result.Meta != nil {
			switch result.Meta.Status {
			case device.StatusFileChanged, device.StatusFileExists, device.StatusFilePublishedUnsynced:
				receipt := device.StatusFailure(result.Meta.Status, "File result details were truncated. Read and compare the file before any further write.")
				receipt.Meta.Truncated = true
				return receipt
			}
		}
	}
	return device.StatusFailure(device.StatusResultUnavailable, "the job finished but its full result could not be retained")
}

// progress emits UTF-8 fragments no larger than the wire limit. Delivery is
// non-blocking; the final result is authoritative when fragments are dropped.
func (j *agentJobs) progress(id string, job *agentJob, stream, chunk string) {
	if stream != "stdout" && stream != "stderr" && stream != "status" || chunk == "" {
		return
	}
	if len(chunk) <= limits.JobProgressChunkBytes && utf8.ValidString(chunk) {
		j.sendProgress(id, job, stream, chunk)
		return
	}
	var buffer strings.Builder
	for _, r := range chunk {
		size := utf8.RuneLen(r)
		if buffer.Len()+size > limits.JobProgressChunkBytes {
			j.sendProgress(id, job, stream, buffer.String())
			buffer.Reset()
		}
		buffer.WriteRune(r)
	}
	if buffer.Len() != 0 {
		j.sendProgress(id, job, stream, buffer.String())
	}
}

func addDropped(a, b int64) int64 {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}

func (job *agentJob) dropProgressLocked(n int64) {
	job.dropped = addDropped(job.dropped, n)
	job.unreported = addDropped(job.unreported, n)
}

func (j *agentJobs) sendProgress(id string, job *agentJob, stream, chunk string) {
	j.mu.Lock()
	job.progressMu.Lock()
	if job.finished {
		job.progressMu.Unlock()
		j.mu.Unlock()
		return
	}
	c := j.connection
	var reported int64
	if c != nil && c.SendProgressFrameSource(func() []byte {
		frame, dropped := job.progressFrame(id, proto.JobProgress{Stream: stream, Chunk: chunk})
		reported = dropped
		return frame
	}, nil, func(err error) { job.progressWritten(reported, err) }) {
		job.queued++
		job.progressMu.Unlock()
		j.mu.Unlock()
		return
	}
	wasFirstDrop := job.dropped == 0
	job.dropProgressLocked(1)
	dropped := job.dropped
	job.progressMu.Unlock()
	j.mu.Unlock()
	if wasFirstDrop {
		j.log.Debug("agent job progress dropped", "device_id", j.deviceID, "job_id", id, "dropped", dropped)
	}
}

// progressFrame takes the delta at write time so queued frames can report
// intervening drops. Finalization skips any frames the writer has not claimed.
func (job *agentJob) progressFrame(id string, progress proto.JobProgress) ([]byte, int64) {
	job.progressMu.Lock()
	if job.finished {
		job.progressMu.Unlock()
		return nil, 0
	}
	job.queued--
	job.notifyDrainedLocked()
	progress.DroppedChunks = job.unreported
	job.inFlight = make(chan struct{})
	job.progressMu.Unlock()
	frame, err := proto.Encode(proto.KindJobProgress, id, progress)
	if err != nil {
		job.progressWritten(progress.DroppedChunks, err)
		return nil, 0
	}
	return frame, progress.DroppedChunks
}

func (job *agentJob) progressWritten(reported int64, err error) {
	job.progressMu.Lock()
	defer job.progressMu.Unlock()
	if err != nil {
		job.dropProgressLocked(1)
	} else {
		job.unreported -= reported
	}
	close(job.inFlight)
	job.inFlight = nil
}

// drainProgress gives the socket writer a short window to claim trailing
// progress frames emitted right before Execute returns.
func (job *agentJob) drainProgress() {
	job.progressMu.Lock()
	if job.queued == 0 {
		job.progressMu.Unlock()
		return
	}
	drained := make(chan struct{})
	job.drained = drained
	job.progressMu.Unlock()

	select {
	case <-drained:
	case <-time.After(progressDrainTimeout):
		// finishProgress closes drained when it discards any remaining queue.
	}
}

func (job *agentJob) notifyDrainedLocked() {
	if job.queued == 0 && job.drained != nil {
		close(job.drained)
		job.drained = nil
	}
}

func (job *agentJob) finishProgress() int64 {
	job.progressMu.Lock()
	job.finished = true
	job.dropped = addDropped(job.dropped, job.queued)
	job.queued = 0
	job.notifyDrainedLocked()
	inFlight := job.inFlight
	job.progressMu.Unlock()
	if inFlight != nil {
		<-inFlight
	}
	job.progressMu.Lock()
	defer job.progressMu.Unlock()
	return job.dropped
}
