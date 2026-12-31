package jobs

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

// Event is a best-effort fragment. The durable job result is authoritative.
type Event struct {
	Seq    int64  `json:"seq"`
	Stream string `json:"stream"`
	Chunk  string `json:"chunk"`
}

// JobEvent is an owner-scoped notification to fetch the current job or progress.
// A Resync event carries no job or owner and asks all readers to refresh.
type JobEvent struct {
	JobID           string          `json:"jobId"`
	OwnerUserID     string          `json:"-"`
	Status          store.JobStatus `json:"status"`
	LastSeq         int64           `json:"lastSeq"`
	ProgressOnly    bool            `json:"progressOnly,omitempty"`
	PendingDelta    int             `json:"-"`
	ApprovalChanged bool            `json:"-"`
	Resync          bool            `json:"-"`
}

// PendingHuman is the subset of pending jobs that require an operator.
type ActiveJobCounts struct {
	PendingApproval int
	PendingHuman    int
	Queued          int
	Running         int
	Orphaned        int
}

type streamBuffer struct {
	activeJob
	deviceID     string
	ownerID      string
	events       []Event
	bytes        int
	lastSeq      int64
	lineSeq      int64
	lastOutput   time.Time
	discarded    int64
	gap          int64
	active       bool
	finishedAt   time.Time
	done         chan struct{}
	progress     chan struct{}
	lines        chan struct{}
	cancelReview context.CancelFunc
	notified     int64
}

type activeJob struct {
	status   store.JobStatus
	revision int64
	human    bool
}

func activeState(job store.Job) activeJob {
	return activeJob{status: job.Status, revision: job.Revision,
		human: job.Status == store.JobPendingApproval && job.ApprovalExpiresAt != nil}
}

type streams struct {
	mu      sync.Mutex
	items   map[string]*streamBuffer
	lastSeq int64

	hookWake      chan struct{}
	stateEvents   []JobEvent
	stateIndex    map[string]int
	stateOverflow bool
	activeJobs    map[string]activeJob
	activeVersion uint64
	countsDirty   bool
}

const (
	streamRetention  = 5 * time.Minute
	streamLimit      = 768 // 256 active and up to 512 recently finished jobs
	eventOverhead    = 64
	progressInterval = 250 * time.Millisecond
)

func (s *streams) nextSeqLocked() int64 {
	// Sequence numbers are process-local and monotonic from 1; Service pairs
	// them with stream_generation to invalidate cursors across restarts.
	s.lastSeq++
	return s.lastSeq
}

func (s *streams) gapLocked(b *streamBuffer) {
	b.gap = s.nextSeqLocked()
	b.lastSeq = b.gap
	b.wake(true)
}

func (s *streams) restore(job store.Job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.ensureLocked(job.ID, job.DeviceID, job.OwnerUserID, job.StartedAt != nil)
	if b != nil && job.Revision >= b.revision {
		b.activeJob = activeState(job)
	}
}

func (s *streams) ensureLocked(id, deviceID, ownerID string, gap bool) *streamBuffer {
	if s.items == nil {
		s.items = make(map[string]*streamBuffer)
	}
	b := s.items[id]
	if b == nil {
		s.evictLocked(time.Now())
		b = &streamBuffer{deviceID: deviceID, ownerID: ownerID, done: make(chan struct{})}
		s.items[id] = b
	}
	if b.deviceID != deviceID || b.ownerID != ownerID {
		return nil
	}
	if gap && b.finishedAt.IsZero() {
		s.gapLocked(b)
	}
	return b
}

func (s *streams) markGap(id, deviceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.items[id]; b != nil && b.deviceID == deviceID && b.finishedAt.IsZero() {
		s.gapLocked(b)
	}
}

func (s *streams) activate(id, deviceID, ownerID string, gap bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.ensureLocked(id, deviceID, ownerID, gap); b != nil && b.finishedAt.IsZero() {
		b.active = true
	}
}

func (s *streams) deactivate(id, deviceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.items[id]; b != nil && b.deviceID == deviceID && b.finishedAt.IsZero() {
		b.active = false
	}
}

func (s *streams) append(id, deviceID, ownerID, stream, chunk string, dropped bool) {
	if stream != "stdout" && stream != "stderr" && stream != "status" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.items[id]
	if b == nil || b.deviceID != deviceID || b.ownerID == "" || b.ownerID != ownerID || !b.active || !b.finishedAt.IsZero() {
		return
	}
	invalid := len(chunk) > limits.JobProgressChunkBytes || !utf8.ValidString(chunk)
	if dropped || invalid {
		s.gapLocked(b)
	}
	if invalid || chunk == "" {
		return
	}
	event := Event{Seq: s.nextSeqLocked(), Stream: stream, Chunk: strings.Clone(chunk)}
	b.events = append(b.events, event)
	b.lastSeq = event.Seq
	if stream == "stdout" || stream == "stderr" {
		b.lastOutput = time.Now().UTC()
	}
	intact := b.discarded == 0 && b.gap == 0
	b.bytes += len(chunk) + eventOverhead
	evicted := false
	for b.bytes > limits.JobProgressBytes && len(b.events) != 0 {
		old := b.events[0]
		b.events[0] = Event{}
		b.events = b.events[1:]
		b.bytes -= len(old.Chunk) + eventOverhead
		b.discarded = old.Seq
		evicted = true
	}
	if evicted && (len(b.events) == 0 || cap(b.events) > 64 && len(b.events)*2 < cap(b.events)) {
		b.events = slices.Clone(b.events)
	}
	// Once the prefix is lost, line filters suppress this stream until the
	// final result. Report the first eviction without waking on every chunk.
	visible := intact && (evicted || strings.Contains(chunk, "\n"))
	if visible {
		b.lineSeq = event.Seq
	}
	b.wake(visible)
}

func (s *streams) finish(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.items[id]; b != nil {
		b.finish()
	}
}

func (b *streamBuffer) finish() {
	if b.finishedAt.IsZero() {
		b.finishedAt = time.Now()
		if b.cancelReview != nil {
			b.cancelReview()
			b.cancelReview = nil
		}
		close(b.done)
		b.wake(true)
	}
}

// Called under streams.mu. Each notification releases all current readers.
func (b *streamBuffer) wake(includeLines bool) {
	if b.progress != nil {
		close(b.progress)
		b.progress = nil
	}
	if includeLines && b.lines != nil {
		close(b.lines)
		b.lines = nil
	}
}

// Check the authorized snapshot and subscribe under one lock so a committed
// transition or progress chunk cannot be lost between the read and the wait.
func (s *streams) watch(job store.Job, since int64, linesOnly bool) (changed, done <-chan struct{}, stale bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.items[job.ID]
	if b == nil || !b.finishedAt.IsZero() || b.revision > job.Revision {
		return nil, nil, true
	}
	if since > b.lastSeq || since < b.gap || since < b.discarded {
		return nil, b.done, false
	}
	last, signal := b.lastSeq, &b.progress
	if linesOnly {
		last, signal = b.lineSeq, &b.lines
	}
	if since < last {
		return nil, b.done, false
	}
	if *signal == nil {
		*signal = make(chan struct{})
	}
	return *signal, b.done, false
}

// done returns the stable completion signal for an already ensured stream.
// Holding the channel also keeps a waiter safe if the stream is later evicted.
func (s *streams) done(id string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.items[id]; b != nil {
		return b.done
	}
	return nil
}

func (s *streams) read(id string, since int64) View {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.items[id]
	if b == nil {
		return View{Events: []Event{}, EventsTruncated: true}
	}
	truncated := since < b.discarded || since < b.gap
	// Callers that omit stream_generation can still present a cursor ahead of
	// this process's monotonic sequence counter; reset to replay the buffer.
	if since > b.lastSeq {
		truncated = true
		since = 0
	}
	// Events are strictly ordered. Only copy the suffix the caller needs.
	start := sort.Search(len(b.events), func(i int) bool { return b.events[i].Seq > since })
	return View{
		Events: append([]Event{}, b.events[start:]...), EventsTruncated: truncated,
		LastSeq: b.lastSeq, LastOutputAt: b.lastOutput,
	}
}

func (s *streams) cleanup(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictLocked(now)
}

func (s *streams) evictLocked(now time.Time) {
	for id, b := range s.items {
		if !b.finishedAt.IsZero() && now.Sub(b.finishedAt) >= streamRetention {
			delete(s.items, id)
		}
	}
	for len(s.items) >= streamLimit {
		var oldestID string
		var oldest time.Time
		for id, b := range s.items {
			if !b.finishedAt.IsZero() && (oldestID == "" || b.finishedAt.Before(oldest)) {
				oldestID, oldest = id, b.finishedAt
			}
		}
		if oldestID == "" {
			break
		}
		delete(s.items, oldestID)
	}
}

// publishJob records a committed status. Revisions keep late publications from
// restoring an earlier state when database writes finish on different goroutines.
func (s *Service) publishJob(job store.Job) {
	s.publishJobStatus(job, false)
}

func (s *Service) publishJobStatus(job store.Job, onlyTracked bool) {
	streams := &s.streams
	streams.mu.Lock()
	defer streams.mu.Unlock()
	// Reconciliation can arrive after a terminal stream has been evicted.
	// Only a tracked job can still have waiters or a stale status to update.
	if onlyTracked && streams.items[job.ID] == nil {
		return
	}
	b := streams.ensureLocked(job.ID, job.DeviceID, job.OwnerUserID, false)
	if b == nil || b.status.Terminal() || b.status != "" && job.Revision <= b.revision ||
		job.Revision < streams.activeJobs[job.ID].revision {
		return
	}
	previous := b.activeJob
	b.activeJob = activeState(job)
	changed := previous.status != job.Status || previous.human != b.human
	if job.Status.Terminal() {
		b.finish()
	} else if changed {
		b.wake(true)
	}
	if changed && s.cfg.OnJobEvent != nil {
		event := b.notification(job.ID)
		switch {
		case !previous.human && b.human:
			event.PendingDelta = 1
		case previous.human && !b.human:
			event.PendingDelta = -1
		}
		event.ApprovalChanged = event.PendingDelta != 0
		streams.enqueueStateLocked(event)
	}
	if s.cfg.OnActiveJobs != nil {
		if job.Status.Terminal() {
			delete(streams.activeJobs, job.ID)
		} else {
			if streams.activeJobs == nil {
				streams.activeJobs = make(map[string]activeJob)
			}
			streams.activeJobs[job.ID] = b.activeJob
		}
		streams.activeVersion++
		streams.countsDirty = true
	}
	notify(streams.hookWake)
}

func (b *streamBuffer) notification(id string) JobEvent {
	b.notified = b.lastSeq
	return JobEvent{JobID: id, OwnerUserID: b.ownerID, Status: b.status, LastSeq: b.lastSeq}
}

func (s *streams) enqueueStateLocked(event JobEvent) {
	if s.stateOverflow {
		return
	}
	if index, ok := s.stateIndex[event.JobID]; ok {
		previous := s.stateEvents[index]
		event.PendingDelta += previous.PendingDelta
		event.ApprovalChanged = event.ApprovalChanged || previous.ApprovalChanged
		s.stateEvents[index] = event
		return
	}
	if len(s.stateEvents) == limits.JobActiveCount {
		// Finished jobs can turn over repeatedly during a slow callback.
		// A generic resync lets all owners refresh without retaining their IDs.
		s.stateEvents, s.stateIndex = nil, nil
		s.stateOverflow = true
		return
	}
	if s.stateIndex == nil {
		s.stateIndex = make(map[string]int)
	}
	s.stateIndex[event.JobID] = len(s.stateEvents)
	s.stateEvents = append(s.stateEvents, event)
}

func (s *Service) activeSnapshotVersion() uint64 {
	if s.cfg.OnActiveJobs == nil {
		return 0
	}
	s.streams.mu.Lock()
	defer s.streams.mu.Unlock()
	return s.streams.activeVersion
}

func (s *Service) refreshActiveJobs(version uint64, rows []store.JobWithPolicy) {
	if s.cfg.OnActiveJobs == nil {
		return
	}
	streams := &s.streams
	streams.mu.Lock()
	defer streams.mu.Unlock()
	// Local transitions already updated the counts. If one overlapped the
	// query, the next scan can reconcile without replacing a newer status.
	if streams.activeVersion == version {
		streams.activeJobs = make(map[string]activeJob, len(rows))
		for _, row := range rows {
			streams.activeJobs[row.Job.ID] = activeState(row.Job)
		}
		streams.activeVersion++
	}
	streams.countsDirty = true
	notify(streams.hookWake)
}

func (s *Service) startJobHooks() {
	if s.cfg.OnJobEvent == nil && s.cfg.OnActiveJobs == nil {
		return
	}
	wake := make(chan struct{}, 1)
	s.streams.mu.Lock()
	s.streams.hookWake = wake
	notify(wake)
	s.streams.mu.Unlock()
	s.wg.Go(func() { s.runJobHooks(s.ctx, wake) })
}

func (s *Service) runJobHooks(ctx context.Context, wake <-chan struct{}) {
	var progress <-chan time.Time
	if s.cfg.OnJobEvent != nil {
		ticker := time.NewTicker(progressInterval)
		defer ticker.Stop()
		progress = ticker.C
	}
	// One consumer preserves state/progress order and calls hooks outside the
	// stream lock and the transport's per-device gate.
	for {
		includeProgress := false
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-progress:
			includeProgress = true
		}
		events, counts, reportCounts := s.streams.drainHooks(includeProgress)
		for _, event := range events {
			s.cfg.OnJobEvent(event)
		}
		if reportCounts {
			s.cfg.OnActiveJobs(counts)
		}
	}
}

func (s *streams) drainHooks(includeProgress bool) ([]JobEvent, ActiveJobCounts, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	events := s.stateEvents
	s.stateEvents, s.stateIndex = nil, nil
	if s.stateOverflow {
		events = []JobEvent{{Resync: true}}
		s.stateOverflow = false
	} else if includeProgress {
		for id, b := range s.items {
			if b.status != "" && b.finishedAt.IsZero() && b.lastSeq > b.notified {
				event := b.notification(id)
				event.ProgressOnly = true
				events = append(events, event)
			}
		}
	}
	var counts ActiveJobCounts
	if !s.countsDirty {
		return events, counts, false
	}
	for _, job := range s.activeJobs {
		switch job.status {
		case store.JobPendingApproval:
			counts.PendingApproval++
			if job.human {
				counts.PendingHuman++
			}
		case store.JobQueued:
			counts.Queued++
		case store.JobRunning:
			counts.Running++
		case store.JobOrphaned:
			counts.Orphaned++
		}
	}
	s.countsDirty = false
	return events, counts, true
}
