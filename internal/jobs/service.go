// Package jobs manages durable asynchronous tool calls and their approvals.
package jobs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

var (
	ErrUnauthorized           = errors.New("job authorization unavailable")
	ErrNotFound               = errors.New("job not found")
	ErrInvalid                = errors.New("invalid job request")
	ErrDenied                 = errors.New("job denied")
	ErrPolicyDenied           = fmt.Errorf("%w by policy", ErrDenied)
	ErrApprovalContextChanged = fmt.Errorf("job approval context changed: %w", ErrDenied)
	ErrPaused                 = fmt.Errorf("job execution paused: %w", ErrDenied)
	ErrUnavailable            = errors.New("job service unavailable")
)

// Transport serializes each device's starts, cancellations and callbacks with
// the connection generation. Callback functions must not re-enter Transport.
type Transport interface {
	IsOnline(deviceID string) bool
	StartJob(context.Context, device.ResolvedTarget, string, int, func(context.Context) (tunnelhub.JobStart, error), func(context.Context, tunnelhub.JobStartFailure) error) error
	CancelJob(context.Context, string, string, string, func(context.Context) (bool, error)) error
	WithJobDevice(context.Context, string, func(context.Context, device.Info, string, bool) error) error
}

var _ Transport = (*tunnelhub.JobBridge)(nil)
var _ toolpolicy.AsyncApprovalStore = (*Service)(nil)

// JobObservation deliberately contains no arguments, output, paths or errors.
type JobObservation struct {
	JobID, DeviceID, ToolName, RequestID, GrantID      string
	OwnerUserID                                        string
	ApprovalSource                                     device.ApprovalSource
	Status, ErrorCode                                  string
	Result                                             telemetry.Result
	CreatedAt, FinishedAt                              time.Time
	ApprovalExpiresAt, ApprovedAt, QueuedAt, StartedAt *time.Time
	ExecMS, ProcessMS                                  *int64
	ArgsBytes, ResultBytes                             int64
	Truncated                                          bool
}

type Observer interface{ ObserveJob(JobObservation) }

type Config struct {
	QueuedTimeout, OrphanGrace, RetentionTTL                               time.Duration
	ScanInterval, CleanupInterval                                          time.Duration
	DefaultTimeoutSeconds, MaxTimeoutSeconds                               int
	MaxArgsBytes, MaxRetainedJobs, MaxJobsPerDevice, MaxPending, MaxActive int
	MaxPendingPerUser, MaxActivePerUser                                    int
	MaxQueuedArgumentBytesPerUser                                          int64
	Logger                                                                 *slog.Logger
	Observer                                                               Observer
	Review                                                                 toolpolicy.ReviewFunc
	ReviewRedactor                                                         *config.Redactor
	RetentionPolicy                                                        func() (time.Duration, int)

	// Job notification hooks run serially on a service goroutine and should return promptly.
	// Job notifications may be coalesced or replaced by a resync on overflow.
	OnJobEvent   func(JobEvent)
	OnActiveJobs func(ActiveJobCounts)

	// Called at each failed result write; it must be safe for concurrent use.
	OnResultPersistError func()
}

type View struct {
	Job              store.Job `json:"job"`
	Events           []Event   `json:"events"`
	EventsTruncated  bool      `json:"events_truncated"`
	LastSeq          int64     `json:"last_seq"`
	StreamGeneration string    `json:"-"`
	LastOutputAt     time.Time `json:"-"`
}

type Page struct {
	Jobs       []View
	NextCursor string
}

// ProgressCursor identifies an offset within a service instance's progress stream.
type ProgressCursor struct {
	Seq        int64
	Generation string
}

// MCPStreamGeneration separates raw chunk cursors from line cursors, which
// can withhold partial output and emit extra events at completion.
func MCPStreamGeneration(generation string, lines bool) string {
	if lines {
		return generation + ".lines"
	}
	return generation
}

type SubmitOptions struct {
	TimeoutSeconds int
	WaitSeconds    int
	IdempotencyKey string
}

type GetOptions struct {
	Cursor        ProgressCursor
	IncludeResult bool
	WaitSeconds   int
}

type Filter struct {
	Status   store.JobStatus
	Statuses []store.JobStatus
	DeviceID string
	Limit    int
	Cursor   string
}

type jobStore interface {
	EvaluateToolCall(context.Context, device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error)
	CreateJob(context.Context, store.Job, store.JobCreateOptions) (store.Job, device.PolicyDecision, error)
	GetJob(context.Context, string, bool) (store.Job, error)
	GetMCPJob(context.Context, string, bool, device.CallInfo) (store.Job, error)
	ListJobs(context.Context, store.JobFilter) (store.JobPage, error)
	InvalidFileWriteJobs(context.Context) ([]store.Job, error)
	ActiveJobs(context.Context, store.JobFilter) ([]store.Job, error)
	ActiveJobsWithPolicies(context.Context) ([]store.JobWithPolicy, error)
	PendingJobCountOwned(context.Context, string) (int, error)
	PendingJobAudit(context.Context) ([]store.Job, error)
	PendingJobPreviewsOwned(context.Context, int, string) ([]store.Job, error)
	StartJob(context.Context, string, string, int) (store.Job, error)
	ResolveJobApproval(context.Context, string, store.JobApproval) (store.Job, bool, error)
	CompleteJob(context.Context, string, store.JobCompletion) (store.Job, bool, error)
	TerminateUnauthorizedJob(context.Context, string, string, string, int64) (store.Job, bool, error)
	TerminateJob(context.Context, string, store.JobTermination) (store.Job, bool, error)
	MarkJobOrphaned(context.Context, string, int64) (bool, error)
	ResumeOrphanedJob(context.Context, string, int64) (bool, error)
	RequeueUnsentJob(context.Context, string, int64, string) (store.Job, bool, error)
	CleanupJobs(context.Context, int) (int64, error)
}

type Service struct {
	streamGeneration string

	db        jobStore
	transport Transport
	cfg       Config
	streams   streams
	wake      chan struct{}
	rescan    chan struct{}
	waitAbort chan struct{}
	waitOnce  sync.Once
	ctx       context.Context
	cancel    context.CancelFunc
	startMu   sync.Mutex
	recovered bool
	started   bool
	closing   bool
	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
	pendingMu sync.Mutex
	pending   map[unsentClaim]struct{}
}

func positiveOr[T ~int | ~int64](value, fallback T) T {
	if value > 0 {
		return value
	}
	return fallback
}

func capped(value, limit int) int {
	return min(positiveOr(value, limit), limit)
}

func NewService(db *store.Store, transport Transport, cfg Config) *Service {
	cfg.QueuedTimeout = positiveOr(cfg.QueuedTimeout, 5*time.Minute)
	cfg.OrphanGrace = positiveOr(cfg.OrphanGrace, 2*time.Minute)
	cfg.RetentionTTL = positiveOr(cfg.RetentionTTL, 7*24*time.Hour)
	cfg.ScanInterval = positiveOr(cfg.ScanInterval, 10*time.Second)
	cfg.CleanupInterval = positiveOr(cfg.CleanupInterval, time.Minute)
	cfg.MaxTimeoutSeconds = capped(cfg.MaxTimeoutSeconds, limits.JobMaxTimeoutSeconds)
	cfg.DefaultTimeoutSeconds = min(positiveOr(cfg.DefaultTimeoutSeconds, 600), cfg.MaxTimeoutSeconds)
	cfg.MaxArgsBytes = capped(cfg.MaxArgsBytes, limits.JobArgumentsBytes)
	cfg.MaxRetainedJobs = positiveOr(cfg.MaxRetainedJobs, 500)
	cfg.MaxJobsPerDevice = capped(cfg.MaxJobsPerDevice, limits.JobSlots)
	cfg.MaxPending = capped(cfg.MaxPending, limits.JobPendingApprovals)
	cfg.MaxActive = capped(cfg.MaxActive, limits.JobActiveCount)
	cfg.MaxPendingPerUser = positiveOr(cfg.MaxPendingPerUser, limits.JobPendingApprovalsPerUser)
	cfg.MaxActivePerUser = positiveOr(cfg.MaxActivePerUser, limits.JobActiveCountPerUser)
	cfg.MaxQueuedArgumentBytesPerUser = positiveOr(cfg.MaxQueuedArgumentBytesPerUser, limits.QueuedArgumentBytesPerUser)
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Service{
		db: db, transport: transport, cfg: cfg, wake: make(chan struct{}, 1),
		rescan:           make(chan struct{}, 1),
		waitAbort:        make(chan struct{}),
		streamGeneration: rand.Text(),
	}
}

func (s *Service) MaxArgsBytes() int      { return s.cfg.MaxArgsBytes }
func (s *Service) MaxTimeoutSeconds() int { return s.cfg.MaxTimeoutSeconds }

func (s *Service) retentionPolicy() (time.Duration, int) {
	if s.cfg.RetentionPolicy != nil {
		ttl, maxRetained := s.cfg.RetentionPolicy()
		return positiveOr(ttl, s.cfg.RetentionTTL), positiveOr(maxRetained, s.cfg.MaxRetainedJobs)
	}
	return s.cfg.RetentionTTL, s.cfg.MaxRetainedJobs
}

// Keep at most one pending wakeup per consumer.
func notify(wake chan<- struct{}) {
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (s *Service) signal() { notify(s.wake) }

// Wake requests a full authorization and policy scan after a mutation whose
// synchronous job invalidation failed.
func (s *Service) Wake() { notify(s.rescan) }

// Recover restores persisted state without starting dispatch.
func (s *Service) Recover(ctx context.Context) error {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	return s.recoverLocked(ctx)
}

func (s *Service) recoverLocked(ctx context.Context) error {
	if s.closing {
		return errors.New("job service is closed")
	}
	if s.recovered {
		return nil
	}
	// Under the Hub lease, close legacy writes before resuming approvals or dispatch.
	invalid, err := s.db.InvalidFileWriteJobs(ctx)
	if err != nil {
		return err
	}
	for _, job := range invalid {
		_, changed, err := s.terminate(ctx, job, store.JobTermination{Status: store.JobFailed, ErrorCode: device.StatusDispatchInvalid})
		if err != nil {
			return err
		}
		if !changed {
			return fmt.Errorf("unconfirmed invalid file write termination for job %s: %w", job.ID, store.ErrConflict)
		}
	}
	rows, err := s.activeSnapshot(ctx)
	if err != nil {
		return err
	}
	for _, item := range rows {
		job := item.Job
		s.streams.restore(job)
		if err := s.checkPolicySnapshot(ctx, job, item.Policy); err != nil {
			return err
		}
		if job.Status == store.JobPendingApproval && job.ApprovalExpiresAt == nil {
			// Recovery cannot tell whether a request reached the upstream. Never replay it.
			_, err := s.applyApproval(ctx, job, store.JobApproval{Source: device.ApprovalAuto,
				Review: &store.ModelReview{ReasonCode: "interrupted"}})
			if err != nil {
				return err
			}
		}
		if job.Status == store.JobRunning {
			if err := s.markOrphaned(ctx, job); err != nil {
				return err
			}
		}
	}
	s.recovered = true
	return nil
}

// Start enables dispatch, completing recovery first when needed.
func (s *Service) Start(ctx context.Context) error {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if err := s.recoverLocked(ctx); err != nil || s.started {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.started = true
	s.wg.Go(s.run)
	s.wg.Go(s.runCleanup)
	s.startJobHooks()
	s.signal()
	return nil
}

func (s *Service) Close() error {
	return s.CloseContext(context.Background())
}

// DrainWaits wakes in-flight MCP long-poll callers so they return the current
// job snapshot promptly during HTTP listener drain without cancelling jobs.
func (s *Service) DrainWaits() {
	s.waitOnce.Do(func() {
		if s.waitAbort != nil {
			close(s.waitAbort)
		}
	})
}

// CloseContext stops scheduling and waits for the dispatcher and cleanup workers.
// Shutdown continues if the caller's context expires.
func (s *Service) CloseContext(ctx context.Context) error {
	s.DrainWaits()
	s.closeOnce.Do(func() {
		s.done = make(chan struct{})
		go func() {
			defer close(s.done)
			s.startMu.Lock()
			s.closing = true
			if s.cancel != nil {
				s.cancel()
			}
			s.startMu.Unlock()
			s.wg.Wait()
		}()
	})
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func validCallInfo(call device.CallInfo) bool {
	return call.GrantID != "" && call.ClientID != "" && call.OwnerUserID != "" && call.TokenEpoch >= 0 &&
		call.UserEpoch >= 1 && (call.AuthType == "oauth" || call.AuthType == "pat")
}

// Persisted jobs can use a new connection generation only with the same owner
// and credentials.
func jobTarget(job store.Job) device.ResolvedTarget {
	return device.ResolvedTarget{DeviceID: job.DeviceID, OwnerUserID: job.OwnerUserID, TokenHash: job.DeviceTokenHash}
}

func jobCall(job store.Job) device.CallInfo {
	return device.CallInfo{RequestID: job.RequestID, GrantID: job.GrantID, ClientID: job.ClientID,
		OwnerUserID: job.OwnerUserID, TokenEpoch: job.TokenEpoch, UserEpoch: job.UserEpoch, AuthType: job.AuthType}
}

func (s *Service) Submit(ctx context.Context, target device.ResolvedTarget, tool string, args json.RawMessage, timeoutSeconds, waitSeconds int) (View, error) {
	return s.SubmitWithOptions(ctx, target, tool, args, SubmitOptions{TimeoutSeconds: timeoutSeconds, WaitSeconds: waitSeconds})
}

func (s *Service) SubmitWithOptions(ctx context.Context, target device.ResolvedTarget, tool string, args json.RawMessage, opts SubmitOptions) (View, error) {
	call := device.CallInfoFrom(ctx)
	if !validCallInfo(call) {
		return View{}, ErrUnauthorized
	}
	timeoutSeconds, waitSeconds := opts.TimeoutSeconds, opts.WaitSeconds
	if !device.ValidDeviceID(target.DeviceID) || target.OwnerUserID != call.OwnerUserID ||
		target.TokenHash == "" ||
		!device.ValidDeviceOperation(tool) || waitSeconds < 0 || waitSeconds > limits.JobMaxWaitSeconds {
		return View{}, ErrInvalid
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	trimmed := bytes.TrimSpace(args)
	if len(args) > s.cfg.MaxArgsBytes || len(trimmed) == 0 || trimmed[0] != '{' {
		return View{}, ErrInvalid
	}
	if timeoutSeconds == 0 {
		timeoutSeconds = s.cfg.DefaultTimeoutSeconds
	}
	if timeoutSeconds < 1 || timeoutSeconds > s.cfg.MaxTimeoutSeconds {
		return View{}, ErrInvalid
	}
	shape, _ := json.Marshal(limits.ArgumentShape(args))
	job := store.Job{DeviceID: target.DeviceID, ToolName: tool, ArgsJSON: args, ArgsShapeJSON: shape, DeviceTokenHash: target.TokenHash,
		GrantID: call.GrantID, ClientID: call.ClientID, OwnerUserID: call.OwnerUserID, TokenEpoch: call.TokenEpoch, UserEpoch: call.UserEpoch,
		AuthType: call.AuthType, RequestID: call.RequestID, TimeoutSeconds: timeoutSeconds, TraceParent: telemetry.TraceParent(ctx)}
	retentionTTL, _ := s.retentionPolicy()
	created, decision, err := s.db.CreateJob(ctx, job, store.JobCreateOptions{QueueTTL: s.cfg.QueuedTimeout,
		IdempotencyKey: opts.IdempotencyKey,
		ReviewRedactor: s.cfg.ReviewRedactor,
		RetentionTTL:   retentionTTL, MaxPending: s.cfg.MaxPending, MaxActive: s.cfg.MaxActive,
		MaxArgsBytes: int64(s.cfg.MaxArgsBytes), MaxQueuedArgumentBytes: limits.QueuedArgumentBytes,
		MaxPendingPerUser: s.cfg.MaxPendingPerUser, MaxActivePerUser: s.cfg.MaxActivePerUser,
		MaxQueuedArgumentBytesPerUser: s.cfg.MaxQueuedArgumentBytesPerUser, TargetInfo: target.Info})
	switch {
	case errors.Is(err, store.ErrPaused):
		return View{}, ErrPaused
	case errors.Is(err, store.ErrDenied):
		switch decision.DenyReason {
		case "revoked":
			return View{}, ErrUnauthorized
		case "policy_deny", "agent_disabled":
			return View{}, ErrPolicyDenied
		case device.ApprovalContextChanged:
			return View{}, ErrApprovalContextChanged
		default:
			return View{}, ErrDenied
		}
	case errors.Is(err, store.ErrInvalid):
		return View{}, ErrInvalid
	case err != nil:
		confirmed, ok := s.recoverCreatedJob(ctx, job, created)
		if !ok {
			return View{}, err
		}
		created = confirmed
	}
	// A terminal row returned directly by CreateJob is a retry. Never recreate
	// an evicted stream or republish an old notification just for this lookup.
	s.publishJobStatus(created, err == nil && created.Status.Terminal())
	if created.ReviewRequired {
		s.startReview(created, args)
	}
	if created.Status == store.JobQueued {
		s.signal()
	}
	if created.Status == store.JobPendingApproval || waitSeconds == 0 {
		return s.view(created, ProgressCursor{}), nil
	}
	done := s.streams.done(created.ID)
	view, err := s.Get(ctx, created.ID, 0, false)
	if err != nil {
		return view, err
	}
	if view.Job.Status.Terminal() {
		return s.Get(ctx, created.ID, 0, true)
	}
	deadline := time.NewTimer(time.Duration(waitSeconds) * time.Second)
	defer deadline.Stop()
	select {
	case <-ctx.Done():
		return view, nil
	case <-s.waitAbort:
	case <-deadline.C:
	case <-done:
	}
	// Recheck authorization and fetch the current result when the wait ends.
	return s.Get(ctx, created.ID, 0, true)
}

func (s *Service) lookupJob(ctx context.Context, id string, includeResult bool, owner string) (store.Job, error) {
	job, err := s.db.GetJob(ctx, id, includeResult)
	if errors.Is(err, store.ErrNotFound) || err == nil && owner != "" && job.OwnerUserID != owner {
		return store.Job{}, ErrNotFound
	}
	if err != nil {
		return store.Job{}, ErrUnavailable
	}
	return job, nil
}

func (s *Service) view(job store.Job, cursor ProgressCursor) View {
	restarted := cursor.Generation != "" && cursor.Generation != s.streamGeneration
	if restarted {
		cursor.Seq = 0
	}
	view := s.streams.read(job.ID, cursor.Seq)
	view.Job = job
	view.StreamGeneration = s.streamGeneration
	view.EventsTruncated = view.EventsTruncated || restarted
	return view
}

func (s *Service) Get(ctx context.Context, id string, since int64, includeResult bool) (View, error) {
	return s.GetWithCursor(ctx, id, ProgressCursor{Seq: since}, includeResult)
}

func (s *Service) GetWithCursor(ctx context.Context, id string, cursor ProgressCursor, includeResult bool) (View, error) {
	return s.GetForMCP(ctx, id, GetOptions{Cursor: cursor, IncludeResult: includeResult}, func(string) bool { return false })
}

const progressCoalesceWindow = 30 * time.Millisecond

// GetForMCP waits for visible progress. Line-based filters need the entire
// retained stream, including the prefix before the caller's cursor.
func (s *Service) GetForMCP(ctx context.Context, id string, opts GetOptions, filterLines func(deviceID string) bool) (View, error) {
	call := device.CallInfoFrom(ctx)
	if !validCallInfo(call) {
		return View{}, ErrUnauthorized
	}
	cursor := opts.Cursor
	if cursor.Seq < 0 || opts.WaitSeconds < 0 || opts.WaitSeconds > limits.JobMaxWaitSeconds {
		return View{}, ErrInvalid
	}
	wait := opts.WaitSeconds > 0
	var job store.Job
	var lines bool
	var generation string
	for {
		var err error
		job, err = s.db.GetMCPJob(ctx, id, opts.IncludeResult, call)
		switch {
		case ctx.Err() != nil:
			return View{}, ctx.Err()
		case errors.Is(err, store.ErrUnauthorized):
			return View{}, ErrUnauthorized
		case errors.Is(err, store.ErrNotFound):
			return View{}, ErrNotFound
		case err != nil:
			return View{}, ErrUnavailable
		}
		lines = filterLines(job.DeviceID)
		generation = MCPStreamGeneration(s.streamGeneration, lines)
		if !wait || job.Status.Terminal() || cursor.Generation != "" && cursor.Generation != generation {
			break
		}
		changed, done, stale := s.streams.watch(job, cursor.Seq, lines)
		if !stale {
			if changed == nil {
				break
			}
			deadline := time.NewTimer(time.Duration(opts.WaitSeconds) * time.Second)
			select {
			case <-ctx.Done():
				deadline.Stop()
				return View{}, ctx.Err()
			case <-s.waitAbort:
			case <-deadline.C:
			case <-changed:
				if job.Status == store.JobRunning && done != nil {
					select {
					case <-done:
					default:
						// Hold briefly on non-terminal progress so an immediately following JobResult commits in one poll.
						coalesce := time.NewTimer(progressCoalesceWindow)
						select {
						case <-ctx.Done():
							coalesce.Stop()
							deadline.Stop()
							return View{}, ctx.Err()
						case <-s.waitAbort:
						case <-done:
						case <-deadline.C:
						case <-coalesce.C:
						}
						coalesce.Stop()
					}
				}
			}
			deadline.Stop()
		}
		// Recheck the grant, device scope and line policy after the wait.
		wait = false
	}
	if lines {
		// The MCP projection checks the cursor after redacting the retained prefix.
		view := s.view(job, ProgressCursor{})
		view.StreamGeneration = generation
		return view, nil
	}
	return s.view(job, cursor), nil
}

// UserGet exposes an owner's job, independently of the grant used to submit it.
func (s *Service) UserGet(ctx context.Context, userID, id string, cursor ProgressCursor, includeResult bool) (View, error) {
	if userID == "" {
		return View{}, ErrNotFound
	}
	job, err := s.lookupJob(ctx, id, includeResult, userID)
	if err != nil {
		return View{}, err
	}
	if cursor.Seq < 0 {
		return View{}, ErrInvalid
	}
	return s.view(job, cursor), nil
}

// AdminGet returns only audit metadata, never output or progress from another account.
func (s *Service) AdminGet(ctx context.Context, id string, since int64, includeResult bool) (View, error) {
	if since < 0 {
		return View{}, ErrInvalid
	}
	job, err := s.lookupJob(ctx, id, false, "")
	return View{Job: job}, err
}

func (s *Service) List(ctx context.Context, filter Filter) (Page, error) {
	call := device.CallInfoFrom(ctx)
	if !validCallInfo(call) {
		return Page{}, ErrUnauthorized
	}
	page, err := s.db.ListJobs(ctx, store.JobFilter{
		MCPCaller: &call, DeviceID: filter.DeviceID, Status: filter.Status,
		Statuses: filter.Statuses, Limit: filter.Limit, Cursor: filter.Cursor,
	})
	if errors.Is(err, store.ErrUnauthorized) {
		return Page{}, ErrUnauthorized
	}
	if errors.Is(err, store.ErrInvalid) {
		return Page{}, ErrInvalid
	}
	if err != nil {
		return Page{}, err
	}
	views := make([]View, len(page.Jobs))
	s.streams.mu.Lock()
	defer s.streams.mu.Unlock()
	for i, job := range page.Jobs {
		views[i].Job = job
		if b := s.streams.items[job.ID]; b != nil {
			views[i].LastOutputAt = b.lastOutput
		}
	}
	return Page{Jobs: views, NextCursor: page.NextCursor}, nil
}

// ListPendingAudit reads only metadata for unexpired approvals.
func (s *Service) ListPendingAudit(ctx context.Context) ([]toolpolicy.ApprovalItem, error) {
	rows, err := s.db.PendingJobAudit(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]toolpolicy.ApprovalItem, 0, len(rows))
	for _, row := range rows {
		result = append(result, approvalItem(row))
	}
	return result, nil
}

// PendingForUser includes bounded arguments only for the owning user.
func (s *Service) PendingForUser(ctx context.Context, userID string) ([]toolpolicy.ApprovalItem, error) {
	if userID == "" {
		return nil, store.ErrNotFound
	}
	rows, err := s.db.PendingJobPreviewsOwned(ctx, limits.MaxReviewPayloadBytes, userID)
	if err != nil {
		return nil, err
	}
	result := make([]toolpolicy.ApprovalItem, 0, len(rows))
	for _, row := range rows {
		item := approvalItem(row)
		item.Args = row.ArgsJSON
		item.ArgsTruncated = row.ArgsTruncated
		result = append(result, item)
	}
	return result, nil
}

func approvalItem(job store.Job) toolpolicy.ApprovalItem {
	return toolpolicy.ApprovalItem{ID: job.ID, Mode: "async", OwnerUserID: job.OwnerUserID, DeviceID: job.DeviceID,
		ToolName: job.ToolName, ClientID: job.ClientID, GrantID: job.GrantID, RequestID: job.RequestID,
		ArgsBytes: job.ArgsBytes, CreatedAt: job.CreatedAt, ExpiresAt: *job.ApprovalExpiresAt, Scope: job.ApprovalScope,
		ReasonCode: job.ReasonCode, OnTimeout: store.EffectiveOnTimeout(job.OnTimeout, job.ReasonCode),
		CredentialBound: job.DeviceTokenHash != ""}
}

func (s *Service) PendingCountForUser(ctx context.Context, userID string) (int, error) {
	if userID == "" {
		return 0, store.ErrNotFound
	}
	return s.db.PendingJobCountOwned(ctx, userID)
}

func (s *Service) ResolveApproval(ctx context.Context, userID, jobID string, approve bool, source device.ApprovalSource) error {
	_, err := s.resolveApproval(ctx, userID, jobID, approve, source, nil)
	return err
}

func (s *Service) ResolveApprovalForActor(ctx context.Context, actor store.Actor, jobID string, approve bool, source device.ApprovalSource) (toolpolicy.ApprovalItem, error) {
	return s.resolveApproval(ctx, actor.UserID, jobID, approve, source, &actor)
}

func (s *Service) resolveApproval(ctx context.Context, userID, jobID string, approve bool, source device.ApprovalSource, actor *store.Actor) (toolpolicy.ApprovalItem, error) {
	if userID == "" || !store.ValidJobID(jobID) || source != device.ApprovalHuman {
		return toolpolicy.ApprovalItem{}, store.ErrNotFound
	}
	job, err := s.db.GetJob(ctx, jobID, false)
	if err != nil {
		return toolpolicy.ApprovalItem{}, err
	}
	if job.OwnerUserID != userID || job.Status != store.JobPendingApproval || job.ApprovalExpiresAt == nil {
		return toolpolicy.ApprovalItem{}, store.ErrNotFound
	}
	resolved, err := s.applyApproval(ctx, job, store.JobApproval{Actor: actor, Approve: approve, Source: source})
	if errors.Is(err, store.ErrDenied) || err == nil && resolved.ApprovalSource != device.ApprovalHuman {
		return toolpolicy.ApprovalItem{}, store.ErrNotFound
	}
	if err != nil {
		return toolpolicy.ApprovalItem{}, err
	}
	return approvalItem(job), nil
}
