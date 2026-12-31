package jobs

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

var _ tunnelhub.JobHandler = (*Service)(nil)

const deviceSweepWorkers = 8

func groupByDevice[T any](items []T, deviceID func(T) string) [][]T {
	indexes := make(map[string]int)
	var groups [][]T
	for _, item := range items {
		id := deviceID(item)
		index, ok := indexes[id]
		if !ok {
			index = len(groups)
			indexes[id] = index
			groups = append(groups, nil)
		}
		groups[index] = append(groups[index], item)
	}
	return groups
}

// Each device remains ordered while work on other devices can proceed. Work
// is bounded even if recovery finds more rows than current admission permits.
func processDeviceGroups[T any](ctx context.Context, groups [][]T, process func(context.Context, T) (bool, error)) error {
	if len(groups) == 0 {
		return ctx.Err()
	}
	work := make(chan int)
	errs := make([]error, len(groups)+1)
	var workers sync.WaitGroup
	for range min(deviceSweepWorkers, len(groups)) {
		workers.Go(func() {
			for i := range work {
				var failures []error
				for _, item := range groups[i] {
					if ctx.Err() != nil {
						break
					}
					stop, err := process(ctx, item)
					if err != nil {
						failures = append(failures, err)
					}
					if stop {
						break
					}
				}
				errs[i] = errors.Join(failures...)
			}
		})
	}
enqueue:
	for i := range groups {
		select {
		case work <- i:
		case <-ctx.Done():
			break enqueue
		}
	}
	close(work)
	workers.Wait()
	errs[len(groups)] = ctx.Err()
	return errors.Join(errs...)
}

func (s *Service) run() {
	ticker := time.NewTicker(s.cfg.ScanInterval)
	defer ticker.Stop()
	for work := s.scan; ; {
		if err := work(s.ctx); err != nil && s.ctx.Err() == nil {
			s.cfg.Logger.Error("job scan failed", "event", "job.scan", "status", "error", "error", tunnelhub.SafeErrorSummary(err))
		}
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
			work = s.dispatchQueued
		case <-s.rescan:
			work = s.scan
		case <-ticker.C:
			work = s.scan
		}
	}
}

func (s *Service) cleanup(ctx context.Context) error {
	s.streams.cleanup(time.Now().UTC())
	_, maxRetained := s.retentionPolicy()
	_, err := s.db.CleanupJobs(ctx, maxRetained)
	return err
}

func (s *Service) runCleanup() {
	streamTicker := time.NewTicker(s.cfg.ScanInterval)
	defer streamTicker.Stop()
	cleanupTicker := time.NewTicker(s.cfg.CleanupInterval)
	defer cleanupTicker.Stop()
	cleanup := func() {
		if err := s.cleanup(s.ctx); err != nil && s.ctx.Err() == nil {
			s.cfg.Logger.Error("job cleanup failed", "event", "job.cleanup", "status", "error", "error", tunnelhub.SafeErrorSummary(err))
		}
	}
	cleanup()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-streamTicker.C:
			s.streams.cleanup(time.Now().UTC())
		case <-cleanupTicker.C:
			cleanup()
		}
	}
}

func (s *Service) activeSnapshot(ctx context.Context) ([]store.JobWithPolicy, error) {
	version := s.activeSnapshotVersion()
	rows, err := s.db.ActiveJobsWithPolicies(ctx)
	if err == nil {
		s.refreshActiveJobs(version, rows)
	}
	return rows, err
}

func (s *Service) scan(ctx context.Context) error {
	now := time.Now().UTC()
	rows, err := s.activeSnapshot(ctx)
	if err != nil {
		return err
	}
	queued := make([]store.Job, 0, len(rows))
	for _, item := range rows {
		job := item.Job
		if job.Status == store.JobQueued && job.QueuedExpiresAt != nil && now.Before(*job.QueuedExpiresAt) {
			queued = append(queued, job)
		}
	}
	groups := groupByDevice(rows, func(item store.JobWithPolicy) string { return item.Job.DeviceID })
	scanErr := processDeviceGroups(ctx, groups, func(ctx context.Context, item store.JobWithPolicy) (bool, error) {
		err := s.scanJob(ctx, item.Job, item.Policy, now)
		return false, s.jobError("job scan item failed", "job.scan", item.Job, err)
	})
	return errors.Join(scanErr, s.dispatchWithClaims(ctx, queued))
}

func (s *Service) jobError(message, event string, job store.Job, err error) error {
	if err == nil {
		return nil
	}
	s.cfg.Logger.Error(message, "event", event, "status", "error", "job_id", job.ID,
		"device_id", job.DeviceID, "error", tunnelhub.SafeErrorSummary(err))
	return fmt.Errorf("job %s device %s: %w", job.ID, job.DeviceID, err)
}

func (s *Service) scanJob(ctx context.Context, job store.Job, policy device.PolicyDecision, now time.Time) error {
	if err := s.checkPolicySnapshot(ctx, job, policy); err != nil {
		return err
	}
	if s.pendingClaim(job) {
		return nil
	}
	switch job.Status {
	case store.JobPendingApproval:
		if job.ApprovalExpiresAt == nil {
			// Both the insert reply and its confirmation can be lost. Allow time
			// for the 15 s request budget and storage writes. Never retry a model.
			if now.Sub(job.CreatedAt) < 30*time.Second {
				return nil
			}
			return s.withJobDevice(ctx, job.DeviceID, func(ctx context.Context, _ device.Info, _ string, _ bool) error {
				s.streams.mu.Lock()
				b := s.streams.items[job.ID]
				active := b != nil && b.cancelReview != nil
				s.streams.mu.Unlock()
				if active {
					return nil
				}
				return s.terminalCAS(ctx, job, store.JobFailed, device.StatusInternalError)
			})
		}
		if !now.Before(*job.ApprovalExpiresAt) {
			_, err := s.applyApproval(ctx, job, store.JobApproval{Source: device.ApprovalTimeout})
			return err
		}
	case store.JobQueued:
		if job.QueuedExpiresAt != nil && !now.Before(*job.QueuedExpiresAt) {
			return s.terminalCAS(ctx, job, store.JobFailed, device.StatusDispatchTimeout)
		}
	case store.JobRunning:
		if job.StartedAt != nil && now.After(job.StartedAt.Add(time.Duration(job.TimeoutSeconds)*time.Second+30*time.Second)) {
			return s.expireRunning(ctx, job, device.StatusExecutionTimeout)
		}
		if s.transport != nil && !s.transport.IsOnline(job.DeviceID) {
			return s.transport.WithJobDevice(ctx, job.DeviceID, func(ctx context.Context, _ device.Info, _ string, online bool) error {
				if online || s.pendingClaim(job) {
					return nil
				}
				return s.markOrphaned(ctx, job)
			})
		}
	case store.JobOrphaned:
		if job.OrphanedAt != nil && now.After(job.OrphanedAt.Add(s.cfg.OrphanGrace)) {
			return s.expireRunning(ctx, job, device.StatusAgentDisconnected)
		}
	}
	return nil
}

func (s *Service) dispatchQueued(ctx context.Context) error {
	return s.dispatchWithClaims(ctx, nil)
}

func (s *Service) dispatchWithClaims(ctx context.Context, queued []store.Job) error {
	claims := s.pendingSnapshot()
	if len(claims) == 0 {
		return s.dispatchAvailableJobs(ctx, queued, nil)
	}
	blocked := make(map[string]bool, len(claims))
	for _, claim := range claims {
		blocked[claim.deviceID] = true
	}
	recoveryCtx, cancelRecovery := context.WithTimeout(ctx, proto.WriteTimeout)
	defer cancelRecovery()
	var recoveryErr error
	var recovery sync.WaitGroup
	recovery.Go(func() { recoveryErr = s.retryClaims(recoveryCtx, claims) })
	dispatchErr := s.dispatchAvailableJobs(ctx, queued, blocked)
	recovery.Wait()
	return errors.Join(recoveryErr, dispatchErr)
}

func (s *Service) dispatchAvailableJobs(ctx context.Context, queued []store.Job, blocked map[string]bool) error {
	// Wakeups only read queued rows. A scheduled scan already has this subset.
	if queued == nil {
		var err error
		queued, err = s.db.ActiveJobs(ctx, store.JobFilter{Status: store.JobQueued})
		if err != nil {
			return err
		}
	}
	groups := groupByDevice(queued, func(job store.Job) string { return job.DeviceID })
	return processDeviceGroups(ctx, groups,
		func(deviceCtx context.Context, job store.Job) (bool, error) {
			if blocked[job.DeviceID] || s.pendingDevice(job.DeviceID) {
				return true, nil
			}
			stop, err := s.dispatch(deviceCtx, job)
			return stop, s.jobError("job dispatch failed", "job.dispatch", job, err)
		})
}

// Batch reads cover healthy jobs. Recheck denials in the terminal transaction
// so a restoration can still preserve a job while the sweep waits for its gate.
func (s *Service) checkPolicySnapshot(ctx context.Context, job store.Job, state device.PolicyDecision) error {
	if job.PermittedBy(state) {
		return nil
	}
	_, err := s.cancelSnapshot(ctx, job, s.terminateUnauthorizedJob)
	return err
}

// dispatch reports whether later jobs for the same device should wait for a
// future wakeup (the device is offline or all of its slots are occupied).
func (s *Service) dispatch(ctx context.Context, job store.Job) (bool, error) {
	if s.transport == nil {
		return true, nil
	}
	var started store.Job
	var uncertainClaim bool
	var retryUnsent bool
	target := jobTarget(job)
	target.ApprovalFingerprint = job.ApprovalScope.Fingerprint()
	target.ApprovalSource = job.ApprovalSource
	err := s.transport.StartJob(ctx, target, job.ToolName, s.cfg.MaxJobsPerDevice,
		func(ctx context.Context) (tunnelhub.JobStart, error) {
			var err error
			started, uncertainClaim, err = s.claimJob(ctx, job)
			if err != nil {
				return tunnelhub.JobStart{}, err
			}
			return tunnelhub.JobStart{ID: started.ID, Name: started.ToolName, Args: started.ArgsJSON, TimeoutSeconds: started.TimeoutSeconds,
				Trace: proto.CallTrace{RequestID: started.RequestID, GrantID: started.GrantID}, ApprovalSource: started.ApprovalSource}, nil
		}, func(ctx context.Context, failure tunnelhub.JobStartFailure) error {
			if failure == tunnelhub.JobStartDeliveryUnknown {
				return s.markOrphaned(ctx, started)
			}
			retryUnsent = failure == tunnelhub.JobStartRetryUnsent
			return s.compensateUnsent(ctx, started, failure)
		})
	if err == nil {
		s.publishJob(started)
		return false, nil
	}
	if errors.Is(err, tunnelhub.ErrJobCompensation) || uncertainClaim {
		return true, err
	}
	if retryUnsent {
		if errors.Is(err, tunnelhub.ErrJobSendFailed) || errors.Is(err, tunnelhub.ErrJobBusy) {
			return true, nil
		}
		return true, err
	}
	if errors.Is(err, tunnelhub.ErrJobApprovalChanged) ||
		errors.Is(err, tunnelhub.ErrJobCredentialChanged) && target.ApprovalFingerprint != "" && started.ID == "" {
		if started.ID != "" {
			return false, nil
		}
		return false, s.terminalCAS(ctx, job, store.JobDenied, device.ApprovalContextChanged)
	}
	if errors.Is(err, tunnelhub.ErrJobCredentialChanged) || errors.Is(err, tunnelhub.ErrJobToolDenied) {
		if started.ID != "" {
			return false, nil
		}
		return false, s.terminalCAS(ctx, job, store.JobDenied, device.StatusPolicyChanged)
	}
	if errors.Is(err, tunnelhub.ErrJobOffline) || errors.Is(err, tunnelhub.ErrJobBusy) || errors.Is(err, store.ErrCapacity) {
		return true, nil
	}
	if started.Status.Terminal() || errors.Is(err, tunnelhub.ErrJobSendFailed) || errors.Is(err, store.ErrConflict) {
		return false, nil
	}
	return false, err
}

func (s *Service) compensateUnsent(ctx context.Context, job store.Job, failure tunnelhub.JobStartFailure) error {
	// No start was queued, so no progress for this attempt is valid.
	s.streams.deactivate(job.ID, job.DeviceID)
	finish := func(status store.JobStatus, code string) error {
		_, _, err := s.terminate(ctx, job, store.JobTermination{Status: status, ErrorCode: code, Unsent: true})
		return err
	}
	var err error
	switch failure {
	case tunnelhub.JobStartRetryUnsent:
		err = s.requeueClaim(ctx, claimFor(job))
	case tunnelhub.JobStartDeniedUnsent:
		err = finish(store.JobDenied, device.StatusPolicyChanged)
	case tunnelhub.JobStartApprovalChangedUnsent:
		err = finish(store.JobDenied, device.ApprovalContextChanged)
	case tunnelhub.JobStartInvalidUnsent:
		err = finish(store.JobFailed, device.StatusDispatchInvalid)
	default:
		return errors.New("invalid job dispatch failure classification")
	}
	if err == nil {
		return nil
	}
	// A failed write may have committed. Only fail the original running
	// revision, never a successful requeue or a terminal outcome.
	return errors.Join(err, finish(store.JobFailed, device.StatusDispatchFailed))
}

func (s *Service) terminalCAS(ctx context.Context, job store.Job, status store.JobStatus, code string) error {
	_, _, err := s.terminate(ctx, job, store.JobTermination{Status: status, ErrorCode: code})
	return err
}

func (s *Service) terminate(ctx context.Context, job store.Job, change store.JobTermination) (store.Job, bool, error) {
	change.OwnerUserID, change.GrantID, change.ExpectedRevision = job.OwnerUserID, job.GrantID, job.Revision
	finished, changed, err := s.db.TerminateJob(ctx, job.ID, change)
	if err != nil {
		confirmed, ok := s.recoverTermination(ctx, job, finished, change)
		if !ok {
			return store.Job{}, false, err
		}
		finished, changed = confirmed, true
	}
	if changed {
		s.finished(ctx, finished, false)
	}
	return finished, changed, nil
}

func (s *Service) terminateUnauthorizedJob(ctx context.Context, job store.Job) (store.Job, bool, error) {
	outcome, changed, err := s.db.TerminateUnauthorizedJob(ctx, job.ID, job.OwnerUserID, job.GrantID, job.Revision)
	if err == nil && changed {
		s.finished(ctx, outcome, false)
	}
	return outcome, changed, err
}

func executing(status store.JobStatus) bool {
	return status == store.JobRunning || status == store.JobOrphaned
}

func (s *Service) markOrphaned(ctx context.Context, job store.Job) error {
	changed, err := s.db.MarkJobOrphaned(ctx, job.ID, job.Revision)
	if err == nil && changed {
		s.streams.deactivate(job.ID, job.DeviceID)
		s.streams.markGap(job.ID, job.DeviceID)
		job.Status = store.JobOrphaned
		job.Revision++
		s.publishJob(job)
	}
	return err
}

func (s *Service) finished(ctx context.Context, job store.Job, truncated bool) {
	s.streams.finish(job.ID)
	s.publishJob(job)
	s.signal()
	if job.FinishedAt == nil {
		s.cfg.Logger.ErrorContext(ctx, "job completion timestamp missing", "job_id", job.ID, "device_id", job.DeviceID)
		return
	}
	result := telemetry.ClassifyJob(string(job.Status), job.ErrorCode)
	logCtx := ctx
	if job.StartedAt != nil && !job.FinishedAt.Before(*job.StartedAt) {
		spanCtx, span := telemetry.Start(ctx, "job.execute", telemetry.WithNewRoot(), telemetry.WithLink(job.TraceParent), telemetry.WithStartTime(*job.StartedAt))
		logCtx = spanCtx
		span.Set(telemetry.Attributes{JobID: job.ID, DeviceID: job.DeviceID, ToolName: job.ToolName, GrantID: job.GrantID,
			RequestID: job.RequestID, ApprovalSource: string(job.ApprovalSource), Outcome: telemetry.Outcome(job.Status),
			ArgsBytes: job.ArgsBytes, ResultBytes: job.ResultBytes, ExitCode: job.ExitCode, AgentExecMS: job.ExecMS,
			AgentProcessMS: job.ProcessMS, Result: result})
		defer span.End(telemetry.WithEndTime(*job.FinishedAt))
	}
	fields := []any{"event", "audit", "audit_type", "mcp.job", "job_id", job.ID, "device_id", job.DeviceID,
		"tool_name", job.ToolName, "user_id", job.OwnerUserID, "owner_user_id", job.OwnerUserID, "auth_type", job.AuthType,
		"request_id", job.RequestID, "grant_id", job.GrantID, "client_id", job.ClientID,
		"outcome", string(job.Status), "error_code", job.ErrorCode, "result_source", result.Source, "result_reason", result.Reason,
		"args_bytes", job.ArgsBytes, "result_bytes", job.ResultBytes,
		"duration_ms", job.FinishedAt.Sub(job.CreatedAt).Milliseconds()}
	if job.ApprovalSource != device.ApprovalNone {
		fields = append(fields, "approval_source", string(job.ApprovalSource))
	}
	if job.ApprovalExpiresAt != nil || job.ApprovalSource == device.ApprovalAuto {
		end := cmp.Or(job.ApprovedAt, job.FinishedAt)
		if !end.Before(job.CreatedAt) {
			fields = append(fields, "approval_wait_ms", end.Sub(job.CreatedAt).Milliseconds())
		}
	}
	if job.QueuedAt != nil {
		end := cmp.Or(job.StartedAt, job.FinishedAt)
		if !end.Before(*job.QueuedAt) {
			fields = append(fields, "queue_wait_ms", end.Sub(*job.QueuedAt).Milliseconds())
		}
	}
	if job.ExecMS != nil {
		fields = append(fields, "agent_exec_ms", *job.ExecMS)
	}
	if job.ProcessMS != nil {
		fields = append(fields, "agent_process_ms", *job.ProcessMS)
	}
	s.cfg.Logger.InfoContext(logCtx, "job finished", fields...)
	if s.cfg.Observer != nil {
		s.cfg.Observer.ObserveJob(JobObservation{JobID: job.ID, DeviceID: job.DeviceID, ToolName: job.ToolName, OwnerUserID: job.OwnerUserID,
			RequestID: job.RequestID, GrantID: job.GrantID, ApprovalSource: job.ApprovalSource, Status: string(job.Status), ErrorCode: job.ErrorCode, Result: result,
			CreatedAt: job.CreatedAt, ApprovalExpiresAt: job.ApprovalExpiresAt, ApprovedAt: job.ApprovedAt, QueuedAt: job.QueuedAt, StartedAt: job.StartedAt, FinishedAt: *job.FinishedAt,
			ExecMS: job.ExecMS, ProcessMS: job.ProcessMS, ArgsBytes: job.ArgsBytes, ResultBytes: job.ResultBytes, Truncated: truncated})
	}
}

func (s *Service) cancelJob(ctx context.Context, id, owner string, actor *store.Actor) (store.Job, error) {
	if owner == "" {
		return store.Job{}, ErrNotFound
	}
	job, err := s.lookupJob(ctx, id, false, owner)
	if err != nil {
		return store.Job{}, err
	}
	return s.cancelSnapshot(ctx, job, func(ctx context.Context, current store.Job) (store.Job, bool, error) {
		return s.terminate(ctx, current, store.JobTermination{Status: store.JobCancelled, ErrorCode: "cancelled", Actor: actor})
	})
}

type commitJobCancellation func(context.Context, store.Job) (store.Job, bool, error)

func (s *Service) commitRevocation(code string) commitJobCancellation {
	return func(ctx context.Context, job store.Job) (store.Job, bool, error) {
		status := store.JobCancelled
		if job.Status == store.JobPendingApproval || job.Status == store.JobQueued && code == device.ApprovalContextChanged {
			status = store.JobDenied
		}
		return s.terminate(ctx, job, store.JobTermination{Status: status, ErrorCode: code})
	}
}

func (s *Service) cancelSnapshot(ctx context.Context, job store.Job, commit commitJobCancellation) (store.Job, error) {
	var current store.Job
	prepare := func(ctx context.Context) (bool, error) {
		updated, send, err := s.cancelUnderGate(ctx, job, commit)
		current = updated
		return send, err
	}
	err := s.cancelExecution(ctx, job, prepare)
	if err != nil && !(current.Status.Terminal() && errors.Is(err, tunnelhub.ErrJobSendFailed)) {
		return store.Job{}, err
	}
	return current, nil
}

func (s *Service) cancelExecution(ctx context.Context, job store.Job, prepare func(context.Context) (bool, error)) error {
	if s.transport != nil {
		return s.transport.CancelJob(ctx, job.DeviceID, job.OwnerUserID, job.ID, prepare)
	}
	_, err := prepare(ctx)
	return err
}

// A newer revision can race cancellation. Retry on a missing snapshot;
// a conditional cancellation can also return a still-permitted row.
func (s *Service) cancelUnderGate(ctx context.Context, job store.Job, commit commitJobCancellation) (store.Job, bool, error) {
	current := job
	for range 8 {
		if err := ctx.Err(); err != nil {
			return store.Job{}, false, err
		}
		if current.Status.Terminal() {
			return current, false, nil
		}
		pending := s.pendingClaim(current)
		outcome, changed, err := commit(ctx, current)
		if err != nil {
			return store.Job{}, false, err
		}
		if changed {
			send := !pending && executing(current.Status)
			return outcome, send, nil
		}
		if outcome.ID != "" {
			return outcome, false, nil
		}
		current, err = s.db.GetJob(ctx, job.ID, false)
		if errors.Is(err, store.ErrNotFound) || err == nil && (current.OwnerUserID != job.OwnerUserID || current.GrantID != job.GrantID || current.DeviceID != job.DeviceID) {
			return store.Job{}, false, ErrNotFound
		}
		if err != nil {
			return store.Job{}, false, err
		}
	}
	return store.Job{}, false, store.ErrConflict
}

func (s *Service) Cancel(ctx context.Context, id string) (store.Job, error) {
	call := device.CallInfoFrom(ctx)
	if !validCallInfo(call) {
		return store.Job{}, ErrUnauthorized
	}
	job, err := s.db.GetMCPJob(ctx, id, false, call)
	if errors.Is(err, store.ErrUnauthorized) {
		return store.Job{}, ErrUnauthorized
	}
	if errors.Is(err, store.ErrNotFound) {
		return store.Job{}, ErrNotFound
	}
	if err != nil {
		return store.Job{}, ErrUnavailable
	}
	cancelled, err := s.cancelSnapshot(ctx, job, func(ctx context.Context, current store.Job) (store.Job, bool, error) {
		return s.terminate(ctx, current, store.JobTermination{Status: store.JobCancelled, ErrorCode: "cancelled", MCPCaller: &call})
	})
	if errors.Is(err, store.ErrUnauthorized) {
		return store.Job{}, ErrUnauthorized
	}
	if errors.Is(err, store.ErrNotFound) {
		return store.Job{}, ErrNotFound
	}
	return cancelled, err
}

func (s *Service) UserCancel(ctx context.Context, userID, id string) (store.Job, error) {
	return s.cancelJob(ctx, id, userID, nil)
}

// UserCancelForActor also checks the active Console session in the job write.
func (s *Service) UserCancelForActor(ctx context.Context, actor store.Actor, id string) (store.Job, error) {
	return s.cancelJob(ctx, id, actor.UserID, &actor)
}

// Invalidate cancels jobs selected by grant or device. Bulk maintenance
// supplies the snapshots captured by its committing mutation.
func (s *Service) Invalidate(ctx context.Context, grantID, deviceID string) error {
	return s.invalidateActive(ctx, store.JobFilter{GrantID: grantID, DeviceID: deviceID})
}

// InvalidateGrantDevices rechecks and terminates active jobs for grantID whose
// target device is no longer retained by keep.
func (s *Service) InvalidateGrantDevices(ctx context.Context, grantID string, keep func(deviceID string) bool) error {
	if grantID == "" {
		return ErrInvalid
	}
	rows, err := s.db.ActiveJobs(ctx, store.JobFilter{GrantID: grantID})
	if err != nil {
		return err
	}
	var errs []error
	for _, job := range rows {
		if keep(job.DeviceID) {
			continue
		}
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if _, err := s.cancelSnapshot(ctx, job, s.terminateUnauthorizedJob); err != nil && !errors.Is(err, ErrNotFound) {
			errs = append(errs, fmt.Errorf("job %s device %s: %w", job.ID, job.DeviceID, err))
		}
	}
	return errors.Join(errs...)
}

// InvalidateUser cancels only this user's active jobs after account or token revocation.
func (s *Service) InvalidateUser(ctx context.Context, userID string) error {
	return s.invalidateActive(ctx, store.JobFilter{OwnerUserID: userID})
}

func (s *Service) invalidateActive(ctx context.Context, filter store.JobFilter) error {
	if filter.GrantID == "" && filter.DeviceID == "" && filter.OwnerUserID == "" {
		return ErrInvalid
	}
	rows, err := s.db.ActiveJobs(ctx, filter)
	if err != nil {
		return err
	}
	return s.InvalidateSnapshots(ctx, rows)
}

// InvalidateSnapshots processes the jobs captured by the committing mutation.
func (s *Service) InvalidateSnapshots(ctx context.Context, rows []store.Job) error {
	var errs []error
	for _, job := range rows {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if _, err := s.cancelSnapshot(ctx, job, s.commitRevocation("revoked")); err != nil && !errors.Is(err, ErrNotFound) {
			errs = append(errs, fmt.Errorf("job %s device %s: %w", job.ID, job.DeviceID, err))
		}
	}
	return errors.Join(errs...)
}

// RecheckPolicies immediately applies changed rules to matching active jobs.
// The database performs the final policy and authorization checks again when a
// job is approved, started, or completes.
func (s *Service) RecheckPolicies(ctx context.Context, scope string, changes map[string]string) error {
	if scope != "*" && !device.ValidDeviceID(scope) {
		return ErrInvalid
	}
	if len(changes) == 0 {
		return nil
	}
	rows, err := s.db.ActiveJobsWithPolicies(ctx)
	if err != nil {
		return err
	}
	matching := make([]store.JobWithPolicy, 0, len(rows))
	for _, item := range rows {
		if _, ok := changes[item.Job.ToolName]; ok && (scope == "*" || item.Job.DeviceID == scope) {
			matching = append(matching, item)
		}
	}
	groups := groupByDevice(matching, func(item store.JobWithPolicy) string { return item.Job.DeviceID })
	return processDeviceGroups(ctx, groups, func(ctx context.Context, item store.JobWithPolicy) (bool, error) {
		return false, s.checkPolicySnapshot(ctx, item.Job, item.Policy)
	})
}

func (s *Service) withJobDevice(ctx context.Context, id string, fn func(context.Context, device.Info, string, bool) error) error {
	if s.transport == nil {
		return fn(ctx, device.Info{}, "", false)
	}
	return s.transport.WithJobDevice(ctx, id, fn)
}

func (s *Service) expireRunning(ctx context.Context, job store.Job, code string) error {
	prepare := func(ctx context.Context) (bool, error) {
		_, changed, err := s.terminate(ctx, job, store.JobTermination{Status: store.JobFailed, ErrorCode: code})
		return changed, err
	}
	err := s.cancelExecution(ctx, job, prepare)
	if errors.Is(err, tunnelhub.ErrJobSendFailed) {
		return nil
	}
	return err
}

func sameHash(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// JobConnected reconciles the inventory under the transport gate.
func (s *Service) JobConnected(ctx context.Context, deviceID, tokenHash string, connID uint64, info device.Info, active, pending []string) (cancel, ack []string, err error) {
	rows, err := s.db.ActiveJobs(ctx, store.JobFilter{DeviceID: deviceID})
	if err != nil {
		return nil, nil, err
	}
	// A known queued job must not be running on the Agent, but neither
	// should a pending result be acknowledged before the row is terminal.
	inFlight := make(map[string]bool, len(rows))
	for _, job := range rows {
		if info.OwnerUserID == "" || job.OwnerUserID != info.OwnerUserID {
			if err := s.terminalCAS(ctx, job, store.JobCancelled, "revoked"); err != nil {
				return nil, nil, err
			}
			continue
		}
		if s.pendingClaim(job) {
			continue
		}
		inFlight[job.ID] = executing(job.Status)
		if !inFlight[job.ID] {
			contractMismatch := false
			if capName, isCap := device.ParseCapabilityTool(job.ToolName); isCap {
				manifest, found := device.FindCapability(info.CapabilityManifests, capName)
				contractMismatch = !found || job.CapabilityContractHash == "" || manifest.ContractHash != job.CapabilityContractHash
			}
			if contractMismatch || (job.ApprovalScope != (device.ApprovalScope{}) &&
				(!sameHash(job.DeviceTokenHash, tokenHash) || job.ApprovalScope != info.ApprovalScope())) {
				if err := s.terminalCAS(ctx, job, store.JobDenied, device.ApprovalContextChanged); err != nil {
					return nil, nil, err
				}
			}
			continue
		}
		target := jobTarget(job)
		target.Info = info
		decision, policyErr := s.db.EvaluateToolCall(ctx, target, job.ToolName, jobCall(job))
		if policyErr != nil {
			return nil, nil, policyErr
		}
		// Each inventory is bounded to 32 entries by the protocol.
		running, retained := slices.Contains(active, job.ID), slices.Contains(pending, job.ID)
		switch {
		case !sameHash(job.DeviceTokenHash, tokenHash) || !job.PermittedBy(decision):
			err = s.terminalCAS(ctx, job, store.JobCancelled, "revoked")
			if running {
				cancel = append(cancel, job.ID)
			}
			if retained {
				ack = append(ack, job.ID)
			}
		case retained:
			// Keep the original orphan deadline across reconnects.
			if job.Status == store.JobRunning {
				err = s.markOrphaned(ctx, job)
			}
		case running:
			s.streams.activate(job.ID, deviceID, job.OwnerUserID, true)
			if job.Status == store.JobOrphaned {
				var changed bool
				changed, err = s.db.ResumeOrphanedJob(ctx, job.ID, job.Revision)
				if err == nil && changed {
					job.Status = store.JobRunning
					job.Revision++
					s.publishJob(job)
				}
			}
		default:
			s.streams.markGap(job.ID, deviceID)
			// Delivery may have happened even when the Agent has no evidence.
			err = s.terminalCAS(ctx, job, store.JobFailed, device.StatusExecutionOutcomeUnknown)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	for _, id := range active {
		if !inFlight[id] {
			cancel = append(cancel, id)
		}
	}
	for _, id := range pending {
		if _, known := inFlight[id]; known {
			continue
		}
		job, lookupErr := s.db.GetJob(ctx, id, false)
		if errors.Is(lookupErr, store.ErrNotFound) {
			// A retained terminal row may have expired; release the Agent's
			// bounded retry buffer after the database confirms its absence.
			ack = append(ack, id)
			continue
		}
		if lookupErr != nil {
			return nil, nil, lookupErr
		}
		if job.DeviceID == deviceID && job.OwnerUserID == info.OwnerUserID && sameHash(job.DeviceTokenHash, tokenHash) && job.Status.Terminal() {
			s.publishJobStatus(job, true)
			ack = append(ack, id)
		}
	}
	s.signal()
	return cancel, ack, nil
}

func (s *Service) JobDisconnected(ctx context.Context, deviceID, ownerUserID string, connID uint64) {
	if ownerUserID == "" {
		return
	}
	rows, err := s.db.ActiveJobs(ctx, store.JobFilter{DeviceID: deviceID, OwnerUserID: ownerUserID, Status: store.JobRunning})
	if err == nil {
		var errs []error
		for _, job := range rows {
			if s.pendingClaim(job) {
				continue
			}
			e := s.markOrphaned(ctx, job)
			if e != nil {
				s.cfg.Logger.Error("job disconnect item failed", "event", "job.disconnect", "status", "error", "job_id", job.ID, "device_id", deviceID, "conn_id", connID, "error", tunnelhub.SafeErrorSummary(e))
				errs = append(errs, fmt.Errorf("job %s: %w", job.ID, e))
			}
		}
		err = errors.Join(errs...)
	}
	if err != nil {
		s.cfg.Logger.Error("job disconnect recovery failed", "event", "job.disconnect", "status", "error", "device_id", deviceID, "conn_id", connID, "error", tunnelhub.SafeErrorSummary(err))
	}
	s.signal()
}

func (s *Service) JobProgress(deviceID, ownerUserID string, connID uint64, id string, progress proto.JobProgress) {
	// The bridge verifies the session before forwarding a progress frame.
	s.streams.append(id, deviceID, ownerUserID, progress.Stream, progress.Chunk, progress.DroppedChunks > 0)
}

func (s *Service) JobResult(ctx context.Context, deviceID, ownerUserID, tokenHash string, connID uint64, id string, result device.Result, stats *proto.ExecStats) bool {
	if ownerUserID == "" || deviceID == "" || id == "" {
		return false
	}
	result, raw := fitJobResult(device.WithDevice(result, deviceID), deviceID)
	if len(raw) == 0 {
		return false
	}
	raw, command, ok := jobResultVariants(result, raw, deviceID)
	if !ok {
		return false
	}
	meta := cmp.Or(result.Meta, &device.ResultMeta{})
	completion := store.JobCompletion{
		OwnerUserID: ownerUserID, DeviceID: deviceID, DeviceTokenHash: tokenHash,
		Status: store.JobSucceeded, ResultJSON: raw, ResultBytes: int64(len(raw)), IsError: result.IsError,
		ExitCode: meta.ExitCode, CommandResult: command, UnsentClaims: s.pendingClaimRevisions(deviceID, id),
	}
	if result.IsError {
		completion.Status, completion.ErrorCode = store.JobFailed, device.StatusToolError
		switch meta.Status {
		case device.StatusBusy, device.StatusTimeout, device.StatusCancelled, device.StatusNonzeroExit,
			device.StatusResultTooLarge, device.StatusResultUnavailable, device.StatusCommandFailed,
			device.StatusFileChanged, device.StatusFileExists, device.StatusFilePublishedUnsynced,
			device.StatusCommandTimeout, device.StatusPanic:
			completion.ErrorCode = meta.Status
		case device.StatusDenied, device.ApprovalContextChanged:
			completion.Status, completion.ErrorCode = store.JobDenied, meta.Status
		}
	}
	if completion.ErrorCode != device.StatusBusy && stats != nil && stats.ExecMs >= 0 && stats.ExecMs <= int64(s.cfg.MaxTimeoutSeconds+30)*1000 {
		completion.ExecMS = new(stats.ExecMs)
		if stats.ProcessMs != nil && *stats.ProcessMs >= 0 && *stats.ProcessMs <= stats.ExecMs {
			completion.ProcessMS = new(*stats.ProcessMs)
		}
	}
	return s.persistJobResult(ctx, id, completion, stats != nil && stats.DroppedProgress > 0, meta.Truncated)
}

func fitJobResult(result device.Result, deviceID string) (device.Result, []byte) {
	return limits.FitJSONResult(result, limits.ToolResultBytes, func(candidate device.Result) ([]byte, error) {
		// The limiter can replace the entire value with a fixed error.
		if candidate.Meta != nil && candidate.Meta.Status == device.StatusResultTooLarge {
			candidate = device.WithDevice(candidate, deviceID)
		}
		return json.Marshal(candidate)
	})
}

// Prepare both bounded payloads before the database transaction. The store
// selects the command variant only after checking the persisted tool name.
func jobResultVariants(result device.Result, raw []byte, deviceID string) ([]byte, *store.JobCommandResult, bool) {
	meta := result.Meta
	if meta == nil {
		return raw, nil, true
	}
	commandStatus := meta.Status == device.StatusNonzeroExit || meta.Status == device.StatusCommandTimeout || meta.Status == device.StatusCommandFailed
	if meta.ExitCode == nil && !commandStatus {
		return raw, nil, true
	}
	var encoded struct {
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &encoded) != nil || len(encoded.Value) == 0 {
		return nil, nil, false
	}
	// Use the already-encoded value so custom output encoders run only once.
	result.Value = encoded.Value
	safeMeta := *meta
	safeMeta.ExitCode = nil
	if commandStatus {
		safeMeta.Status = ""
		if result.IsError {
			safeMeta.Status = device.StatusToolError
		}
	}
	safe := result
	safe.Meta = &safeMeta
	safeRaw, err := json.Marshal(safe)
	if err != nil || len(safeRaw) > limits.ToolResultBytes {
		return nil, nil, false
	}
	command := &store.JobCommandResult{ResultJSON: raw}
	if !result.IsError && meta.ExitCode != nil && *meta.ExitCode != 0 {
		commandMeta := *meta
		commandMeta.Status = device.StatusNonzeroExit
		result.Meta, result.IsError = &commandMeta, true
		bounded, commandRaw := fitJobResult(result, deviceID)
		if len(commandRaw) == 0 || bounded.Meta == nil {
			return nil, nil, false
		}
		command.ResultJSON, command.NonzeroExit = commandRaw, true
		command.ErrorCode, command.ExitCode = bounded.Meta.Status, bounded.Meta.ExitCode
	}
	return safeRaw, command, true
}

func (s *Service) persistJobResult(ctx context.Context, id string, completion store.JobCompletion, droppedProgress, truncated bool) bool {
	job, changed, err := s.db.CompleteJob(ctx, id, completion)
	if errors.Is(err, store.ErrNotFound) {
		// Retention can remove the terminal row before a reconnect.
		return true
	}
	if err != nil {
		reason := "unavailable"
		if errors.Is(err, store.ErrInvalid) {
			reason = "internal_error"
		}
		s.cfg.Logger.ErrorContext(ctx, "job result persistence failed", "event", "job.result.persist", "status", "error",
			"job_id", id, "device_id", completion.DeviceID, "result_source", "hub", "result_reason", reason,
			"error", tunnelhub.SafeErrorSummary(err))
		if s.cfg.OnResultPersistError != nil {
			s.cfg.OnResultPersistError()
		}
		confirmed, ok := s.recoverJobCompletion(ctx, id, completion, job)
		if !ok {
			return false
		}
		job, changed = confirmed, true
	}
	if changed {
		if job.ResultBytes > 0 && droppedProgress {
			s.streams.markGap(id, completion.DeviceID)
		}
		s.finished(ctx, job, job.ResultBytes > 0 && truncated)
	} else if job.Status.Terminal() {
		// A retried result can confirm a prior commit whose outcome was unknown.
		s.publishJobStatus(job, true)
		s.signal()
	}
	return job.Status.Terminal()
}

func (s *Service) JobCredentialsChanged(ctx context.Context, deviceID, connectionOwnerID string) ([]string, error) {
	rows, err := s.db.ActiveJobs(ctx, store.JobFilter{DeviceID: deviceID})
	if err != nil {
		return nil, err
	}
	var cancel []string
	var errs []error
	for _, job := range rows {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		code := "revoked"
		if (job.Status == store.JobPendingApproval || job.Status == store.JobQueued) && job.ApprovalScope != (device.ApprovalScope{}) {
			code = device.ApprovalContextChanged
		}
		_, send, err := s.cancelUnderGate(ctx, job, s.commitRevocation(code))
		if err != nil {
			errs = append(errs, fmt.Errorf("job %s device %s: %w", job.ID, deviceID, err))
			continue
		}
		if send && connectionOwnerID != "" && job.OwnerUserID == connectionOwnerID {
			cancel = append(cancel, job.ID)
		}
	}
	return cancel, errors.Join(errs...)
}
