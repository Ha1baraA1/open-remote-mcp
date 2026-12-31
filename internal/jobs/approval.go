package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// Only the confirmed creator owns the request. Its arguments and cancellation
// belong to the job after Submit returns, independently of the submitting RPC.
func (s *Service) startReview(job store.Job, args json.RawMessage) {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if !s.started || s.closing {
		return // Recovery will send this job to human review.
	}
	s.streams.mu.Lock()
	b := s.streams.items[job.ID]
	if b == nil || b.revision != job.Revision || !b.finishedAt.IsZero() {
		s.streams.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	b.cancelReview = cancel
	s.streams.mu.Unlock()
	args = bytes.Clone(args)
	s.wg.Go(func() {
		defer func() {
			cancel()
			s.streams.mu.Lock()
			b.cancelReview = nil
			s.streams.mu.Unlock()
		}()
		review, err := s.reviewJob(ctx, job, args)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			err = s.failApproval(ctx, job, err)
		} else {
			_, err = s.applyApproval(ctx, job, store.JobApproval{Source: device.ApprovalAuto, Review: &review})
		}
		if err != nil && s.ctx.Err() == nil {
			s.jobError("job approval failed", "job.approval", job, err)
		}
	})
}

func (s *Service) reviewJob(ctx context.Context, job store.Job, args json.RawMessage) (store.ModelReview, error) {
	// Recheck live host restrictions before disclosure. No connection gate or
	// database transaction is held during the upstream request.
	target := jobTarget(job)
	target.Info.Platform = job.ApprovalScope.Platform
	var changed bool
	err := s.withJobDevice(ctx, job.DeviceID, func(_ context.Context, info device.Info, hash string, online bool) error {
		if !online {
			return nil
		}
		changed = info.OwnerUserID != job.OwnerUserID || !sameHash(hash, job.DeviceTokenHash) || info.ApprovalScope() != job.ApprovalScope
		target.Info = info
		return nil
	})
	if err != nil {
		return store.ModelReview{}, err
	}
	if changed {
		return store.ModelReview{ReasonCode: "interrupted"}, nil
	}
	if s.cfg.Review == nil {
		return store.ModelReview{}, ErrUnavailable
	}
	return s.cfg.Review(ctx, store.ModelRequest{ID: job.ID, Tool: job.ToolName, Args: args, Target: target, Call: jobCall(job)})
}

// A failed decision write must not leave an unattended timeout-allow request.
// A lost commit reply is safe: the original revision can no longer match.
func (s *Service) failApproval(ctx context.Context, job store.Job, cause error) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), proto.WriteTimeout)
	defer cancel()
	return errors.Join(cause, s.terminalCAS(cleanup, job, store.JobFailed, "internal_error"))
}

// Serialize the live connection check with the decision. The store locks the
// job and checks its stage, revision, current authorization and expiry together.
func (s *Service) applyApproval(ctx context.Context, before store.Job, input store.JobApproval) (store.Job, error) {
	startedAt := time.Now()
	input.OwnerUserID, input.GrantID = before.OwnerUserID, before.GrantID
	input.ExpectedRevision, input.QueueTTL = before.Revision, s.cfg.QueuedTimeout
	var job store.Job
	var changed bool
	err := s.withJobDevice(ctx, before.DeviceID, func(ctx context.Context, info device.Info, hash string, online bool) error {
		if online {
			input.Target = &device.ResolvedTarget{DeviceID: info.ID, OwnerUserID: info.OwnerUserID, TokenHash: hash, Info: info}
		}
		var err error
		job, changed, err = s.db.ResolveJobApproval(ctx, before.ID, input)
		if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDenied) || errors.Is(err, store.ErrUnauthorized) ||
			input.Actor != nil && (errors.Is(err, store.ErrInvalid) || errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrReauthRequired)) {
			return err
		}
		return s.failApproval(ctx, before, err)
	})
	if err != nil || !changed {
		return store.Job{}, err
	}
	if job.Status == store.JobPendingApproval {
		s.publishJob(job)
		return job, nil
	}
	ctx, span := telemetry.Start(ctx, "approval.resolve", telemetry.WithNewRoot(), telemetry.WithLink(job.TraceParent), telemetry.WithStartTime(startedAt))
	defer span.End()
	outcome := telemetry.Outcome(job.Status)
	if job.Status == store.JobQueued {
		outcome = telemetry.OutcomeApproved
	}
	span.Set(telemetry.Attributes{JobID: job.ID, DeviceID: job.DeviceID, ToolName: job.ToolName,
		GrantID: job.GrantID, RequestID: job.RequestID, Outcome: outcome, ApprovalSource: string(job.ApprovalSource)})
	if job.Status.Terminal() {
		s.finished(ctx, job, false)
	} else {
		s.publishJob(job)
		s.signal()
	}
	return job, nil
}
