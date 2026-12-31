package toolpolicy

import (
	"context"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
)

func (r *Router) approve(ctx context.Context, call *routedCall, rule PolicyDecision) (failure *device.Result) {
	a := store.Approval{
		ID: call.id, OwnerUserID: call.identity.OwnerUserID, DeviceID: call.target.DeviceID,
		ToolName: call.request.Name, ClientID: call.identity.ClientID, RequestID: call.identity.RequestID,
		CreatedAt: time.Now().UTC(), HumanTimeoutSeconds: rule.SyncHumanTimeoutSeconds, OnTimeout: rule.OnTimeout,
	}
	if err := r.db.CreateSyncApproval(ctx, a); err != nil {
		if status := cancellationStatus(ctx); status != "" {
			return approvalFailure(status)
		}
		return approvalFailure("unavailable")
	}

	var queued *entry
	var commitErr error
	defer func() {
		if a.ResolvedAt == nil {
			if status := cancellationStatus(ctx); status != "" {
				failure = approvalFailure(status)
			}
			switch failure.Meta.Status {
			case "cancelled":
				a.Outcome = "cancelled"
			case "unavailable", "busy":
				a.Outcome = "failed"
			default:
				a.Outcome = "invalidated"
			}
			// The caller may already have disconnected. Cleanup can only close a pending row.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			a.ResolvedAt = new(time.Now().UTC())
			_, err := r.db.UpdateSyncApproval(cleanup, a, call.target, call.identity)
			if err != nil {
				commitErr = err
				failure = approvalFailure("unavailable")
			}
		}
		if queued != nil {
			if commitErr == nil && a.Source != ApprovalHuman {
				commitErr = store.ErrNotFound
			}
			r.queue.complete(queued, commitErr)
		}
	}()

	// Only the committed row determines whether this request can proceed.
	commit := func(next store.Approval) *device.Result {
		saved, err := r.db.UpdateSyncApproval(ctx, next, call.target, call.identity)
		if err != nil {
			commitErr = err
			return approvalFailure("unavailable")
		}
		a = saved
		if a.Outcome == "invalidated" {
			return approvalFailure("denied")
		}
		return nil
	}

	if rule.Mode == ModeAuto {
		if !rule.AutoReviewEligible(call.request.Name) {
			return approvalFailure("denied")
		}
		if status := r.queue.admitReview(ctx, call); status != "" {
			return approvalFailure(status)
		}
		review, err := r.review(ctx, store.ModelRequest{
			ID: call.id, Tool: call.request.Name, Args: call.request.Args, Target: call.target, Call: call.identity,
		})
		if err != nil {
			return approvalFailure("unavailable")
		}
		if status := cancellationStatus(ctx); status != "" {
			return approvalFailure(status)
		}
		if failure := r.refreshApprovedTarget(ctx, call, rule); failure != nil {
			return failure
		}
		next := a
		next.ModelReview = review
		if failure := commit(next); failure != nil {
			return failure
		}
	}
	if a.ResolvedAt == nil {
		var status string
		queued, status = r.queue.reserve(ctx, call, a)
		if status != "" {
			return approvalFailure(status)
		}
		next := a
		next.HumanStartedAt = &queued.CreatedAt
		if failure := commit(next); failure != nil {
			return failure
		}
		waitCtx, span := telemetry.Start(ctx, "approval.wait")
		result := r.queue.wait(waitCtx, call, queued)
		span.Set(telemetry.Attributes{Outcome: telemetry.Outcome(result.status)})
		span.End()
		if result.at.IsZero() {
			return approvalFailure(result.status)
		}
		if failure := r.refreshApprovedTarget(ctx, call, rule); failure != nil {
			return failure
		}
		next = a
		switch result.status {
		case "approved", "denied":
			next.Decide(result.status == "approved", result.at)
		case "approval_timeout":
			next.Source, next.ResolvedAt = ApprovalTimeout, &result.at
		default:
			return approvalFailure(result.status)
		}
		if failure := commit(next); failure != nil {
			return failure
		}
	}
	call.target.ApprovalSource = a.Source
	if a.Outcome == "approved" {
		return nil
	}
	if a.Source == ApprovalTimeout {
		return new(device.StatusFailureWithApproval(device.StatusApprovalTimeout, "tool approval timed out", string(a.Source)))
	}
	return new(device.StatusFailureWithApproval(device.StatusDenied, "tool approval was denied", string(a.Source)))
}
