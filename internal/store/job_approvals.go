package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

type JobApproval struct {
	OwnerUserID      string
	GrantID          string
	ExpectedRevision int64
	Actor            *Actor                 // Console decisions only.
	Target           *device.ResolvedTarget // Current online device, under the connection gate.
	Source           device.ApprovalSource
	Review           *ModelReview // Model result or a reason to transfer to a human.
	Approve          bool         // Human decision only.
	QueueTTL         time.Duration
}

func jobPolicyErrorCode(decision device.PolicyDecision) string {
	if decision.Source == device.SourceAuthGate || decision.Source == device.SourcePATScope {
		return device.StatusRevoked
	}
	return device.StatusPolicyChanged
}

// The job row is locked first on every transition out of pending_approval.
func abortJobApproval(ctx context.Context, tx *sql.Tx, id, outcome string, now time.Time) error {
	a, err := lockPendingApproval(ctx, tx, id)
	if err != nil {
		return err
	}
	a.Outcome, a.ResolvedAt = outcome, &now
	return saveApproval(ctx, tx, &a)
}

// ResolveJobApproval serializes model completions, human decisions and expiry.
// A late human submission can commit expiry but never supply its decision.
func (s *Store) ResolveJobApproval(ctx context.Context, id string, input JobApproval) (Job, bool, error) {
	if !ValidJobID(id) || input.OwnerUserID == "" || input.GrantID == "" || input.ExpectedRevision < 0 || input.QueueTTL <= 0 ||
		input.Actor != nil && (input.Actor.UserID != input.OwnerUserID || input.Source != device.ApprovalHuman) ||
		(input.Source == device.ApprovalAuto) != (input.Review != nil) {
		return Job{}, false, ErrInvalid
	}
	switch input.Source {
	case device.ApprovalHuman, device.ApprovalAuto, device.ApprovalTimeout:
	default:
		return Job{}, false, ErrInvalid
	}
	var changed Job
	err := s.updateAs(ctx, authzShared, input.Actor, func(tx *sql.Tx, _ time.Time) error {
		job, sameRequest, err := lockJobRequest(ctx, tx, id)
		if err != nil {
			return onNoRows(err, nil)
		}
		if job.OwnerUserID != input.OwnerUserID || job.GrantID != input.GrantID || job.Revision != input.ExpectedRevision ||
			job.Status != JobPendingApproval || (job.ApprovalExpiresAt == nil) != (input.Source == device.ApprovalAuto) {
			return nil
		}
		a, err := lockPendingApproval(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.OwnerUserID != job.OwnerUserID || a.DeviceID != job.DeviceID || a.ToolName != job.ToolName ||
			a.ClientID != job.ClientID || a.RequestID != job.RequestID || a.OnTimeout != job.OnTimeout ||
			(a.HumanStartedAt == nil) != (job.ApprovalExpiresAt == nil) ||
			a.HumanStartedAt != nil && (!a.ExpiresAt().Equal(*job.ApprovalExpiresAt) ||
				a.OnTimeout != "" && a.ReasonCode == "") {
			return ErrConflict
		}
		target := job.callTarget()
		if live := input.Target; live != nil {
			target.Info = live.Info
			sameRequest = sameRequest && live.DeviceID == job.DeviceID && live.OwnerUserID == job.OwnerUserID &&
				subtle.ConstantTimeCompare([]byte(live.TokenHash), []byte(job.DeviceTokenHash)) == 1 &&
				live.Info.ApprovalScope() == job.ApprovalScope
			if capName, isCap := device.ParseCapabilityTool(job.ToolName); isCap {
				manifest, found := device.FindCapability(live.Info.CapabilityManifests, capName)
				sameRequest = sameRequest && found && job.CapabilityContractHash != "" && manifest.ContractHash == job.CapabilityContractHash
			}
		}
		decision, err := s.evaluateToolCall(ctx, tx, target, job.ToolName, job.callInfo(), time.Now())
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		switch {
		case !sameRequest || !job.PermittedBy(decision):
			a.Outcome, a.ResolvedAt = "invalidated", &now
		case input.Source == device.ApprovalAuto:
			if !decision.AutoReviewEligible(job.ToolName) || a.ReasonCode != "" {
				return ErrConflict
			}
			if err := a.ApplyReview(ctx, tx, *input.Review, now); err != nil {
				return err
			}
			if a.ResolvedAt == nil {
				a.HumanStartedAt = &now
			}
		case !now.Before(*job.ApprovalExpiresAt):
			if err := a.Expire(now); err != nil {
				return err
			}
		case input.Source == device.ApprovalHuman:
			a.Decide(input.Approve, now)
		case input.Source == device.ApprovalTimeout:
			return nil // The human deadline has not elapsed.
		default:
			return ErrInvalid
		}
		if err := saveApproval(ctx, tx, &a); err != nil {
			return err
		}
		switch a.Outcome {
		case "":
			changed, err = scanJob(tx.QueryRowContext(ctx, `UPDATE tool_jobs
				SET approval_expires_at = $1, revision = revision + 1 WHERE job_id = $2 RETURNING `+jobSummaryColumns,
				a.ExpiresAt().UnixNano(), id))
		case "approved":
			changed, err = scanJob(tx.QueryRowContext(ctx, `UPDATE tool_jobs
				SET status = 'queued', approved_at = $1, queued_at = $1, queued_expires_at = $2,
				approval_source = $3, approved_by = $4, args_preview_json = NULL, revision = revision + 1
				WHERE job_id = $5 RETURNING `+jobSummaryColumns,
				now.UnixNano(), now.Add(input.QueueTTL).UnixNano(), a.Source, a.DecidedBy, id))
		case "denied", "expired":
			status, code := JobDenied, ""
			if a.Source == device.ApprovalTimeout {
				status, code = JobApprovalTimeout, "approval_timeout"
			}
			changed, err = scanJob(tx.QueryRowContext(ctx, `UPDATE tool_jobs SET `+finishJobWithoutResultFields+`,
				approval_source = $3, approved_by = $4, error_code = $5 WHERE job_id = $6 RETURNING `+jobSummaryColumns,
				now.UnixNano(), status, a.Source, a.DecidedBy, code, id))
		case "invalidated":
			code := jobPolicyErrorCode(decision)
			if !sameRequest {
				code = device.ApprovalContextChanged
			}
			changed, err = finishPolicyJob(ctx, tx, id, now, JobDenied, code)
		default:
			return ErrInvalid
		}
		changed.ReasonCode = a.ReasonCode
		return err
	})
	return jobWriteResult(changed, err)
}
