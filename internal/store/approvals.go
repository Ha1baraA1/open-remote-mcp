package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

// Revision only fences the pending model result. Neither the configuration nor
// the raw response belongs in the approval record.
type ModelReview struct {
	Model         string `json:"model"`
	ModelDecision string `json:"modelDecision"`
	ReasonCode    string `json:"reasonCode"`
	Revision      string `json:"-"`
}

type Approval struct {
	ID                  string    `json:"id"`
	OwnerUserID         string    `json:"-"`
	DeviceID            string    `json:"deviceId"`
	ToolName            string    `json:"toolName"`
	ClientID            string    `json:"clientId"`
	RequestID           string    `json:"requestId"`
	CreatedAt           time.Time `json:"createdAt"`
	HumanTimeoutSeconds int       `json:"humanTimeoutSeconds"`
	OnTimeout           string    `json:"onTimeout"`
	UpstreamName        string    `json:"upstreamName"`
	ModelReview
	HumanStartedAt *time.Time            `json:"humanStartedAt,omitempty"`
	Source         device.ApprovalSource `json:"source"`
	Outcome        string                `json:"outcome"`
	DecidedBy      string                `json:"decidedBy"`
	ResolvedAt     *time.Time            `json:"resolvedAt"`
}

// HumanStartedAt is set only after admission to the human queue.
func (a Approval) ExpiresAt() time.Time {
	return a.HumanStartedAt.Add(time.Duration(a.HumanTimeoutSeconds) * time.Second)
}

// Time limits are frozen at admission. Host-forced approval is always manual.
func (a Approval) Matches(d device.PolicyDecision) bool {
	switch d.Mode {
	case device.ModeAsk:
		return a.OnTimeout == ""
	case device.ModeAuto:
		return a.OnTimeout != "" && d.OnTimeout == a.OnTimeout && !d.AgentLocalAsk
	default:
		return false
	}
}

// ApplyReview runs under the authorization gate, after the network call.
func (a *Approval) ApplyReview(ctx context.Context, tx *sql.Tx, review ModelReview, now time.Time) error {
	if review.ReasonCode == "interrupted" {
		review.Model = a.Model
	}
	if review.Revision != "" {
		current, err := approvalUpstreamRevision(ctx, tx, a.OwnerUserID)
		if err != nil {
			return err
		}
		if review.Revision != current {
			review.ModelDecision, review.ReasonCode = "", "interrupted"
		}
	}
	a.ModelReview = review
	switch a.ModelDecision {
	case "approve":
		a.Source, a.Outcome, a.ResolvedAt = device.ApprovalAuto, "approved", &now
	case "deny":
		a.Source, a.Outcome, a.ResolvedAt = device.ApprovalAuto, "denied", &now
	case "escalate", "":
		if a.ReasonCode == "" {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func (a *Approval) Decide(approve bool, now time.Time) {
	a.Source, a.DecidedBy, a.ResolvedAt = device.ApprovalHuman, a.OwnerUserID, &now
	a.Outcome = "denied"
	if approve {
		a.Outcome = "approved"
	}
}

// EffectiveOnTimeout keeps the original policy snapshot intact for dispatch checks.
func EffectiveOnTimeout(onTimeout, reasonCode string) string {
	if onTimeout == "allow" {
		switch reasonCode {
		case "destructive_action", "injection_suspected", "ambiguous_effect", "input_restricted":
			return "deny"
		}
	}
	return onTimeout
}

func (a *Approval) Expire(now time.Time) error {
	a.Source, a.ResolvedAt = device.ApprovalTimeout, &now
	switch EffectiveOnTimeout(a.OnTimeout, a.ReasonCode) {
	case "allow":
		a.Outcome = "approved"
	case "deny":
		a.Outcome = "denied"
	case "":
		a.Outcome = "expired"
	default:
		return ErrInvalid
	}
	return nil
}

const approvalColumns = `id, owner_user_id, device_id, tool_name, client_id, request_id, created_at,
	human_timeout_seconds, on_timeout, upstream_name, model, model_decision, reason_code, human_started_at,
	source, outcome, decided_by, resolved_at`

func scanApproval(row scanner, extra ...any) (Approval, error) {
	var a Approval
	var created int64
	var started, resolved sql.NullInt64
	dest := []any{&a.ID, &a.OwnerUserID, &a.DeviceID, &a.ToolName, &a.ClientID, &a.RequestID,
		&created, &a.HumanTimeoutSeconds, &a.OnTimeout, &a.UpstreamName, &a.Model, &a.ModelDecision, &a.ReasonCode,
		&started, &a.Source, &a.Outcome, &a.DecidedBy, &resolved}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return Approval{}, err
	}
	a.CreatedAt = time.Unix(0, created).UTC()
	a.HumanStartedAt, a.ResolvedAt = optionalTime(started), optionalTime(resolved)
	return a, nil
}

func approvalTime(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	return new(t.UnixNano())
}

func insertApproval(ctx context.Context, tx *sql.Tx, a *Approval) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO tool_approvals
		(id, owner_user_id, device_id, tool_name, client_id, request_id, created_at,
		human_timeout_seconds, on_timeout, human_started_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		a.ID, a.OwnerUserID, a.DeviceID, a.ToolName, a.ClientID, a.RequestID, a.CreatedAt.UnixNano(),
		a.HumanTimeoutSeconds, a.OnTimeout, approvalTime(a.HumanStartedAt))
	return err
}

func lockPendingApproval(ctx context.Context, tx *sql.Tx, id string) (Approval, error) {
	a, err := scanApproval(tx.QueryRowContext(ctx, `SELECT `+approvalColumns+` FROM tool_approvals
		WHERE id = $1 AND resolved_at IS NULL FOR UPDATE`, id))
	return a, onNoRows(err, ErrConflict)
}

// The caller holds the pending row lock. Identity and the original rule never change.
func saveApproval(ctx context.Context, tx *sql.Tx, a *Approval) error {
	count, err := rowsAffected(tx.ExecContext(ctx, `UPDATE tool_approvals SET
		model = $2, model_decision = $3, reason_code = $4, human_started_at = $5,
		source = $6, outcome = $7, decided_by = $8, resolved_at = $9
		WHERE id = $1 AND resolved_at IS NULL`, a.ID, a.Model, a.ModelDecision, a.ReasonCode,
		approvalTime(a.HumanStartedAt), a.Source, a.Outcome, a.DecidedBy, approvalTime(a.ResolvedAt)))
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrConflict
	}
	return nil
}

// InitializeApprovals runs once with the Hub lease, before recovery and admission.
// A synchronous call cannot resume on a new Hub process.
func (s *Store) InitializeApprovals(ctx context.Context, deploymentTTL int, retention time.Duration) error {
	s.approvalTTLSeconds = deploymentTTL
	if retention > 0 {
		s.activeRetentionNS.Store(int64(retention))
	}
	_, err := s.db.ExecContext(ctx, `UPDATE tool_approvals SET outcome='invalidated', resolved_at=$1
		WHERE resolved_at IS NULL AND NOT starts_with(id, 'job_')`, time.Now().UnixNano())
	return err
}

func (s *Store) CreateSyncApproval(ctx context.Context, a Approval) error {
	return s.update(ctx, authzShared, func(tx *sql.Tx, _ time.Time) error {
		return insertApproval(ctx, tx, &a)
	})
}

// ModelRequest binds a review to a local operation. Only the selected input
// fields can cross the adapter boundary.
type ModelRequest struct {
	ID     string
	Tool   string
	Args   json.RawMessage
	Target device.ResolvedTarget
	Call   device.CallInfo
}

// RecordModelRequest checks authorization and reserves the only outbound
// attempt before releasing the locks. An interrupted request retains its model.
func (s *Store) RecordModelRequest(ctx context.Context, r ModelRequest, revision string) (bool, error) {
	var reserved bool
	err := s.update(ctx, authzShared, func(tx *sql.Tx, _ time.Time) error {
		if ValidJobID(r.ID) {
			job, same, err := lockJobRequest(ctx, tx, r.ID)
			if err != nil {
				return onNoRows(err, nil)
			}
			if !same || job.Status != JobPendingApproval || job.ApprovalExpiresAt != nil ||
				job.GrantID != r.Call.GrantID || job.DeviceTokenHash != r.Target.TokenHash ||
				job.ApprovalScope.Platform != r.Target.Info.Platform || job.requestSHA256 != approvalRequestHash(r.Tool, r.Args) {
				return nil
			}
		} else {
			scope, caps, err := lockDeviceApprovalScope(ctx, tx, r.Target.DeviceID)
			if err != nil || scope != r.Target.Info.ApprovalScope() {
				return err
			}
			if device.IsCapabilityTool(r.Tool) && device.VerifyCapabilityExecution(caps, r.Tool, r.Args, false, "") != nil {
				return nil
			}
		}
		d, err := s.evaluateToolCall(ctx, tx, r.Target, r.Tool, r.Call, time.Now())
		if err != nil || !d.AutoReviewEligible(r.Tool) {
			return err
		}
		n, err := rowsAffected(tx.ExecContext(ctx, `UPDATE tool_approvals a SET model = u.model, upstream_name = u.name
			FROM approval_upstream u WHERE u.owner_user_id = a.owner_user_id AND u.active AND u.revision = $1
			AND a.id = $2 AND a.tool_name = $3 AND a.on_timeout = $4
			AND a.device_id = $5 AND a.owner_user_id = $6 AND a.client_id = $7 AND a.request_id = $8
			AND a.model = '' AND a.reason_code = '' AND a.human_started_at IS NULL AND a.resolved_at IS NULL`,
			revision, r.ID, r.Tool, d.OnTimeout, r.Target.DeviceID, r.Call.OwnerUserID, r.Call.ClientID, r.Call.RequestID))
		reserved = n == 1
		return err
	})
	return reserved, err
}

// UpdateSyncApproval commits a model result, queue admission or the one decision
// serialized by HumanQueue. Recheck authorization after waiting for the locks.
func (s *Store) UpdateSyncApproval(ctx context.Context, next Approval, target device.ResolvedTarget, call device.CallInfo) (Approval, error) {
	var a Approval
	err := s.update(ctx, authzShared, func(tx *sql.Tx, _ time.Time) error {
		var err error
		a, err = lockPendingApproval(ctx, tx, next.ID)
		if err != nil {
			return err
		}
		if ValidJobID(a.ID) || a.OwnerUserID != call.OwnerUserID || a.RequestID != call.RequestID ||
			a.DeviceID != target.DeviceID || a.ToolName != next.ToolName || a.ClientID != call.ClientID {
			return ErrConflict
		}
		now := time.Now().UTC()
		switch next.Outcome {
		case "cancelled", "invalidated", "failed":
			a.Outcome, a.ResolvedAt = next.Outcome, &now
			return saveApproval(ctx, tx, &a)
		}
		decision, err := s.evaluateToolCall(ctx, tx, target, a.ToolName, call, now)
		if err != nil {
			return err
		}
		switch {
		case !a.Matches(decision):
			a.Outcome, a.ResolvedAt = "invalidated", &now
		case next.HumanStartedAt == nil:
			if a.OnTimeout == "" || a.HumanStartedAt != nil || a.ReasonCode != "" {
				return ErrConflict
			}
			if err := a.ApplyReview(ctx, tx, next.ModelReview, now); err != nil {
				return err
			}
		case a.HumanStartedAt == nil:
			if next.ResolvedAt != nil || (a.OnTimeout != "" && a.ReasonCode == "") {
				return ErrConflict
			}
			a.HumanStartedAt = next.HumanStartedAt
		case next.ResolvedAt == nil:
			return ErrConflict
		case !next.ResolvedAt.Before(a.ExpiresAt()):
			if err := a.Expire(*next.ResolvedAt); err != nil {
				return err
			}
		case next.Source == device.ApprovalHuman && (next.Outcome == "approved" || next.Outcome == "denied"):
			a.Decide(next.Outcome == "approved", *next.ResolvedAt)
		default:
			return ErrConflict
		}
		return saveApproval(ctx, tx, &a)
	})
	return a, err
}

type ApprovalHistoryFilter struct {
	Limit  int
	Cursor string
	ID     string
	Query  string
}

type ApprovalHistoryEntry struct {
	Approval
	Mode            ExecutionMode `json:"mode"`
	ExecutionID     string        `json:"executionId"`
	ExecutionStatus JobStatus     `json:"executionStatus"`
}

// ApprovalHistory returns only final decisions for the authenticated owner.
func (s *Store) ApprovalHistory(ctx context.Context, owner string, f ApprovalHistoryFilter) ([]ApprovalHistoryEntry, string, error) {
	if owner == "" || f.Limit < 1 || f.Limit > 100 ||
		len(f.ID) > 128 || !utf8.ValidString(f.ID) || strings.ContainsRune(f.ID, 0) ||
		!utf8.ValidString(f.Query) || strings.ContainsRune(f.Query, 0) || utf8.RuneCountInString(f.Query) > 128 ||
		f.ID != "" && (f.Cursor != "" || f.Query != "") {
		return nil, "", ErrInvalid
	}
	query := `SELECT ` + approvalColumns + ` FROM tool_approvals
		WHERE owner_user_id = $1 AND resolved_at > $2`
	now := time.Now()
	args := []any{owner, now.Add(-s.RetentionTTL()).UnixNano(), f.Limit + 1, now.UnixNano()}
	if f.Cursor != "" {
		stamp, id, _ := strings.Cut(f.Cursor, ":")
		resolved, err := strconv.ParseInt(stamp, 10, 64)
		if err != nil || resolved <= 0 || len(id) == 0 || len(id) > 128 || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
			return nil, "", ErrInvalid
		}
		query += ` AND (resolved_at, id) < ($5,$6)`
		args = append(args, resolved, id)
	}
	if f.ID != "" {
		query += " AND id = $5"
		args = append(args, f.ID)
	}
	if f.Query != "" {
		args = append(args, f.Query)
		query += fmt.Sprintf(` AND strpos(lower(concat_ws(' ', device_id, tool_name, upstream_name, model,
			id, request_id, client_id)), lower($%d)) > 0`, len(args))
	}
	// Synchronous history is written after the call returns. Only link already-visible records.
	query = `SELECT a.*, coalesce(j.job_id,c.call_id,''),
			CASE WHEN c.call_id IS NULL THEN coalesce(j.status,'') ELSE ` + syncStatus + ` END
		FROM (` + query + ` ORDER BY resolved_at DESC, id DESC LIMIT $3) a
		LEFT JOIN tool_jobs j ON j.job_id = a.id AND j.owner_user_id = a.owner_user_id
			AND j.device_id = a.device_id AND j.tool_name = a.tool_name AND j.client_id = a.client_id
		LEFT JOIN tool_call_history c ON NOT starts_with(a.id,'job_')
			AND a.request_id <> '' AND c.call_id = 'call_' || a.request_id
			AND c.request_id = a.request_id AND c.owner_user_id = a.owner_user_id
			AND c.device_id = a.device_id AND c.tool_name = a.tool_name AND c.client_id = a.client_id
			AND c.expires_at > $4
		ORDER BY a.resolved_at DESC, a.id DESC`
	items, err := appendRows(ctx, s.db, []ApprovalHistoryEntry{}, func(row scanner) (ApprovalHistoryEntry, error) {
		var entry ApprovalHistoryEntry
		var err error
		entry.Approval, err = scanApproval(row, &entry.ExecutionID, &entry.ExecutionStatus)
		entry.OnTimeout = EffectiveOnTimeout(entry.OnTimeout, entry.ReasonCode)
		entry.Mode = ExecutionSync
		if ValidJobID(entry.ID) {
			entry.Mode = ExecutionAsync
		}
		return entry, err
	}, query, args...)
	if err != nil {
		return nil, "", err
	}
	var next string
	if len(items) > f.Limit {
		items = items[:f.Limit]
		last := items[f.Limit-1]
		next = fmt.Sprintf("%d:%s", last.ResolvedAt.UnixNano(), last.ID)
	}
	return items, next, nil
}
