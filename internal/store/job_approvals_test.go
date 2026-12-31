package store

import (
	"errors"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func modelJobFixture(t *testing.T, onTimeout string) (*Store, Job) {
	t.Helper()
	db := postgresTestStore(t)
	job := prepareJobTestStore(t, db)
	job.ToolName, job.ArgsJSON = "read_file", []byte(`{"path":"docs/a.md"}`)
	testutil.NoError(t, db.SetToolRules(t.Context(), "*", map[string]ToolRule{
		job.ToolName: {Mode: "auto", OnTimeout: onTimeout, AsyncHumanTimeoutSeconds: new(42)},
	}))
	mustExec(t, db.db, `INSERT INTO approval_upstream (id, owner_user_id, name, active, protocol, base_url, model, timeout_seconds, revision)
		VALUES ('test', $1, 'Gateway', true, 'openai_responses', 'https://example.invalid', 'mock', 3, 'original')`, job.OwnerUserID)
	return db, job
}

func jobReview(job Job, decision, reason string) JobApproval {
	request := approvalForJob(job)
	request.Source = device.ApprovalAuto
	request.Review = &ModelReview{Model: "mock", ModelDecision: decision, ReasonCode: reason, Revision: "original"}
	return request
}

func mustResolveJob(t *testing.T, db *Store, job Job, input JobApproval) Job {
	t.Helper()
	got, changed, err := db.ResolveJobApproval(t.Context(), job.ID, input)
	if err != nil || !changed {
		t.Fatalf("resolve %s: changed=%v err=%v", input.Source, changed, err)
	}
	return got
}

func TestJobModelStageAndTimeoutRace(t *testing.T) {
	ctx := t.Context()
	db, input := modelJobFixture(t, "allow")
	opt := jobOptions()
	opt.IdempotencyKey = "one-review"
	job := mustCreateJob(t, db, input, opt)
	retry := mustCreateJob(t, db, input, opt)
	if !job.ReviewRequired || job.ApprovalExpiresAt != nil || retry.ID != job.ID || retry.ReviewRequired {
		t.Fatal("only a newly inserted job may request a model review, without a human deadline")
	}
	if count, err := db.PendingJobCountOwned(ctx, input.OwnerUserID); err != nil || count != 0 {
		t.Fatalf("model stage counted as human: %d (%v)", count, err)
	}
	if _, changed, err := db.ResolveJobApproval(ctx, job.ID, approvalForJob(job)); err != nil || changed {
		t.Fatalf("premature human decision: changed=%v err=%v", changed, err)
	}
	testutil.NoError(t, db.SetToolRules(ctx, "*", map[string]ToolRule{
		job.ToolName: {Mode: "auto", OnTimeout: "allow", AsyncHumanTimeoutSeconds: new(1)},
	}))
	before := time.Now()
	pending := mustResolveJob(t, db, job, jobReview(job, "escalate", "ambiguous_effect"))
	if pending.ApprovalExpiresAt == nil || pending.ApprovalExpiresAt.Before(before.Add(42*time.Second)) ||
		pending.ApprovalExpiresAt.After(time.Now().Add(42*time.Second)) || pending.Revision != job.Revision+1 {
		t.Fatalf("handoff failed to preserve the original human duration: %v", pending.ApprovalExpiresAt)
	}
	previews, err := db.PendingJobPreviewsOwned(ctx, 1024, input.OwnerUserID)
	if err != nil || len(previews) != 1 || previews[0].ReasonCode != "ambiguous_effect" || previews[0].OnTimeout != "allow" {
		t.Fatalf("pending approval details: %v (%v)", previews, err)
	}
	if _, changed, err := db.ResolveJobApproval(ctx, job.ID, jobReview(pending, "approve", "within_policy")); err != nil || changed {
		t.Fatalf("late model decision: changed=%v err=%v", changed, err)
	}
	timeout := approvalForJob(pending)
	timeout.Source = device.ApprovalTimeout
	if _, changed, err := db.ResolveJobApproval(ctx, job.ID, timeout); err != nil || changed {
		t.Fatalf("early expiry: changed=%v err=%v", changed, err)
	}

	setJobApprovalDeadline(t, db.db, job.ID, time.Now())
	results := make(chan bool, 2)
	for _, action := range []JobApproval{approvalForJob(pending), timeout} {
		go func() {
			got, changed, err := db.ResolveJobApproval(ctx, job.ID, action)
			if err != nil || changed && (got.Status != JobApprovalTimeout || got.ErrorCode != "approval_timeout" ||
				got.ApprovalSource != device.ApprovalTimeout || got.ApprovedBy != "") {
				t.Errorf("expiry race: status=%s source=%s err=%v", got.Status, got.ApprovalSource, err)
			}
			results <- changed
		}()
	}
	if <-results == <-results {
		t.Fatal("expected exactly one expiry write")
	}
	history, _, err := db.ApprovalHistory(ctx, input.OwnerUserID, ApprovalHistoryFilter{Limit: 10})
	if err != nil || len(history) != 1 || history[0].ModelDecision != "escalate" || history[0].Outcome != "denied" || history[0].OnTimeout != "deny" ||
		history[0].Source != device.ApprovalTimeout || history[0].DecidedBy != "" || history[0].HumanTimeoutSeconds != 42 {
		t.Fatalf("expiry history: %+v (%v)", history, err)
	}
	if _, err := db.StartJob(ctx, job.ID, job.DeviceID, 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("timed-out job was dispatchable: %v", err)
	}
}

func TestJobReviewOutcomesAndUpstreamChange(t *testing.T) {
	ctx := t.Context()
	db, input := modelJobFixture(t, "deny")
	denied := mustCreateJob(t, db, input, jobOptions())
	got := mustResolveJob(t, db, denied, jobReview(denied, "deny", "outside_scope"))
	if got.Status != JobDenied || got.ApprovalExpiresAt != nil || got.ApprovalSource != device.ApprovalAuto {
		t.Fatalf("model denial: status=%s source=%s", got.Status, got.ApprovalSource)
	}
	job := mustCreateJob(t, db, input, jobOptions())
	mustExec(t, db.db, `UPDATE approval_upstream SET revision = 'replacement'`)
	pending := mustResolveJob(t, db, job, jobReview(job, "approve", "within_policy"))
	if pending.Status != JobPendingApproval || pending.ReasonCode != "interrupted" || pending.ApprovalExpiresAt == nil {
		t.Fatalf("accepted superseded model: %s %s", pending.Status, pending.ReasonCode)
	}
	setJobApprovalDeadline(t, db.db, job.ID, time.Now())
	expired := mustResolveJob(t, db, pending, approvalForJob(pending))
	if expired.Status != JobApprovalTimeout || expired.ApprovalSource != device.ApprovalTimeout {
		t.Fatalf("late approval ignored timeout-deny: %s %s", expired.Status, expired.ApprovalSource)
	}
	history, _, err := db.ApprovalHistory(ctx, input.OwnerUserID, ApprovalHistoryFilter{Limit: 10})
	if err != nil || len(history) != 2 || history[0].Outcome != "denied" || history[0].ModelDecision != "" ||
		history[0].ReasonCode != "interrupted" || history[1].ModelDecision != "deny" || history[1].HumanStartedAt != nil {
		t.Fatalf("denial history: %+v (%v)", history, err)
	}
}

func TestJobReviewRechecksContextAndDispatch(t *testing.T) {
	ctx := t.Context()
	db, input := modelJobFixture(t, "allow")
	job := mustCreateJob(t, db, input, jobOptions())
	approval := jobReview(job, "approve", "within_policy")
	target := job.callTarget()
	target.Info.Workspace = "/changed"
	approval.Target = &target
	got := mustResolveJob(t, db, job, approval)
	if got.Status != JobDenied || got.ApprovalSource != device.ApprovalNone || got.ErrorCode != device.ApprovalContextChanged {
		t.Fatalf("workspace changed: %s %s", got.Status, got.ErrorCode)
	}
	for _, change := range []string{"arguments", "ask_tools", "timeout action"} {
		t.Run(change, func(t *testing.T) {
			job := mustCreateJob(t, db, input, jobOptions())
			queued := mustResolveJob(t, db, job, jobReview(job, "approve", "within_policy"))
			if queued.ApprovalSource != device.ApprovalAuto || queued.Status != JobQueued || queued.ApprovedBy != "" {
				t.Fatalf("model approval: status=%s source=%s", queued.Status, queued.ApprovalSource)
			}
			switch change {
			case "arguments":
				mustExec(t, db.db, `UPDATE tool_jobs SET args_json = '{"path":"other"}' WHERE job_id = $1`, job.ID)
			case "ask_tools":
				mustExec(t, db.db, `UPDATE devices SET ask_tools_json = '["read_file"]' WHERE id = $1`, job.DeviceID)
				defer mustExec(t, db.db, `UPDATE devices SET ask_tools_json = '[]' WHERE id = $1`, job.DeviceID)
			case "timeout action":
				testutil.NoError(t, db.SetToolRules(ctx, "*", map[string]ToolRule{job.ToolName: {Mode: "auto", OnTimeout: "deny"}}))
			}
			got, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
			if !errors.Is(err, ErrDenied) || got.Status != JobDenied || len(got.ArgsJSON) != 0 {
				t.Fatalf("stale approval dispatched: %s %v", got.Status, err)
			}
		})
	}
}

func TestJobOfflineApprovalUsesLastReportedScope(t *testing.T) {
	ctx := t.Context()
	db, input := modelJobFixture(t, "allow")
	token, err := db.RotateDeviceToken(ctx, input.DeviceID)
	testutil.NoError(t, err)
	input.DeviceTokenHash = deviceTokenHash(token)
	report := storeRegisterFacts(input.DeviceID, "/original", "/bin/sh", []string{"/approved"}, nil)
	testutil.NoError(t, db.RecordReport(ctx, input.OwnerUserID, input.DeviceTokenHash, report))
	opt := jobOptions()
	opt.TargetInfo = device.Info{Platform: report.Agent.OS, Workspace: report.Facts.Workspace, AllowedRoots: report.Facts.AllowedRoots}
	job := mustCreateJob(t, db, input, opt)
	pending := mustResolveJob(t, db, job, jobReview(job, "escalate", "ambiguous_effect"))
	approved := mustCreateJob(t, db, input, opt)
	mustResolveJob(t, db, approved, jobReview(approved, "approve", "within_policy"))

	// A reconnect advertised new facts, then disconnected before resolution.
	report.Facts.Workspace = "/replacement"
	testutil.NoError(t, db.RecordReport(ctx, input.OwnerUserID, input.DeviceTokenHash, report))
	setJobApprovalDeadline(t, db.db, job.ID, time.Now())
	got := mustResolveJob(t, db, pending, approvalForJob(pending))
	if got.Status != JobDenied || got.ApprovalSource != device.ApprovalNone || got.ErrorCode != device.ApprovalContextChanged {
		t.Fatalf("expired approval used old workspace: %s %s", got.Status, got.ErrorCode)
	}
	report.Facts.Workspace, report.Facts.AllowedRoots = "/original", []string{"/different"}
	testutil.NoError(t, db.RecordReport(ctx, input.OwnerUserID, input.DeviceTokenHash, report))
	claimed, err := db.StartJob(ctx, approved.ID, approved.DeviceID, 1)
	if !errors.Is(err, ErrDenied) || claimed.ErrorCode != device.ApprovalContextChanged {
		t.Fatalf("claim used different roots: %s %v", claimed.ErrorCode, err)
	}
}

func TestJobReviewCancellationAndFailure(t *testing.T) {
	ctx := t.Context()
	db, input := modelJobFixture(t, "allow")
	for _, status := range []JobStatus{JobCancelled, JobFailed} {
		job := mustCreateJob(t, db, input, jobOptions())
		mustTerminateJob(t, db, job, status, "")
		if _, changed, err := db.ResolveJobApproval(ctx, job.ID, jobReview(job, "approve", "within_policy")); err != nil || changed {
			t.Fatalf("model revived %s job: %v (%v)", status, changed, err)
		}
	}
	job := mustCreateJob(t, db, input, jobOptions())
	pending := mustResolveJob(t, db, job, jobReview(job, "", "model_timeout"))
	setJobApprovalDeadline(t, db.db, job.ID, time.Now())
	testutil.NoError(t, db.RevokeUserTokens(ctx, job.OwnerUserID))
	expired := mustResolveJob(t, db, pending, approvalForJob(pending))
	if expired.Status != JobDenied || expired.ApprovalSource != device.ApprovalNone || expired.ErrorCode != "revoked" {
		t.Fatalf("timeout allowed revoked job: %s %s", expired.Status, expired.ErrorCode)
	}
	history, _, err := db.ApprovalHistory(ctx, input.OwnerUserID, ApprovalHistoryFilter{Limit: 10})
	if err != nil || len(history) != 3 || history[0].Outcome != "invalidated" ||
		history[1].Outcome != "failed" || history[2].Outcome != "cancelled" {
		t.Fatalf("aborted history: %+v (%v)", history, err)
	}
}

func TestJobTimeoutRequiresConsistentDurableApproval(t *testing.T) {
	db, input := modelJobFixture(t, "allow")
	job := mustCreateJob(t, db, input, jobOptions())
	pending := mustResolveJob(t, db, job, jobReview(job, "escalate", "insufficient_context"))
	action := approvalForJob(pending)
	action.Source = device.ApprovalTimeout
	mustExec(t, db.db, `UPDATE tool_jobs SET approval_expires_at = $1 WHERE job_id = $2`, time.Now().UnixNano(), job.ID)
	if _, changed, err := db.ResolveJobApproval(t.Context(), job.ID, action); !errors.Is(err, ErrConflict) || changed {
		t.Fatalf("inconsistent deadlines: changed=%v err=%v", changed, err)
	}
	setJobApprovalDeadline(t, db.db, job.ID, time.Now())
	mustExec(t, db.db, `ALTER TABLE tool_approvals ADD CONSTRAINT fail_approval CHECK (outcome <> 'approved')`)
	if _, changed, err := db.ResolveJobApproval(t.Context(), job.ID, action); err == nil || changed {
		t.Fatalf("approval write fault: changed=%v err=%v", changed, err)
	}
	if got := mustGetJob(t, db, job.ID); got.Status != JobPendingApproval || got.Revision != pending.Revision || got.ApprovedAt != nil {
		t.Fatalf("job advanced despite approval storage failure: %s revision=%d", got.Status, got.Revision)
	}
	mustExec(t, db.db, `ALTER TABLE tool_approvals DROP CONSTRAINT fail_approval`)
	queued := mustResolveJob(t, db, pending, action)
	if queued.Status != JobQueued || queued.ApprovalSource != device.ApprovalTimeout || queued.ApprovedBy != "" {
		t.Fatalf("timeout approval: status=%s source=%s", queued.Status, queued.ApprovalSource)
	}
	started, err := db.StartJob(t.Context(), job.ID, job.DeviceID, 1)
	if err != nil || started.Status != JobRunning || !equalJobJSON(started.ArgsJSON, input.ArgsJSON) {
		t.Fatalf("timeout dispatch: status=%s err=%v", started.Status, err)
	}
}
