package store

import (
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestApprovalExpiryPreservesPolicySnapshot(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct{ action, reason, outcome string }{
		{"allow", "destructive_action", "denied"},
		{"allow", "injection_suspected", "denied"},
		{"allow", "ambiguous_effect", "denied"},
		{"allow", "input_restricted", "denied"},
		{"allow", "insufficient_context", "approved"},
		{"allow", "model_timeout", "approved"},
		{"allow", "invalid_output", "approved"},
		{"allow", "upstream_rate_limited", "approved"},
		{"allow", "interrupted", "approved"},
		{"allow", "not_configured", "approved"},
		{"deny", "not_configured", "denied"},
		{"", "", "expired"},
	} {
		a := Approval{OnTimeout: tc.action, ModelReview: ModelReview{ReasonCode: tc.reason}}
		testutil.NoError(t, a.Expire(now))
		if a.Outcome != tc.outcome || a.Source != device.ApprovalTimeout || a.OnTimeout != tc.action {
			t.Errorf("expiry for %+v: %+v", tc, a)
		}
	}
}

func TestApprovalRecoveryAndRetention(t *testing.T) {
	ctx := t.Context()
	db, input := modelJobFixture(t, "allow")
	sync := Approval{ID: "sync1", OwnerUserID: input.OwnerUserID, DeviceID: input.DeviceID, ClientID: input.ClientID,
		ToolName: input.ToolName, RequestID: input.RequestID, CreatedAt: time.Now(), HumanTimeoutSeconds: 60, OnTimeout: "allow"}
	testutil.NoError(t, db.CreateSyncApproval(ctx, sync))
	job := mustCreateJob(t, db, input, jobOptions())
	for _, id := range []string{sync.ID, job.ID} {
		req := ModelRequest{ID: id, Tool: input.ToolName, Args: input.ArgsJSON, Call: input.callInfo(), Target: input.callTarget()}
		for _, want := range []bool{true, false} {
			reserved, err := db.RecordModelRequest(ctx, req, "original")
			if err != nil || reserved != want {
				t.Fatalf("reserve %s: got %t, want %t, err=%v", id, reserved, want, err)
			}
		}
	}
	testutil.NoError(t, db.InitializeApprovals(ctx, 600, 24*time.Hour))
	defaults, _, err := db.ApprovalDefaults(ctx)
	if err != nil || defaults.SyncHumanTimeoutSeconds != 90 || defaults.AsyncHumanTimeoutSeconds != 600 {
		t.Fatalf("deployment defaults: %+v, err=%v", defaults, err)
	}
	history, _, err := db.ApprovalHistory(ctx, input.OwnerUserID, ApprovalHistoryFilter{Limit: 10})
	if err != nil || len(history) != 1 || history[0].ID != sync.ID || history[0].Outcome != "invalidated" ||
		history[0].UpstreamName != "Gateway" || history[0].Model != "mock" || history[0].ModelDecision != "" || history[0].Source != device.ApprovalNone {
		t.Fatalf("interrupted sync approval: %+v, err=%v", history, err)
	}
	recovery := approvalForJob(job)
	recovery.Source, recovery.Review = device.ApprovalAuto, &ModelReview{ReasonCode: "interrupted"}
	pending := mustResolveJob(t, db, job, recovery)
	if pending.ApprovalExpiresAt == nil || pending.ReasonCode != "interrupted" {
		t.Fatalf("interrupted job not transferred to human review: %s", pending.Status)
	}
	deny := approvalForJob(pending)
	deny.Approve = false
	mustResolveJob(t, db, pending, deny)
	if _, changed, err := db.ResolveJobApproval(ctx, job.ID, recovery); err != nil || changed {
		t.Fatalf("recovered a terminal approval: changed=%v err=%v", changed, err)
	}

	active := mustCreateJob(t, db, input, jobOptions())
	mustExec(t, db.db, `UPDATE tool_approvals SET resolved_at = $1 WHERE id = $2`, time.Now().Add(-25*time.Hour).UnixNano(), sync.ID)
	history, _, err = db.ApprovalHistory(ctx, input.OwnerUserID, ApprovalHistoryFilter{Limit: 10})
	if err != nil || len(history) != 1 || history[0].ID != job.ID || history[0].Outcome != "denied" ||
		history[0].Model != "mock" || history[0].ReasonCode != "interrupted" || history[0].Source != device.ApprovalHuman {
		t.Fatalf("recovered job history before cleanup: %+v, err=%v", history, err)
	}
	testutil.NoError(t, db.Cleanup(ctx))
	var kept, expired int
	testutil.NoError(t, db.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE id IN ($1,$2)), count(*) FILTER (WHERE id=$3)
		FROM tool_approvals`, active.ID, job.ID, sync.ID).Scan(&kept, &expired))
	if kept != 2 || expired != 0 {
		t.Fatalf("cleanup: kept=%d expired=%d", kept, expired)
	}
}

func TestRecordModelRequestChecksCurrentScope(t *testing.T) {
	ctx := t.Context()
	db, input := modelJobFixture(t, "allow")
	job := mustCreateJob(t, db, input, jobOptions())
	req := ModelRequest{ID: job.ID, Tool: input.ToolName, Args: input.ArgsJSON, Call: input.callInfo(), Target: input.callTarget()}
	blocked := func(r ModelRequest, revision string) {
		t.Helper()
		if reserved, err := db.RecordModelRequest(ctx, r, revision); err != nil || reserved {
			t.Fatalf("stale request disclosed: reserved=%v err=%v", reserved, err)
		}
	}
	blocked(req, "stale")
	changed := req
	changed.Args = []byte(`{"path":"different"}`)
	blocked(changed, "original")
	mustExec(t, db.db, `UPDATE devices SET workspace = 'changed' WHERE id = $1`, input.DeviceID)
	blocked(req, "original")
	mustExec(t, db.db, `UPDATE devices SET workspace = '', ask_tools_json = '["read_file"]' WHERE id = $1`, input.DeviceID)
	blocked(req, "original")
	mustExec(t, db.db, `UPDATE devices SET ask_tools_json = '[]' WHERE id = $1`, input.DeviceID)
	testutil.NoError(t, db.RevokeUserTokens(ctx, job.OwnerUserID))
	blocked(req, "original")
}
