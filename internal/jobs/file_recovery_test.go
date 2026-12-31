package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRecoverRejectsUnstartedLegacyFileWrites(t *testing.T) {
	old, db, transport, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{
		"write_file": {Mode: "ask"},
		"edit_file":  {Mode: "auto", OnTimeout: "allow"},
	}))
	// Seed the requests an older Hub accepted, bypassing the new MCP schema.
	seed := func(tool, args string) store.Job {
		t.Helper()
		view, err := old.Submit(ctx, fixtureTarget(ctx), tool, json.RawMessage(args), 30, 0)
		testutil.NoError(t, err)
		return view.Job
	}
	const revision = `"r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`
	const legacyWrite = `{"path":"a","content":"old"}`
	human := seed("write_file", legacyWrite)
	model := seed("edit_file", `{"path":"a","old_text":"x=1","new_text":"x=2"}`)
	queued := seed("write_file", legacyWrite)
	testutil.NoError(t, old.ResolveApproval(ctx, queued.OwnerUserID, queued.ID, true, device.ApprovalHuman))
	if model.ApprovalExpiresAt != nil || human.ApprovalExpiresAt == nil {
		t.Fatal("expected model and manual approval phases")
	}
	invalid := []store.Job{human, model, queued,
		seed("edit_file", `{"path":"a","old_text":"x","new_text":"y","if_absent":true}`),
		seed("write_file", `{"path":"a","content":"x","if_absent":false}`),
		seed("write_file", `{"path":"a","content":"x","if_absent":null,"if_revision":`+revision+`}`),
		seed("write_file", `{"path":"a","content":"x","if_absent":true,"if_revision":`+revision+`}`),
		seed("write_file", `{"path":"a","content":"x","if_revision":"r1.invalid"}`),
	}
	large := strings.Repeat("x", limits.MaxReviewPayloadBytes)
	create := seed("write_file", `{"path":"b","content":"`+large+`","if_absent":true}`)
	replace := seed("write_file", `{"path":"a","content":"x","if_revision":`+revision+`}`)
	edit := seed("edit_file", `{"path":"a","old_text":"x","new_text":"y","if_revision":`+revision+`}`)
	testutil.NoError(t, old.Close())

	s := NewService(db, transport, old.cfg)
	defer s.Close()
	testutil.NoError(t, s.Recover(ctx))
	for _, before := range invalid {
		job, err := db.GetJob(ctx, before.ID, true)
		testutil.NoError(t, err)
		if job.Status != store.JobFailed || job.ErrorCode != device.StatusDispatchInvalid || job.StartedAt != nil || len(job.ResultJSON) != 0 {
			t.Fatalf("legacy job %s recovered as %s/%s, started %v", job.ID, job.Status, job.ErrorCode, job.StartedAt)
		}
		history, _, err := db.ApprovalHistory(ctx, job.OwnerUserID, store.ApprovalHistoryFilter{Limit: 1, ID: job.ID})
		testutil.NoError(t, err)
		want := "failed"
		if job.ID == queued.ID {
			want = "approved"
		}
		if len(history) != 1 || history[0].Outcome != want || history[0].ExecutionStatus != store.JobFailed {
			t.Fatalf("approval for %s: %+v", job.ID, history)
		}
	}
	if err := s.ResolveApproval(ctx, human.OwnerUserID, human.ID, true, device.ApprovalHuman); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("late approval of a legacy write: %v", err)
	}
	for _, before := range []store.Job{create, replace, edit} {
		job, err := db.GetJob(ctx, before.ID, false)
		testutil.NoError(t, err)
		if job.Status != store.JobPendingApproval || job.ApprovalExpiresAt == nil {
			t.Fatalf("valid job %s not in manual review: %s", job.ID, job.Status)
		}
	}
	if frames := transport.snapshot(); len(frames) != 0 {
		t.Fatalf("unexpected recovery frames: %v", frames)
	}
}

func TestStartStopsOnLegacyWriteApprovalRace(t *testing.T) {
	old, db, transport, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
	pending, err := old.Submit(ctx, fixtureTarget(ctx), "write_file", json.RawMessage(`{"path":"a","content":"old"}`), 30, 0)
	testutil.NoError(t, err)
	testutil.NoError(t, old.Close())
	s := NewService(db, transport, old.cfg)
	defer s.Close()
	s.db = &hookStore{jobStore: db, terminateJob: func(ctx context.Context, id string, change store.JobTermination) (store.Job, bool, error) {
		_, changed, err := db.ResolveJobApproval(ctx, id, store.JobApproval{
			OwnerUserID: pending.Job.OwnerUserID, GrantID: pending.Job.GrantID, ExpectedRevision: pending.Job.Revision,
			Approve: true, Source: device.ApprovalHuman, QueueTTL: time.Minute,
		})
		testutil.NoError(t, err)
		testutil.Require(t, changed, "approval did not win the race")
		return db.TerminateJob(ctx, id, change)
	}}
	if err := s.Start(ctx); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("dispatcher started after inconclusive recovery: %v", err)
	}
	s.db = db
	testutil.NoError(t, s.Start(ctx))
	current, err := db.GetJob(ctx, pending.Job.ID, false)
	testutil.NoError(t, err)
	if current.Status != store.JobFailed || current.ErrorCode != device.StatusDispatchInvalid || len(transport.snapshot()) != 0 {
		t.Fatalf("approved legacy write escaped recovery: %s/%s frames=%v", current.Status, current.ErrorCode, transport.snapshot())
	}
}

func TestRecoverReconcilesInFlightLegacyFileWrites(t *testing.T) {
	old, db, transport, ctx, _ := fixture(t)
	var ids []string
	for range 2 {
		view, err := old.Submit(ctx, fixtureTarget(ctx), "write_file", json.RawMessage(`{"path":"a","content":"old"}`), 30, 0)
		testutil.NoError(t, err)
		running, err := db.StartJob(ctx, view.Job.ID, "pc", 2)
		testutil.NoError(t, err)
		if len(ids) == 1 {
			changed, err := db.MarkJobOrphaned(ctx, running.ID, running.Revision)
			testutil.NoError(t, err)
			testutil.Require(t, changed, "expected an orphaned start")
		}
		ids = append(ids, running.ID)
	}
	testutil.NoError(t, old.Close())
	s := NewService(db, transport, old.cfg)
	defer s.Close()
	testutil.NoError(t, s.Recover(ctx))
	info := device.Info{ID: "pc", OwnerUserID: transport.owner}
	cancel, ack, err := s.JobConnected(ctx, "pc", transport.hash, 1, info, nil, ids[:1])
	testutil.NoError(t, err)
	if len(cancel) != 0 || len(ack) != 0 {
		t.Fatalf("premature reconciliation: cancel=%v ack=%v", cancel, ack)
	}
	if !s.JobResult(ctx, "pc", transport.owner, transport.hash, 1, ids[0], device.Result{Value: "ok"}, nil) {
		t.Fatal("retained legacy write result was not acknowledged")
	}
	replied, err := db.GetJob(ctx, ids[0], true)
	testutil.NoError(t, err)
	lost, err := db.GetJob(ctx, ids[1], false)
	testutil.NoError(t, err)
	if replied.Status != store.JobSucceeded || lost.Status != store.JobFailed || lost.ErrorCode != device.StatusExecutionOutcomeUnknown || len(transport.snapshot()) != 0 {
		t.Fatalf("reconciled jobs: %s, %s/%s frames=%v", replied.Status, lost.Status, lost.ErrorCode, transport.snapshot())
	}
}
