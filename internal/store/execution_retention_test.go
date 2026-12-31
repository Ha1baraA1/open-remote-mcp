package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestExecutionRetentionOverridePersistsAndReanchorsJobsAndCalls(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		testutil.NoError(t, db.InitializeExecutionRetention(ctx, ExecutionRetention{RetentionDays: 14, MaxRetainedJobs: 800}))
		cfg, rev, err := db.ExecutionRetention(ctx)
		testutil.NoError(t, err)
		if cfg.RetentionDays != 14 || cfg.MaxRetainedJobs != 800 || db.RetentionTTL() != 14*24*time.Hour || db.MaxRetainedJobs() != 800 {
			t.Fatalf("unexpected fallback execution retention: %+v ttl=%v max=%d", cfg, db.RetentionTTL(), db.MaxRetainedJobs())
		}

		user, err := db.UserByID(ctx, base.OwnerUserID)
		testutil.NoError(t, err)
		if user.Role != "admin" {
			testutil.NoError(t, db.SetUserRole(ctx, user.ID, "admin"))
			user, err = db.UserByID(ctx, base.OwnerUserID)
			testutil.NoError(t, err)
		}
		actor := Actor{UserID: user.ID, SessionHash: "retention-actor", SessionEpoch: user.SessionEpoch}
		testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, user.ID, "password", user.SessionEpoch, time.Hour))

		createFinishedJob := func(age time.Duration) Job {
			t.Helper()
			input := base
			input.Status = JobQueued
			input.ToolName = device.ToolRunCommand
			input.RequestID = "req_" + age.String()
			input.ArgsJSON = json.RawMessage(`{"command":"echo ok"}`)
			opt := jobOptions()
			opt.RetentionTTL = db.RetentionTTL()
			created := mustCreateJob(t, db, input, opt)
			started, err := db.StartJob(ctx, created.ID, created.DeviceID, 4)
			testutil.NoError(t, err)
			finished, changed, err := db.CompleteJob(ctx, created.ID, completionForJob(started, JobSucceeded, json.RawMessage(`{"content":"ok"}`)))
			testutil.Requiref(t, err == nil && changed, "CompleteJob changed=%v err=%v", changed, err)
			past := time.Now().UTC().Add(-age)
			mustExec(t, db.db, `UPDATE tool_jobs SET created_at = $1, started_at = $1, finished_at = $1, expires_at = $2 WHERE job_id = $3`,
				past.UnixNano(), past.Add(14*24*time.Hour).UnixNano(), finished.ID)
			return finished
		}

		oldJob := createFinishedJob(5 * 24 * time.Hour)
		midJob := createFinishedJob(20 * time.Hour)
		newJob := createFinishedJob(2 * time.Hour)

		activeInput := base
		activeInput.Status = JobQueued
		activeInput.ToolName = device.ToolRunCommand
		activeInput.RequestID = "req_active"
		activeInput.ArgsJSON = json.RawMessage(`{"command":"echo active"}`)
		activeOpt := jobOptions()
		activeOpt.RetentionTTL = db.RetentionTTL()
		activeJob := mustCreateJob(t, db, activeInput, activeOpt)

		if err := db.SetExecutionRetentionForActor(ctx, "rret_stale", ExecutionRetention{RetentionDays: 2, MaxRetainedJobs: 1}, actor); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected conflict on stale revision, got %v", err)
		}
		testutil.NoError(t, db.SetExecutionRetentionForActor(ctx, rev, ExecutionRetention{RetentionDays: 2, MaxRetainedJobs: 1}, actor))

		// Simulate Hub restart: stored system_state override (2d / 1) must win over static config fallback (14d / 800).
		testutil.NoError(t, db.InitializeExecutionRetention(ctx, ExecutionRetention{RetentionDays: 14, MaxRetainedJobs: 800}))
		if db.RetentionTTL() != 48*time.Hour || db.MaxRetainedJobs() != 1 {
			t.Fatalf("stored override lost after re-init: ttl=%v max=%d", db.RetentionTTL(), db.MaxRetainedJobs())
		}

		// Verify active job re-anchored its retention delta so completion inherits 48h.
		startedActive, err := db.StartJob(ctx, activeJob.ID, activeJob.DeviceID, 4)
		testutil.NoError(t, err)
		finishedActive, changed, err := db.CompleteJob(ctx, activeJob.ID, completionForJob(startedActive, JobSucceeded, json.RawMessage(`{"content":"done"}`)))
		testutil.Requiref(t, err == nil && changed, "CompleteJob active changed=%v err=%v", changed, err)
		if finishedActive.FinishedAt == nil || finishedActive.ExpiresAt.Sub(*finishedActive.FinishedAt) != 48*time.Hour {
			t.Fatalf("expected active job to inherit 48h retention on completion, got finished=%v expires=%v", finishedActive.FinishedAt, finishedActive.ExpiresAt)
		}

		_, err = db.CleanupJobs(ctx, db.MaxRetainedJobs())
		testutil.NoError(t, err)
		for _, evictedID := range []string{oldJob.ID, midJob.ID, newJob.ID} {
			if _, err := db.GetJob(ctx, evictedID, false); !errors.Is(err, ErrNotFound) {
				t.Fatalf("expected job %s to be deleted by retention/maxRetainedJobs=1, err=%v", evictedID, err)
			}
		}
		if kept, err := db.GetJob(ctx, finishedActive.ID, false); err != nil || kept.ID != finishedActive.ID {
			t.Fatalf("expected newest completed job %s to remain retained, err=%v", finishedActive.ID, err)
		}
	})
}
