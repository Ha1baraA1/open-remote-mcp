package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func withJobStores(t *testing.T, test func(*testing.T, *Store)) {
	t.Helper()
	withJobFixtures(t, func(t *testing.T, db *Store, _ Job) { test(t, db) })
}

func withJobFixtures(t *testing.T, test func(*testing.T, *Store, Job)) {
	t.Helper()
	db := postgresTestStore(t)
	test(t, db, prepareJobTestStore(t, db))
}

func prepareJobTestStore(t *testing.T, db *Store) Job {
	t.Helper()
	ctx := context.Background()
	user, err := db.BootstrapAdmin(ctx, User{Username: "subject", DisplayName: "Test user", PasswordHash: "test-hash"})
	testutil.NoError(t, err)
	client := Client{ID: "client", Name: "Test client", AuthMethod: "none",
		RedirectURIs: []string{"https://example.com/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}}
	testutil.NoError(t, db.Register(ctx, client, 10))
	if _, err := db.CreateDeviceOwned(ctx, "device-a", "Test device", user.ID); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db.db, `UPDATE devices SET token_hash = $1 WHERE id = 'device-a'`, "secret-hash")
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "ask"}))
	token := jobTestToken(t, db, user.ID, user.TokenEpoch)
	return Job{DeviceID: "device-a", ToolName: "run_command", ArgsJSON: json.RawMessage(`{"command":"secret-value"}`),
		ArgsShapeJSON: json.RawMessage(`{"fields":1,"string":1}`), GrantID: token.GrantID, ClientID: PATClientPrefix + token.ID,
		AuthType: "pat", OwnerUserID: user.ID, UserEpoch: token.UserEpoch, TokenEpoch: token.Epoch,
		RequestID: "request", DeviceTokenHash: "secret-hash", TraceParent: "trace-parent", TimeoutSeconds: 600}
}

func jobTestToken(t *testing.T, db *Store, owner string, userEpoch int64) AccessToken {
	t.Helper()
	token, _, err := db.CreateAccessToken(context.Background(), CreateAccessTokenInput{
		Name: "Job test token", OwnerUserID: owner, ExpectedUserEpoch: userEpoch, DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	return token
}

func jobTestGrant(t *testing.T, db *Store, owner, id, hash string) Grant {
	t.Helper()
	ctx := context.Background()
	f := newPasswordFlow(t, db, "flow-"+id)
	attempt, err := db.BeginPasswordAttempt(ctx, f, f.BindingHash)
	testutil.NoError(t, err)
	testutil.NoError(t, db.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, owner, "test-hash", "csrf", 1, attempt))
	if _, err := db.Consent(ctx, f.ID, f.BindingHash, "csrf", "code-"+id, true, device.AllDevicesScope()); err != nil {
		t.Fatal(err)
	}
	request := testExchangeCodeRequest(f, "code-"+id, id, hash)
	request.RefreshTTL = refreshTTL
	grant, err := db.ExchangeCode(ctx, request)
	testutil.NoError(t, err)
	return grant
}

func jobOptions() JobCreateOptions {
	return JobCreateOptions{QueueTTL: time.Hour, RetentionTTL: 7 * 24 * time.Hour,
		MaxPending: 128, MaxActive: 256, MaxArgsBytes: 4 << 20, MaxQueuedArgumentBytes: 128 << 20,
		MaxPendingPerUser: 128, MaxActivePerUser: 256, MaxQueuedArgumentBytesPerUser: 128 << 20}
}

func testJob(base Job, status JobStatus) Job {
	if status == JobPendingApproval {
		base.ToolName = "read_file"
	}
	return base
}

func otherJobOwner(t *testing.T, db *Store, base Job) Job {
	t.Helper()
	ctx := context.Background()
	user, err := db.CreateUser(ctx, User{Username: "other", DisplayName: "Other user"})
	testutil.NoError(t, err)
	deviceToken, err := db.CreateDeviceOwned(ctx, "other-device", "Other device", user.ID)
	testutil.NoError(t, err)
	token := jobTestToken(t, db, user.ID, user.TokenEpoch)
	base.OwnerUserID, base.UserEpoch = user.ID, token.UserEpoch
	base.ClientID, base.GrantID = PATClientPrefix+token.ID, token.GrantID
	base.DeviceID, base.DeviceTokenHash = "other-device", deviceTokenHash(deviceToken)
	return base
}

func mustCreateJob(t *testing.T, db *Store, job Job, opt JobCreateOptions) Job {
	t.Helper()
	created, decision, err := db.CreateJob(t.Context(), job, opt)
	testutil.NoError(t, err)
	if !((decision.Mode == device.ModeAsk || decision.Mode == device.ModeAuto) && created.Status == JobPendingApproval ||
		decision.Mode == device.ModeAllow && created.Status == JobQueued) {
		t.Fatalf("created status=%s decision=%+v", created.Status, decision)
	}
	return created
}

func approvalForJob(job Job) JobApproval {
	return JobApproval{OwnerUserID: job.OwnerUserID, GrantID: job.GrantID, ExpectedRevision: job.Revision,
		Source: device.ApprovalHuman, Approve: true, QueueTTL: time.Hour}
}

func setJobApprovalDeadline(t *testing.T, db testExecer, id string, deadline time.Time) {
	t.Helper()
	mustExec(t, db, `WITH expired AS (
		UPDATE tool_jobs SET approval_expires_at = $1 WHERE job_id = $2 RETURNING job_id, approval_expires_at
	) UPDATE tool_approvals SET human_started_at = expired.approval_expires_at - human_timeout_seconds::bigint * 1000000000
	FROM expired WHERE id = expired.job_id`, deadline.UnixNano(), id)
}

func mustApproveJob(t *testing.T, db *Store, job Job) Job {
	t.Helper()
	updated, changed, err := db.ResolveJobApproval(t.Context(), job.ID, approvalForJob(job))
	testutil.Requiref(t, err == nil && changed, "approve changed=%v err=%v", changed, err)
	return updated
}

func terminationForJob(job Job, status JobStatus, code string) JobTermination {
	return JobTermination{OwnerUserID: job.OwnerUserID, GrantID: job.GrantID, ExpectedRevision: job.Revision, Status: status, ErrorCode: code}
}

func mustTerminateJob(t *testing.T, db *Store, job Job, status JobStatus, code string) Job {
	t.Helper()
	updated, changed, err := db.TerminateJob(t.Context(), job.ID, terminationForJob(job, status, code))
	testutil.Requiref(t, err == nil && changed, "terminate as %s changed=%v err=%v", status, changed, err)
	return updated
}

func completionForJob(job Job, status JobStatus, result json.RawMessage) JobCompletion {
	return JobCompletion{OwnerUserID: job.OwnerUserID, DeviceID: job.DeviceID, DeviceTokenHash: job.DeviceTokenHash,
		Status: status, ResultJSON: result, ResultBytes: int64(len(result))}
}

func mustGetJob(t *testing.T, db *Store, id string) Job {
	t.Helper()
	job, err := db.GetJob(t.Context(), id, false)
	testutil.NoError(t, err)
	return job
}

func TestJobSubmissionRetries(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		opt := jobOptions()
		for _, key := range []string{"with space", "tab\t", "\x7f", "重试", strings.Repeat("!", 129)} {
			opt.IdempotencyKey = key
			if _, _, err := db.CreateJob(t.Context(), base, opt); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid retry key %q: %v", key, err)
			}
		}
		opt.IdempotencyKey, opt.MaxActive = "client-retry-1", 1
		base.ArgsJSON = json.RawMessage(`{"number":9007199254740993,"command":"test"}`)
		var results [2]Job
		var errs [2]error
		var wg sync.WaitGroup
		for i := range results {
			wg.Go(func() { results[i], _, errs[i] = db.CreateJob(t.Context(), base, opt) })
		}
		wg.Wait()
		first := results[0]
		if errs[0] != nil || errs[1] != nil || first.ID == "" || results[1].ID != first.ID {
			t.Fatalf("concurrent retries: %q, %q, errors %v", first.ID, results[1].ID, errs)
		}
		mustTerminateJob(t, db, first, JobCancelled, "cancelled")
		base.RequestID = "retry"
		base.ArgsJSON = json.RawMessage(`{ "command":"test", "number":9007199254740993 }`)
		retry, _, err := db.CreateJob(t.Context(), base, opt)
		testutil.Requiref(t, err == nil && retry.ID == first.ID && retry.Status == JobCancelled, "retry after argument purge: %+v, %v", retry, err)
		changedTimeout := base
		changedTimeout.TimeoutSeconds++
		if _, _, err := db.CreateJob(t.Context(), changedTimeout, opt); !errors.Is(err, ErrSubmissionConflict) {
			t.Fatalf("changed timeout accepted: %v", err)
		}
		stale := base
		stale.UserEpoch++
		if _, _, err := db.CreateJob(t.Context(), stale, opt); !errors.Is(err, ErrDenied) {
			t.Fatalf("retry with stale authorization: %v", err)
		}
		base.ArgsJSON = json.RawMessage(`{"command":"test","number":9007199254740992}`)
		if _, _, err := db.CreateJob(t.Context(), base, opt); !errors.Is(err, ErrSubmissionConflict) {
			t.Fatalf("different request accepted: %v", err)
		}
		token := jobTestToken(t, db, base.OwnerUserID, base.UserEpoch)
		base.GrantID, base.ClientID = token.GrantID, PATClientPrefix+token.ID
		if other := mustCreateJob(t, db, base, opt); other.ID == first.ID {
			t.Fatal("retry key crossed grant boundary")
		}
		mustExec(t, db.db, `DELETE FROM tool_jobs WHERE job_id=$1`, first.ID)
		var count int
		if err := db.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM job_submission_keys`).Scan(&count); err != nil || count != 1 {
			t.Fatalf("keys after job cleanup: %d, %v", count, err)
		}
	})
}

func TestCreateJobCustomID(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		input := testJob(base, JobQueued)
		input.ID = "job_/" + strings.Repeat("界", 40) + "abc" // 128 bytes
		input.Status = JobPendingApproval
		if job := mustCreateJob(t, db, input, jobOptions()); job.ID != input.ID || job.Status != JobQueued {
			t.Fatalf("custom job ID = %q, want %q, status = %s", job.ID, input.ID, job.Status)
		}
		for _, id := range []string{"job_", "custom", "job_" + strings.Repeat("界", 41) + "aa"} {
			input.ID = id
			if _, _, err := db.CreateJob(context.Background(), input, jobOptions()); !errors.Is(err, ErrInvalid) {
				t.Fatalf("CreateJob(%q) error = %v, want ErrInvalid", id, err)
			}
		}
		input.ID = "job_duplicate"
		mustCreateJob(t, db, input, jobOptions())
		if _, _, err := db.CreateJob(t.Context(), input, jobOptions()); !errors.Is(err, ErrConflict) {
			t.Fatalf("duplicate job ID error = %v, want ErrConflict", err)
		}
	})
}

func TestJobSubmissionRequiresCurrentOwnerAndGrant(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		other := otherJobOwner(t, db, base)
		for _, status := range []JobStatus{JobPendingApproval, JobQueued} {
			t.Run(string(status), func(t *testing.T) {
				for _, tc := range []struct {
					name   string
					mutate func(*Job)
					want   error
				}{
					{"missing owner", func(j *Job) { j.OwnerUserID = "" }, ErrInvalid},
					{"unknown auth type", func(j *Job) { j.AuthType = "unknown" }, ErrInvalid},
					{"mismatched auth type", func(j *Job) { j.AuthType = "oauth" }, ErrDenied},
					{"cross-owner grant", func(j *Job) { j.ClientID, j.GrantID = other.ClientID, other.GrantID }, ErrDenied},
					{"cross-owner device", func(j *Job) { j.DeviceID, j.DeviceTokenHash = other.DeviceID, other.DeviceTokenHash }, ErrDenied},
					{"unknown grant", func(j *Job) { j.GrantID = "missing-grant" }, ErrDenied},
					{"stale user epoch", func(j *Job) { j.UserEpoch++ }, ErrDenied},
					{"stale global epoch", func(j *Job) { j.TokenEpoch++ }, ErrDenied},
					{"stale device credential", func(j *Job) { j.DeviceTokenHash = "stale" }, ErrDenied},
				} {
					t.Run(tc.name, func(t *testing.T) {
						input := testJob(base, status)
						tc.mutate(&input)
						if _, _, err := db.CreateJob(ctx, input, jobOptions()); !errors.Is(err, tc.want) {
							t.Fatalf("submission error = %v, want %v", err, tc.want)
						}
					})
				}
				mustCreateJob(t, db, testJob(base, status), jobOptions())
			})
		}
		queued := mustCreateJob(t, db, testJob(other, JobQueued), jobOptions())
		testutil.NoError(t, db.RevokeUserTokens(ctx, other.OwnerUserID))
		if _, _, err := db.CreateJob(ctx, testJob(other, JobPendingApproval), jobOptions()); !errors.Is(err, ErrDenied) {
			t.Fatalf("submission with revoked user epoch: %v", err)
		}
		if _, err := db.StartJob(ctx, queued.ID, queued.DeviceID, 1); !errors.Is(err, ErrDenied) {
			t.Fatalf("dispatch with revoked user epoch: %v", err)
		}
		fresh := jobTestToken(t, db, other.OwnerUserID, other.UserEpoch+1)
		other.ClientID, other.GrantID, other.UserEpoch = PATClientPrefix+fresh.ID, fresh.GrantID, fresh.UserEpoch
		mustCreateJob(t, db, testJob(other, JobPendingApproval), jobOptions())
		testutil.NoError(t, db.SetUserStatus(ctx, other.OwnerUserID, "disabled"))
		if _, _, err := db.CreateJob(ctx, testJob(other, JobQueued), jobOptions()); !errors.Is(err, ErrDenied) {
			t.Fatalf("disabled account submitted job: %v", err)
		}
		testutil.NoError(t, db.SetUserStatus(ctx, other.OwnerUserID, "active"))
		if _, _, err := db.CreateJob(ctx, testJob(other, JobQueued), jobOptions()); !errors.Is(err, ErrDenied) {
			t.Fatalf("reactivated account reused old grant: %v", err)
		}
	})
}

func TestJobPerUserQuotas(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status JobStatus
		set    func(*JobCreateOptions, Job)
	}{
		{"pending", JobPendingApproval, func(opt *JobCreateOptions, _ Job) { opt.MaxPendingPerUser = 2 }},
		{"active", JobQueued, func(opt *JobCreateOptions, _ Job) { opt.MaxActivePerUser = 2 }},
		{"arguments", JobQueued, func(opt *JobCreateOptions, job Job) { opt.MaxQueuedArgumentBytesPerUser = int64(2 * len(job.ArgsJSON)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
				ctx := context.Background()
				other := otherJobOwner(t, db, base)
				input := testJob(base, tc.status)
				opt := jobOptions()
				tc.set(&opt, input)
				var wg sync.WaitGroup
				var mu sync.Mutex
				var accepted []Job
				rejected := 0
				for i := 0; i < 8; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						job, _, err := db.CreateJob(ctx, input, opt)
						mu.Lock()
						defer mu.Unlock()
						switch {
						case err == nil:
							accepted = append(accepted, job)
						case errors.Is(err, ErrCapacity):
							rejected++
						default:
							t.Errorf("create: %v", err)
						}
					}()
				}
				wg.Wait()
				if len(accepted) != 2 || rejected != 6 {
					t.Fatalf("per-user quota accepted=%d rejected=%d", len(accepted), rejected)
				}
				mustCreateJob(t, db, testJob(other, tc.status), opt)
				terminal := JobFailed
				if tc.status == JobPendingApproval {
					terminal = JobDenied
				}
				mustTerminateJob(t, db, accepted[0], terminal, "")
				mustCreateJob(t, db, input, opt)
			})
		})
	}
}

func TestActiveJobPolicySnapshots(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		grant := jobTestGrant(t, db, base.OwnerUserID, "snapshot-revoked", "")
		mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		missingClient := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		staleEpoch := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		grantJob := testJob(base, JobQueued)
		grantJob.AuthType = "oauth"
		grantJob.ClientID, grantJob.GrantID, grantJob.TokenEpoch = grant.ClientID, grant.GrantID, grant.Epoch
		mustCreateJob(t, db, grantJob, jobOptions())
		mustExec(t, db.db, `UPDATE tool_jobs SET client_id = 'missing' WHERE job_id = $1`, missingClient.ID)
		mustExec(t, db.db, `UPDATE tool_jobs SET token_epoch = token_epoch + 1 WHERE job_id = $1`, staleEpoch.ID)
		testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"run_command": "ask"}))
		testutil.NoError(t, db.SetToolPolicies(ctx, "device-a", map[string]string{"read_file": "deny"}))
		if _, revoked, err := db.RevokeOAuthGrantByID(ctx, grant.GrantID, grant.ClientID); err != nil || !revoked {
			t.Fatalf("revoke changed=%v err=%v", revoked, err)
		}
		testutil.NoError(t, db.SetDeviceEnabled(ctx, "device-a", false))
		for _, paused := range []bool{false, true} {
			testutil.NoError(t, db.SetPaused(ctx, paused))
			rows, err := db.ActiveJobsWithPolicies(ctx)
			if err != nil || len(rows) != 5 {
				t.Fatalf("policy snapshots: %d, %v", len(rows), err)
			}
			for _, row := range rows {
				job := row.Job
				want, err := db.EvaluateToolCall(ctx, job.callTarget(), job.ToolName, job.callInfo())
				if err != nil || !reflect.DeepEqual(row.Policy, want) {
					t.Fatalf("snapshot for %s: got %+v, want %+v, err %v", job.ID, row.Policy, want, err)
				}
				testutil.Require(t, job.GrantID != grant.GrantID || row.Policy.DenyReason == "revoked", "revoked grant remained authorized in snapshot")
			}
		}
	})
}

func TestFinishedRetentionIndexSupportsOrdering(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		conn, err := db.db.Conn(ctx)
		testutil.NoError(t, err)
		defer conn.Close()
		mustExec(t, conn, `SET enable_seqscan = off`)
		defer conn.ExecContext(ctx, `RESET enable_seqscan`)
		// On an empty table PostgreSQL can rationally choose a bitmap scan
		// plus sort. Verify that an ordered index-scan path also exists.
		mustExec(t, conn, `SET enable_bitmapscan = off`)
		defer conn.ExecContext(ctx, `RESET enable_bitmapscan`)
		rows, err := conn.QueryContext(ctx, `EXPLAIN `+finishedRetentionIDsQuery, 5)
		testutil.NoError(t, err)
		defer rows.Close()
		var plan strings.Builder
		for rows.Next() {
			var detail string
			testutil.NoError(t, rows.Scan(&detail))
			plan.WriteString(detail + "\n")
		}
		testutil.NoError(t, rows.Err())
		if !strings.Contains(plan.String(), "tool_jobs_finished_retention_idx") || strings.Contains(plan.String(), "Sort  ") {
			t.Fatalf("retention ordering plan does not use the partial ordered index:\n%s", plan.String())
		}
	})
}

func equalJobJSON(a, b []byte) bool {
	var left, right any
	return json.Unmarshal(a, &left) == nil && json.Unmarshal(b, &right) == nil && reflect.DeepEqual(left, right)
}

func TestJobLifecycleAndPrivacy(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		input := testJob(base, JobPendingApproval)
		input.CreatedAt = time.Unix(1, 0)
		created := mustCreateJob(t, db, input, jobOptions())
		if !strings.HasPrefix(created.ID, "job_") || created.CreatedAt.Before(time.Now().Add(-time.Minute)) ||
			created.CreatedAt.Location() != time.UTC || created.ApprovalExpiresAt == nil || len(created.ArgsJSON) != 0 {
			t.Fatalf("unexpected creation: %+v", created)
		}
		jobType := reflect.TypeFor[Job]()
		for i := 0; i < jobType.NumField(); i++ {
			if _, tagged := jobType.Field(i).Tag.Lookup("json"); tagged {
				t.Fatalf("store Job field %s has a JSON tag", jobType.Field(i).Name)
			}
		}
		previews, err := db.PendingJobPreviews(ctx, 1024)
		if err != nil || len(previews) != 1 || previews[0].ArgsTruncated || !strings.Contains(string(previews[0].ArgsJSON), "secret-value") {
			t.Fatalf("pending previews: %+v (%v)", previews, err)
		}
		approved := mustApproveJob(t, db, created)
		if approved.ApprovalSource != device.ApprovalHuman {
			t.Fatalf("approval source = %s", approved.ApprovalSource)
		}
		_, changed, err := db.ResolveJobApproval(ctx, created.ID, approvalForJob(created))
		testutil.Requiref(t, err == nil && !changed, "duplicate approval changed=%v err=%v", changed, err)
		started, err := db.StartJob(ctx, created.ID, created.DeviceID, 1)
		if err != nil || started.Status != JobRunning || started.StartedAt == nil || !equalJobJSON(started.ArgsJSON, input.ArgsJSON) || started.ApprovedBy != base.OwnerUserID {
			t.Fatalf("start: %+v (%v)", started, err)
		}
		if changed, err := db.MarkJobOrphaned(ctx, created.ID, started.Revision); err != nil || !changed {
			t.Fatalf("orphan changed=%v err=%v", changed, err)
		}
		orphan, err := db.GetJob(ctx, created.ID, false)
		if err != nil || orphan.OrphanedAt == nil || orphan.Status != JobOrphaned || len(orphan.ArgsJSON) != 0 {
			t.Fatalf("orphan: %+v (%v)", orphan, err)
		}
		if changed, err := db.ResumeOrphanedJob(ctx, created.ID, orphan.Revision); err != nil || !changed {
			t.Fatalf("resume changed=%v err=%v", changed, err)
		}
		if changed, err := db.MarkJobOrphaned(ctx, created.ID, orphan.Revision+1); err != nil || !changed {
			t.Fatalf("second orphan changed=%v err=%v", changed, err)
		}
		_, changed, err = db.TerminateJob(ctx, created.ID, terminationForJob(orphan, JobFailed, "stale_timeout"))
		testutil.Requiref(t, err == nil && !changed, "stale orphan revision changed=%v err=%v", changed, err)
		execMS := int64(42)
		exitCode := 0
		result := json.RawMessage(`{"output":"private-result"}`)
		completion := completionForJob(started, JobSucceeded, result)
		completion.ExecMS, completion.ExitCode = &execMS, &exitCode
		finished, changed, err := db.CompleteJob(ctx, created.ID, completion)
		testutil.Requiref(t, err == nil && changed && equalJobJSON(finished.ResultJSON, result), "complete changed=%v err=%v", changed, err)
		if existing, changed, err := db.CompleteJob(ctx, created.ID, completion); err != nil || changed ||
			existing.Revision != finished.Revision || existing.Status != JobSucceeded {
			t.Fatalf("complete replay status=%s changed=%v err=%v", existing.Status, changed, err)
		}
		var args, shape string
		testutil.NoError(t, db.db.QueryRowContext(ctx, `SELECT args_json, args_shape_json FROM tool_jobs WHERE job_id = $1`, created.ID).Scan(&args, &shape))
		testutil.Requiref(t, args == "{}" && strings.Contains(shape, "fields"), "terminal args=%s shape=%s", args, shape)
		summary, err := db.GetJob(ctx, created.ID, false)
		if err != nil || len(summary.ResultJSON) != 0 || summary.FinishedAt == nil || summary.ExecMS == nil || *summary.ExecMS != execMS ||
			summary.ExitCode != nil || summary.ResultBytes != int64(len(result)) {
			t.Fatalf("summary: %+v (%v)", summary, err)
		}
		full, err := db.GetJob(ctx, created.ID, true)
		if err != nil || !strings.Contains(string(full.ResultJSON), "private-result") || len(full.ArgsJSON) != 0 {
			t.Fatalf("result: %+v (%v)", full, err)
		}
		listed, err := db.ListJobs(ctx, JobFilter{GrantID: "other"})
		testutil.Requiref(t, err == nil && len(listed.Jobs) == 0, "grant filter: %+v (%v)", listed, err)
	})
}

func TestCompleteJobFencesSenderAndAcceptsOrphanedResult(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		job := mustCreateJob(t, db, base, jobOptions())
		completion := completionForJob(job, JobSucceeded, json.RawMessage(`{"output":"done"}`))
		if _, changed, err := db.CompleteJob(ctx, "job_missing", completion); !errors.Is(err, ErrNotFound) || changed {
			t.Fatalf("missing result changed=%v err=%v", changed, err)
		}
		if got, changed, err := db.CompleteJob(ctx, job.ID, completion); err != nil || changed || got.ID != "" {
			t.Fatalf("queued result changed=%v err=%v", changed, err)
		}
		started, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
		testutil.NoError(t, err)
		for _, tc := range []struct {
			name   string
			mutate func(*JobCompletion)
		}{
			{"owner", func(c *JobCompletion) { c.OwnerUserID = "other-user" }},
			{"device", func(c *JobCompletion) { c.DeviceID = "other-device" }},
			{"credential", func(c *JobCompletion) { c.DeviceTokenHash = "wrong-hash" }},
			{"empty remote credential", func(c *JobCompletion) { c.DeviceTokenHash = "" }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wrong := completion
				tc.mutate(&wrong)
				if got, changed, err := db.CompleteJob(t.Context(), job.ID, wrong); err != nil || changed || got.ID != "" {
					t.Fatalf("wrong sender changed=%v err=%v", changed, err)
				}
			})
		}
		unsent := completion
		unsent.UnsentClaims = map[string]int64{started.DispatchClaimID: started.Revision}
		if got, changed, err := db.CompleteJob(ctx, job.ID, unsent); err != nil || changed || got.ID != "" {
			t.Fatalf("unsent claim result changed=%v err=%v", changed, err)
		}
		if changed, err := db.MarkJobOrphaned(ctx, job.ID, started.Revision); err != nil || !changed {
			t.Fatalf("orphan changed=%v err=%v", changed, err)
		}
		finished, changed, err := db.CompleteJob(ctx, job.ID, completion)
		if err != nil || !changed || finished.Status != JobSucceeded || finished.Revision != started.Revision+2 ||
			!equalJobJSON(finished.ResultJSON, completion.ResultJSON) {
			t.Fatalf("orphan completion: status=%s revision=%d changed=%v err=%v", finished.Status, finished.Revision, changed, err)
		}
	})
}

func TestJobDeadlineAndTerminalArgumentPurge(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		expired := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		setJobApprovalDeadline(t, db.db, expired.ID, time.Now().Add(-time.Second))
		got, changed, err := db.ResolveJobApproval(ctx, expired.ID, approvalForJob(expired))
		testutil.Requiref(t, err == nil && changed && got.Status == JobApprovalTimeout && got.ApprovalSource == device.ApprovalTimeout,
			"expired approval status=%s changed=%v err=%v", got.Status, changed, err)
		rejection := approvalForJob(expired)
		rejection.Approve = false
		if _, changed, err := db.ResolveJobApproval(ctx, expired.ID, rejection); err != nil || changed {
			t.Fatalf("rejected expired job: %v (%v)", changed, err)
		}
		previews, err := db.PendingJobPreviews(ctx, 1024)
		testutil.Requiref(t, err == nil && len(previews) == 0, "expired approval visible: %+v (%v)", previews, err)
		queued := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		mustExec(t, db.db, `UPDATE tool_jobs SET queued_expires_at = $1 WHERE job_id = $2`, time.Now().Add(-time.Second).UnixNano(), queued.ID)
		if _, err := db.StartJob(ctx, queued.ID, queued.DeviceID, 1); !errors.Is(err, ErrConflict) {
			t.Fatalf("started expired queue: %v", err)
		}
		mustTerminateJob(t, db, queued, JobFailed, "dispatch_timeout")
		for _, terminal := range []JobStatus{JobDenied, JobCancelled} {
			job := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
			mustTerminateJob(t, db, job, terminal, "")
		}
		rows, err := db.db.QueryContext(ctx, `SELECT args_json FROM tool_jobs WHERE status IN (`+terminalJobStatuses+`)`)
		testutil.NoError(t, err)
		defer rows.Close()
		for rows.Next() {
			var args string
			if err := rows.Scan(&args); err != nil || args != "{}" {
				t.Fatalf("terminal raw args %q (%v)", args, err)
			}
		}
		testutil.NoError(t, rows.Err())
	})
}

func TestJobApprovalRejectionAndObsoletePolicy(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		input := testJob(base, JobPendingApproval)
		job := mustCreateJob(t, db, input, jobOptions())
		testutil.NoError(t, db.SetPaused(ctx, true))
		approval := approvalForJob(job)
		if denied, changed, err := db.ResolveJobApproval(ctx, job.ID, approval); err != nil || !changed ||
			denied.Status != JobDenied || denied.ApprovalSource != device.ApprovalNone {
			t.Fatalf("approval while paused changed=%v err=%v", changed, err)
		}
		testutil.NoError(t, db.SetPaused(ctx, false))
		job = mustCreateJob(t, db, input, jobOptions())
		approval = approvalForJob(job)
		approval.Approve = false
		denied, changed, err := db.ResolveJobApproval(ctx, job.ID, approval)
		if err != nil || !changed || denied.Status != JobDenied || denied.ApprovalSource != device.ApprovalHuman ||
			denied.ApprovedBy != job.OwnerUserID || denied.ApprovedAt != nil {
			t.Fatalf("rejection status=%s source=%s changed=%v err=%v", denied.Status, denied.ApprovalSource, changed, err)
		}

		job = mustCreateJob(t, db, input, jobOptions())
		if _, changed, err := db.TerminateUnauthorizedJob(ctx, job.ID, job.OwnerUserID, job.GrantID, job.Revision); err != nil || changed {
			t.Fatalf("approval still required: changed=%v err=%v", changed, err)
		}
		testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{input.ToolName: ""}))
		if _, changed, err := db.TerminateUnauthorizedJob(ctx, job.ID, job.OwnerUserID, job.GrantID, job.Revision+1); err != nil || changed {
			t.Fatalf("obsolete approval changed on wrong revision=%v err=%v", changed, err)
		}
		obsolete, changed, err := db.TerminateUnauthorizedJob(ctx, job.ID, job.OwnerUserID, job.GrantID, job.Revision)
		if err != nil || !changed || obsolete.Status != JobDenied || obsolete.ErrorCode != "policy_changed" ||
			obsolete.ApprovalSource != device.ApprovalNone {
			t.Fatalf("obsolete approval status=%s changed=%v err=%v", obsolete.Status, changed, err)
		}
	})
}

func TestRequeueUnsentJob(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		input := testJob(base, JobPendingApproval)
		created := mustCreateJob(t, db, input, jobOptions())
		mustApproveJob(t, db, created)
		started, err := db.StartJob(ctx, created.ID, created.DeviceID, 1)
		testutil.NoError(t, err)

		testutil.Require(t, started.DispatchClaimID != "", "start returned no claim ID")
		if _, changed, err := db.RequeueUnsentJob(ctx, started.ID, started.Revision-1, started.DispatchClaimID); err != nil || changed {
			t.Fatalf("stale revision changed=%v err=%v", changed, err)
		}
		queued, changed, err := db.RequeueUnsentJob(ctx, started.ID, started.Revision, started.DispatchClaimID)
		testutil.Requiref(t, err == nil && changed, "requeue changed=%v err=%v", changed, err)
		if queued.Status != JobQueued || queued.StartedAt != nil || queued.DispatchClaimID != "" || queued.Revision != started.Revision+1 ||
			!reflect.DeepEqual(queued.QueuedAt, started.QueuedAt) || !reflect.DeepEqual(queued.QueuedExpiresAt, started.QueuedExpiresAt) ||
			queued.ApprovedBy != started.ApprovedBy || !reflect.DeepEqual(queued.ApprovedAt, started.ApprovedAt) ||
			queued.GrantID != started.GrantID || queued.ClientID != started.ClientID || queued.OwnerUserID != started.OwnerUserID ||
			queued.AuthType != started.AuthType || queued.UserEpoch != started.UserEpoch || queued.TokenEpoch != started.TokenEpoch ||
			queued.DeviceTokenHash != started.DeviceTokenHash || len(queued.ArgsJSON) != 0 {
			t.Fatalf("requeued job lost its original queue or authorization state: started=%+v queued=%+v", started, queued)
		}
		if _, changed, err := db.RequeueUnsentJob(ctx, started.ID, started.Revision, started.DispatchClaimID); err != nil || changed {
			t.Fatalf("duplicate requeue changed=%v err=%v", changed, err)
		}
		restarted, err := db.StartJob(ctx, queued.ID, queued.DeviceID, 1)
		if err != nil || !equalJobJSON(restarted.ArgsJSON, input.ArgsJSON) || restarted.DispatchClaimID == "" || restarted.DispatchClaimID == started.DispatchClaimID {
			t.Fatalf("restart lost arguments or did not create a fresh claim: job=%+v err=%v", restarted, err)
		}
		if _, changed, err := db.RequeueUnsentJob(ctx, started.ID, started.Revision, started.DispatchClaimID); err != nil || changed {
			t.Fatalf("old start revision changed a later start: changed=%v err=%v", changed, err)
		}
	})
}

func TestStartJobCommitErrorCannotRequeueAnotherClaimAtSameRevision(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		job := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		// The trigger lets the claim statement succeed but forces its commit
		// to fail, so a later claim can use the exact same revision.
		mustExec(t, db.db, `CREATE TABLE claim_commit_check (
			job_id TEXT REFERENCES tool_jobs(job_id) DEFERRABLE INITIALLY DEFERRED
		)`)
		mustExec(t, db.db, `CREATE FUNCTION fail_claim_commit() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN INSERT INTO claim_commit_check VALUES ('missing'); RETURN NEW; END $$`)
		mustExec(t, db.db, `CREATE TRIGGER fail_claim_commit AFTER UPDATE OF status ON tool_jobs
				FOR EACH ROW WHEN (NEW.status = 'running') EXECUTE FUNCTION fail_claim_commit()`)
		dropTrigger := `DROP TRIGGER fail_claim_commit ON tool_jobs`
		failed, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "foreign key") ||
			failed.ID != job.ID || failed.DeviceID != job.DeviceID || failed.Revision != job.Revision+1 ||
			failed.DispatchClaimID == "" || len(failed.ArgsJSON) != 0 {
			t.Fatal("commit failure must return only the incomplete claim's identifiers")
		}
		mustExec(t, db.db, dropTrigger)
		current, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
		if err != nil || current.Revision != failed.Revision || current.DispatchClaimID == failed.DispatchClaimID {
			t.Fatalf("subsequent claim did not reuse only the revision: %v", err)
		}
		if _, changed, err := db.RequeueUnsentJob(ctx, failed.ID, failed.Revision, failed.DispatchClaimID); err != nil || changed {
			t.Fatalf("failed claim requeued the committed claim: changed=%v err=%v", changed, err)
		}
		if running, err := db.GetJob(ctx, job.ID, false); err != nil || running.Status != JobRunning || running.DispatchClaimID != current.DispatchClaimID {
			t.Fatalf("the committed claim is no longer running: status=%s err=%v", running.Status, err)
		}
	})
}

func TestRequeueUnsentJobWaitsForClaimCommit(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		job := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		tx, err := db.db.BeginTx(ctx, nil)
		testutil.NoError(t, err)
		defer tx.Rollback()
		const claimID = "uncommitted-claim"
		mustExec(t, tx, `UPDATE tool_jobs SET status = 'running', started_at = $1,
			revision = revision + 1, dispatch_claim_id = $2 WHERE job_id = $3`, time.Now().UnixNano(), claimID, job.ID)
		var queued Job
		var changed bool
		err = commitWhileBlocked(t, db, tx, time.Time{}, func() error {
			var err error
			queued, changed, err = db.RequeueUnsentJob(ctx, job.ID, job.Revision+1, claimID)
			return err
		})
		if err != nil || !changed || queued.Status != JobQueued || queued.Revision != job.Revision+2 {
			t.Fatalf("claim was not requeued after its commit: status=%s changed=%v err=%v", queued.Status, changed, err)
		}
	})
}

func TestTerminateUnsentJobFencesRevisionAndPreservesApproval(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		created := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		mustApproveJob(t, db, created)
		started, err := db.StartJob(ctx, created.ID, created.DeviceID, 1)
		testutil.NoError(t, err)
		terminate := func(job Job, status JobStatus, code string) (bool, error) {
			change := terminationForJob(job, status, code)
			change.Unsent = true
			_, changed, err := db.TerminateJob(ctx, job.ID, change)
			return changed, err
		}
		for _, tc := range []struct {
			status JobStatus
			code   string
		}{{JobDenied, "dispatch_failed"}, {JobFailed, "policy_changed"}, {JobSucceeded, "dispatch_failed"}} {
			if _, err := terminate(started, tc.status, tc.code); !errors.Is(err, ErrInvalid) {
				t.Fatalf("unsupported unsent outcome %s/%s: %v", tc.status, tc.code, err)
			}
		}
		for _, tc := range []struct {
			owner, grant string
			revision     int64
		}{
			{started.OwnerUserID, started.GrantID, started.Revision - 1},
			{"wrong-owner", started.GrantID, started.Revision},
			{started.OwnerUserID, "wrong-grant", started.Revision},
		} {
			claim := started
			claim.OwnerUserID, claim.GrantID, claim.Revision = tc.owner, tc.grant, tc.revision
			if changed, err := terminate(claim, JobDenied, "policy_changed"); err != nil || changed {
				t.Fatalf("mismatched denial changed=%v err=%v", changed, err)
			}
		}
		changed, err := terminate(started, JobDenied, "policy_changed")
		testutil.Requiref(t, err == nil && changed, "deny changed=%v err=%v", changed, err)
		finished, err := db.GetJob(ctx, started.ID, false)
		if err != nil || finished.Status != JobDenied || finished.ErrorCode != "policy_changed" || finished.Revision != started.Revision+1 ||
			finished.FinishedAt == nil || finished.StartedAt != nil || finished.OrphanedAt != nil || finished.DispatchClaimID != "" ||
			finished.ApprovedBy != started.ApprovedBy || !reflect.DeepEqual(finished.ApprovedAt, started.ApprovedAt) {
			t.Fatalf("denied job: %+v err=%v", finished, err)
		}
		var args string
		if err := db.db.QueryRowContext(ctx, `SELECT args_json FROM tool_jobs WHERE job_id = $1`, started.ID).Scan(&args); err != nil || args != "{}" {
			t.Fatalf("terminal arguments %q err=%v", args, err)
		}
		if changed, err := terminate(started, JobDenied, "policy_changed"); err != nil || changed {
			t.Fatalf("duplicate denial changed=%v err=%v", changed, err)
		}
		active, err := db.ActiveJobs(ctx, JobFilter{OwnerUserID: started.OwnerUserID})
		testutil.Requiref(t, err == nil && len(active) == 0, "denied job still consumes active capacity: %+v err=%v", active, err)
		retried := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		first, err := db.StartJob(ctx, retried.ID, retried.DeviceID, 1)
		testutil.NoError(t, err)
		if _, changed, err := db.RequeueUnsentJob(ctx, first.ID, first.Revision, first.DispatchClaimID); err != nil || !changed {
			t.Fatalf("requeue changed=%v err=%v", changed, err)
		}
		second, err := db.StartJob(ctx, retried.ID, retried.DeviceID, 1)
		testutil.NoError(t, err)
		if changed, err := terminate(first, JobDenied, "policy_changed"); err != nil || changed {
			t.Fatalf("stale attempt denied a later start: changed=%v err=%v", changed, err)
		}
		current, err := db.GetJob(ctx, retried.ID, false)
		testutil.Requiref(t, err == nil && current.Status == JobRunning && current.Revision == second.Revision, "later start changed: %+v err=%v", current, err)
	})
}

func TestRequeuedUnsentJobKeepsDeadlineAndAuthorization(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		job := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		started, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
		testutil.NoError(t, err)
		expired := time.Now().UTC().Add(-time.Second).UnixNano()
		mustExec(t, db.db, `UPDATE tool_jobs SET queued_expires_at = $1 WHERE job_id = $2`, expired, job.ID)
		queued, changed, err := db.RequeueUnsentJob(ctx, started.ID, started.Revision, started.DispatchClaimID)
		if err != nil || !changed || queued.QueuedExpiresAt == nil || queued.QueuedExpiresAt.UnixNano() != expired {
			t.Fatalf("expired queue deadline changed: job=%+v changed=%v err=%v", queued, changed, err)
		}
		if _, err := db.StartJob(ctx, job.ID, job.DeviceID, 1); !errors.Is(err, ErrConflict) {
			t.Fatalf("restarted expired job: %v", err)
		}

		job = mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		started, err = db.StartJob(ctx, job.ID, job.DeviceID, 1)
		testutil.NoError(t, err)
		if _, changed, err := db.RequeueUnsentJob(ctx, started.ID, started.Revision, started.DispatchClaimID); err != nil || !changed {
			t.Fatalf("requeue before revocation changed=%v err=%v", changed, err)
		}
		testutil.NoError(t, db.RevokeAll(ctx))
		if _, err := db.StartJob(ctx, job.ID, job.DeviceID, 1); !errors.Is(err, ErrDenied) {
			t.Fatalf("restarted job with revoked authorization: %v", err)
		}
	})
}

func TestJobConcurrentCapacityAndSchedulerScan(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		opt := jobOptions()
		opt.MaxPending, opt.MaxActive = 3, 4
		var wg sync.WaitGroup
		var mu sync.Mutex
		accepted, rejected := 0, 0
		for i := 0; i < 24; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _, err := db.CreateJob(ctx, testJob(base, JobPendingApproval), opt)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					accepted++
				case errors.Is(err, ErrCapacity):
					rejected++
				default:
					t.Errorf("create: %v", err)
				}
			}()
		}
		wg.Wait()
		testutil.Requiref(t, accepted == 3 && rejected == 21, "pending quota accepted=%d rejected=%d", accepted, rejected)
		mustCreateJob(t, db, testJob(base, JobQueued), opt)
		if _, _, err := db.CreateJob(ctx, testJob(base, JobQueued), opt); !errors.Is(err, ErrCapacity) {
			t.Fatalf("active quota: %v", err)
		}
		opt = jobOptions()
		queued := make([]Job, 105)
		for i := range queued {
			queued[i] = mustCreateJob(t, db, testJob(base, JobQueued), opt)
		}
		started, full := 0, 0
		for _, job := range queued[:12] {
			wg.Add(1)
			go func(job Job) {
				defer wg.Done()
				_, err := db.StartJob(ctx, job.ID, job.DeviceID, 3)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					started++
				case errors.Is(err, ErrCapacity):
					full++
				default:
					t.Errorf("start: %v", err)
				}
			}(job)
		}
		wg.Wait()
		testutil.Requiref(t, started == 3 && full == 9, "device quota started=%d full=%d", started, full)
		active, err := db.ActiveJobs(ctx, JobFilter{DeviceID: "device-a", Limit: 1})
		if err != nil || len(active) != 109 {
			t.Fatalf("untruncated active scan returned %d: %v", len(active), err)
		}
		listed, err := db.ListJobs(ctx, JobFilter{Limit: 1000})
		if err != nil || len(listed.Jobs) != 100 || listed.NextCursor == "" {
			t.Fatalf("bounded listing returned %d: %v", len(listed.Jobs), err)
		}
	})
}

func TestListJobsCursorPreservesNanosecondsAndBreaksTies(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		for i := 1; i <= 101; i++ {
			base.ID = fmt.Sprintf("job_%03d", i)
			mustCreateJob(t, db, base, jobOptions())
		}
		stamp := time.Unix(1_700_000_000, 123456789).UnixNano()
		mustExec(t, db.db, `UPDATE tool_jobs SET created_at = $1`, stamp)
		filter := JobFilter{DeviceID: base.DeviceID, Status: JobQueued, GrantID: base.GrantID, Limit: 100}
		first, err := db.ListJobs(ctx, filter)
		if err != nil || len(first.Jobs) != 100 || first.NextCursor == "" {
			t.Fatalf("first page: %d jobs, cursor=%q, err=%v", len(first.Jobs), first.NextCursor, err)
		}
		for i, job := range first.Jobs {
			if want := fmt.Sprintf("job_%03d", 101-i); job.ID != want {
				t.Fatalf("job %d = %s, want %s", i, job.ID, want)
			}
		}

		// A new job sorts first even though its ID sorts last. Retention may
		// also remove the previous page's boundary before the next request.
		base.ID = "job_000"
		mustCreateJob(t, db, base, jobOptions())
		mustExec(t, db.db, `UPDATE tool_jobs SET created_at = $1 WHERE job_id = 'job_000'`, stamp+1)
		mustExec(t, db.db, `DELETE FROM tool_jobs WHERE job_id = 'job_002'`)
		filter.Cursor = first.NextCursor
		filter.Limit = 1
		last, err := db.ListJobs(ctx, filter)
		testutil.Requiref(t, err == nil && len(last.Jobs) == 1 && last.Jobs[0].ID == "job_001" && last.NextCursor == "", "final page: %+v, err=%v", last, err)
		filter.GrantID = "another-grant"
		if page, err := db.ListJobs(ctx, filter); err != nil || len(page.Jobs) != 0 || page.NextCursor != "" {
			t.Fatalf("cursor crossed grant boundary: %+v, err=%v", page, err)
		}
		for _, cursor := range []string{"bad", "1:bad", "9223372036854775808:job_001", "1:job_\x00"} {
			filter.Cursor = cursor
			if _, err := db.ListJobs(ctx, filter); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid cursor %q: %v", cursor, err)
			}
		}
	})
}

func TestJobQueuedBytesAndRetention(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		opt := jobOptions()
		input := testJob(base, JobQueued)
		opt.MaxQueuedArgumentBytes = int64(len(input.ArgsJSON) * 2)
		first := mustCreateJob(t, db, input, opt)
		second := mustCreateJob(t, db, input, opt)
		if _, _, err := db.CreateJob(ctx, input, opt); !errors.Is(err, ErrCapacity) {
			t.Fatalf("queued byte quota: %v", err)
		}
		started, err := db.StartJob(ctx, first.ID, first.DeviceID, 2)
		testutil.NoError(t, err)
		if _, _, err := db.CreateJob(ctx, input, opt); !errors.Is(err, ErrCapacity) {
			t.Fatalf("running job released its argument reservation: %v", err)
		}
		mustTerminateJob(t, db, started, JobFailed, "")
		third := mustCreateJob(t, db, input, opt)
		mustTerminateJob(t, db, second, JobFailed, "")
		mustTerminateJob(t, db, third, JobFailed, "")
		active := mustCreateJob(t, db, input, opt)
		now := time.Now().UTC()
		for i, job := range []Job{first, second, third} {
			mustExec(t, db.db, `UPDATE tool_jobs SET finished_at = $1 WHERE job_id = $2`, now.Add(time.Duration(i)*time.Second).UnixNano(), job.ID)
		}
		for _, id := range []string{second.ID, active.ID} {
			mustExec(t, db.db, `UPDATE tool_jobs SET expires_at = $1 WHERE job_id = $2`, now.Add(-time.Second).UnixNano(), id)
		}
		deleted, err := db.CleanupJobs(ctx, 1)
		testutil.Requiref(t, err == nil && deleted == 2, "cleanup deleted=%d err=%v", deleted, err)
		for _, id := range []string{first.ID, second.ID} {
			if _, err := db.GetJob(ctx, id, false); !errors.Is(err, ErrNotFound) {
				t.Fatalf("old job %s retained: %v", id, err)
			}
		}
		for _, id := range []string{third.ID, active.ID} {
			if _, err := db.GetJob(ctx, id, false); err != nil {
				t.Fatalf("job %s removed: %v", id, err)
			}
		}
	})
}

func TestRequeueUnsentJobKeepsConcurrentArgumentBudget(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		input := testJob(base, JobQueued)
		opt := jobOptions()
		opt.MaxQueuedArgumentBytes = int64(len(input.ArgsJSON))
		otherToken, err := db.CreateDeviceOwned(ctx, "other-device", "Other device", base.OwnerUserID)
		testutil.NoError(t, err)
		job := mustCreateJob(t, db, input, opt)
		started, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
		testutil.NoError(t, err)

		start := make(chan struct{})
		type outcome struct {
			changed bool
			err     error
		}
		requeued := make(chan outcome, 1)
		created := make(chan error, 1)
		go func() {
			<-start
			_, changed, err := db.RequeueUnsentJob(ctx, job.ID, started.Revision, started.DispatchClaimID)
			requeued <- outcome{changed: changed, err: err}
		}()
		go func() {
			<-start
			other := input
			other.DeviceID = "other-device"
			other.DeviceTokenHash = deviceTokenHash(otherToken)
			_, _, err := db.CreateJob(ctx, other, opt)
			created <- err
		}()
		close(start)
		result := <-requeued
		if result.err != nil || !result.changed {
			t.Fatalf("requeue changed=%v err=%v", result.changed, result.err)
		}
		if err := <-created; !errors.Is(err, ErrCapacity) {
			t.Fatalf("concurrent creation exceeded argument budget: %v", err)
		}
	})
}

func TestJobRetentionStartsAtCompletion(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		opt := jobOptions()
		opt.RetentionTTL = time.Minute
		job := mustCreateJob(t, db, testJob(base, JobPendingApproval), opt)
		oldCreation := time.Now().UTC().Add(-2 * time.Hour)
		mustExec(t, db.db, `UPDATE tool_jobs SET created_at = $1, expires_at = $2 WHERE job_id = $3`,
			oldCreation.UnixNano(), oldCreation.Add(opt.RetentionTTL).UnixNano(), job.ID)
		mustTerminateJob(t, db, job, JobDenied, "")
		finished, err := db.GetJob(ctx, job.ID, false)
		if err != nil || finished.FinishedAt == nil || finished.ExpiresAt.Sub(*finished.FinishedAt) != opt.RetentionTTL {
			t.Fatalf("terminal retention: %+v (%v)", finished, err)
		}
		deleted, err := db.CleanupJobs(ctx, 100)
		testutil.Requiref(t, err == nil && deleted == 0, "freshly finished job removed: %d (%v)", deleted, err)
	})
}

func TestJobDispatchRechecksGates(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		assertDenied := func(job Job, want error) {
			t.Helper()
			denied, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
			if !errors.Is(err, want) || denied.Status != JobDenied {
				t.Fatalf("expected dispatch denial, got status=%s err=%v", denied.Status, err)
			}
			current := mustGetJob(t, db, job.ID)
			if current.Status != JobDenied || current.FinishedAt == nil || current.ErrorCode != "policy_changed" {
				t.Fatalf("denied dispatch was not persisted: %+v", current)
			}
		}
		job := mustCreateJob(t, db, base, jobOptions())
		testutil.NoError(t, db.SetPaused(ctx, true))
		assertDenied(job, ErrPaused)
		testutil.NoError(t, db.SetPaused(ctx, false))
		deniedByPolicy := mustCreateJob(t, db, base, jobOptions())
		nowNeedsApproval := mustCreateJob(t, db, base, jobOptions())
		testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"run_command": "deny"}))
		assertDenied(deniedByPolicy, ErrDenied)
		testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"run_command": "ask"}))
		assertDenied(nowNeedsApproval, ErrDenied)
		approved := mustApproveJob(t, db, mustCreateJob(t, db, base, jobOptions()))
		if _, err := db.StartJob(ctx, approved.ID, approved.DeviceID, 2); err != nil {
			t.Fatalf("approved ask denied: %v", err)
		}
		testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"run_command": ""}))
		disabled := mustCreateJob(t, db, base, jobOptions())
		rotated := mustCreateJob(t, db, base, jobOptions())
		revokedByEpoch := mustCreateJob(t, db, base, jobOptions())
		testutil.NoError(t, db.SetDeviceEnabled(ctx, "device-a", false))
		assertDenied(disabled, ErrDenied)
		testutil.NoError(t, db.SetDeviceEnabled(ctx, "device-a", true))
		if _, err := db.RotateDeviceToken(ctx, "device-a"); err != nil {
			t.Fatal(err)
		}
		assertDenied(rotated, ErrDenied)
		mustExec(t, db.db, `UPDATE devices SET token_hash = 'secret-hash' WHERE id = 'device-a'`)
		testutil.NoError(t, db.RevokeAll(ctx))
		assertDenied(revokedByEpoch, ErrDenied)
		grant := jobTestGrant(t, db, base.OwnerUserID, "dispatch-revoked", "refresh-dispatch")
		grantJob := testJob(base, JobQueued)
		grantJob.AuthType = "oauth"
		grantJob.ClientID, grantJob.GrantID, grantJob.TokenEpoch = grant.ClientID, grant.GrantID, grant.Epoch
		revoked := mustCreateJob(t, db, grantJob, jobOptions())
		if _, changed, err := db.RevokeOAuthGrantByID(ctx, grant.GrantID, grant.ClientID); err != nil || !changed {
			t.Fatalf("revoke changed=%v err=%v", changed, err)
		}
		assertDenied(revoked, ErrDenied)
	})
}

func TestJobDispatchRechecksAgentToolRestrictions(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		queued := mustCreateJob(t, db, base, jobOptions())
		mustExec(t, db.db, `UPDATE devices SET ask_tools_json = '["run_command"]' WHERE id = $1`, base.DeviceID)
		if denied, err := db.StartJob(ctx, queued.ID, queued.DeviceID, 1); !errors.Is(err, ErrDenied) || denied.Status != JobDenied {
			t.Fatalf("Agent ask on queued job: status=%s err=%v", denied.Status, err)
		}
		job, decision, err := db.CreateJob(ctx, base, jobOptions())
		if err != nil || job.Status != JobPendingApproval || !decision.AgentLocalAsk || decision.Source != device.SourceAgentLocal {
			t.Fatalf("Agent ask on new job: status=%s decision=%+v err=%v", job.Status, decision, err)
		}
		approved := mustApproveJob(t, db, job)
		mustExec(t, db.db, `UPDATE devices SET disabled_tools_json = '["run_command"]' WHERE id = $1`, base.DeviceID)
		if denied, err := db.StartJob(ctx, approved.ID, approved.DeviceID, 1); !errors.Is(err, ErrDenied) || denied.Status != JobDenied {
			t.Fatalf("Agent deny on approved job: status=%s err=%v", denied.Status, err)
		}
	})
}

func TestJobDispatchWaitsForConcurrentGateLock(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		for _, gate := range []string{"authorization", "policy"} {
			t.Run(gate, func(t *testing.T) {
				job := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
				tx := holdJobGateLock(t, db)
				defer tx.Rollback()
				if gate == "authorization" {
					mustExec(t, tx, `UPDATE system_state SET value = '1' WHERE key = 'paused'`)
				} else {
					mustExec(t, tx, `INSERT INTO tool_policies (device_id,tool_name,mode) VALUES ('*','run_command','deny')`)
				}
				err := commitWhileBlocked(t, db, tx, time.Time{}, func() error {
					_, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
					return err
				})
				testutil.Requiref(t, errors.Is(err, ErrDenied), "committed gate change not respected: %v", err)
				if gate == "authorization" {
					testutil.NoError(t, db.SetPaused(ctx, false))
				} else if err := db.SetToolPolicies(ctx, "*", map[string]string{"run_command": ""}); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
}

func TestJobAdmissionAndDispatchWaitForOwnerChangeLock(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		other := otherJobOwner(t, db, base)
		job := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		for _, operation := range []string{"admission", "dispatch"} {
			t.Run(operation, func(t *testing.T) {
				tx := holdJobGateLock(t, db)
				defer tx.Rollback()
				mustExec(t, tx, `UPDATE devices SET owner_user_id = $1 WHERE id = $2`, other.OwnerUserID, base.DeviceID)
				err := commitWhileBlocked(t, db, tx, time.Time{}, func() error {
					if operation == "admission" {
						_, _, err := db.CreateJob(ctx, testJob(base, JobQueued), jobOptions())
						return err
					}
					_, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
					return err
				})
				testutil.Requiref(t, errors.Is(err, ErrDenied), "%s accepted changed owner: %v", operation, err)
				mustExec(t, db.db, `UPDATE devices SET owner_user_id = $1 WHERE id = $2`, base.OwnerUserID, base.DeviceID)
			})
		}
		page, err := db.ListJobs(ctx, JobFilter{OwnerUserID: base.OwnerUserID})
		if err != nil || len(page.Jobs) != 1 || page.Jobs[0].ID != job.ID || page.Jobs[0].Status != JobDenied {
			t.Fatalf("owner change altered jobs: %+v (%v)", page.Jobs, err)
		}
	})
}

func holdJobGateLock(t *testing.T, db *Store) *sql.Tx {
	t.Helper()
	tx, err := db.db.BeginTx(t.Context(), nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	testutil.NoError(t, acquireAdvisory(t.Context(), tx, db.lockNamespace, int32(lockAuthzGate), modeExclusive))
	return tx
}

func TestApprovalDeadlineRecheckedAfterLockWait(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		job := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		tx, err := db.db.BeginTx(ctx, nil)
		testutil.NoError(t, err)
		defer tx.Rollback()
		deadline := time.Now().Add(150 * time.Millisecond)
		setJobApprovalDeadline(t, tx, job.ID, deadline)
		var changed bool
		var resolved Job
		err = commitWhileBlocked(t, db, tx, deadline, func() error {
			var err error
			resolved, changed, err = db.ResolveJobApproval(ctx, job.ID, approvalForJob(job))
			return err
		})
		testutil.Requiref(t, err == nil && changed && resolved.Status == JobApprovalTimeout && resolved.ApprovalSource == device.ApprovalTimeout,
			"blocked approval status=%s changed=%v err=%v", resolved.Status, changed, err)
	})
}

func TestDispatchDeadlineRecheckedAfterLockWait(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		opt := jobOptions()
		job := mustCreateJob(t, db, testJob(base, JobQueued), opt)
		tx, err := db.db.BeginTx(ctx, nil)
		testutil.NoError(t, err)
		defer tx.Rollback()
		deadline := time.Now().Add(150 * time.Millisecond)
		mustExec(t, tx, `UPDATE tool_jobs SET queued_expires_at = $1 WHERE job_id = $2`, deadline.UnixNano(), job.ID)
		err = commitWhileBlocked(t, db, tx, deadline, func() error {
			_, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
			return err
		})
		testutil.Requiref(t, errors.Is(err, ErrConflict), "dispatch crossed deadline while blocked: %v", err)
	})
}

func commitWhileBlocked(t *testing.T, db *Store, tx *sql.Tx, deadline time.Time, run func() error) error {
	t.Helper()
	waitForLock := jobLockWaitProbe(t, db, tx)
	result := make(chan error, 1)
	go func() { result <- run() }()
	waitForLock()
	if !deadline.IsZero() {
		time.Sleep(time.Until(deadline))
	}
	testutil.NoError(t, tx.Commit())
	return <-result
}

// Observe a real blocked database operation before advancing the test clock.
func jobLockWaitProbe(t *testing.T, db *Store, lock *sql.Tx) func() {
	t.Helper()
	var blocker int
	testutil.NoError(t, lock.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&blocker))
	return func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		for {
			var waiting bool
			testutil.NoError(t, db.db.QueryRowContext(ctx, `SELECT EXISTS (
					SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, blocker).Scan(&waiting))
			if waiting {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("job did not reach the held database lock")
			default:
				runtime.Gosched()
			}
		}
	}
}

func TestJobApprovalPreviewsAreBounded(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		base.ToolName = "write_file"
		testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{base.ToolName: "ask"}))
		const (
			prefix = `{"content":"`
			chunk  = `汉\"\\\u003c`
			suffix = `","path":"/tmp/result","mode":"0600","if_revision":"r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
		)
		opt := jobOptions()
		space := int(opt.MaxArgsBytes) - len(prefix) - len(suffix)
		base.ArgsJSON = json.RawMessage(prefix + strings.Repeat(chunk, space/len(chunk)) + strings.Repeat("x", space%len(chunk)) + suffix)
		job := mustCreateJob(t, db, base, opt)
		var stored sql.NullString
		if err := db.db.QueryRowContext(t.Context(), `SELECT args_preview_json FROM tool_jobs WHERE job_id = $1`, job.ID).Scan(&stored); err != nil ||
			!stored.Valid || len(stored.String) > jobPreviewBytes || !strings.Contains(stored.String, `"path":"/tmp/result"`) ||
			!strings.Contains(stored.String, `"condition":"if_revision"`) || strings.Contains(stored.String, "r1.") {
			t.Fatalf("large argument preview persisted=%v bytes=%d err=%v", stored.Valid, len(stored.String), err)
		}
		previews, err := db.PendingJobPreviews(context.Background(), 256)
		if err != nil || len(previews) != 1 || previews[0].ID != job.ID || !previews[0].ArgsTruncated || len(previews[0].ArgsJSON) > 256 || !json.Valid(previews[0].ArgsJSON) {
			t.Fatalf("bounded preview: %s (%+v, %v)", func() string {
				if len(previews) > 0 {
					return fmt.Sprintf("bytes=%d", len(previews[0].ArgsJSON))
				}
				return "missing"
			}(), previews, err)
		}
		if !strings.Contains(string(previews[0].ArgsJSON), `"path":"/tmp/result"`) || !strings.Contains(string(previews[0].ArgsJSON), `"mode":"0600"`) ||
			!strings.Contains(string(previews[0].ArgsJSON), `"condition":"if_revision"`) {
			t.Fatalf("small fields missing from preview: %s", previews[0].ArgsJSON)
		}
		mustApproveJob(t, db, job)
		if err := db.db.QueryRowContext(t.Context(), `SELECT args_preview_json FROM tool_jobs WHERE job_id = $1`, job.ID).Scan(&stored); err != nil || stored.Valid {
			t.Fatalf("preview persisted after approval=%v err=%v", stored.Valid, err)
		}
	})
}

func TestPendingJobCount(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		now := time.Now().UTC()
		otherDeviceToken, err := db.CreateDeviceOwned(ctx, "other-device", "Other device", base.OwnerUserID)
		testutil.NoError(t, err)
		otherGrant := jobTestToken(t, db, base.OwnerUserID, base.UserEpoch)
		for i := 0; i < 102; i++ {
			input := testJob(base, JobPendingApproval)
			if i%2 == 0 {
				input.GrantID, input.ClientID = otherGrant.GrantID, PATClientPrefix+otherGrant.ID
				input.DeviceID, input.DeviceTokenHash = "other-device", deviceTokenHash(otherDeviceToken)
			}
			mustCreateJob(t, db, input, jobOptions())
		}
		expired := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		atDeadline := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		missingDeadline := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		queued := mustCreateJob(t, db, testJob(base, JobQueued), jobOptions())
		denied := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		mustTerminateJob(t, db, denied, JobDenied, "")
		for _, item := range []struct {
			id       string
			deadline any
		}{
			{expired.ID, now.Add(-time.Nanosecond).UnixNano()},
			{atDeadline.ID, now.UnixNano()},
			{missingDeadline.ID, nil},
			{queued.ID, now.Add(time.Hour).UnixNano()},
			{denied.ID, now.Add(time.Hour).UnixNano()},
		} {
			mustExec(t, db.db, `UPDATE tool_jobs SET approval_expires_at = $1 WHERE job_id = $2`, item.deadline, item.id)
		}
		conn, err := db.db.Conn(ctx)
		testutil.NoError(t, err)
		count, err := pendingJobCountAt(ctx, conn, now, "")
		conn.Close()
		testutil.Requiref(t, err == nil && count == 102, "unexpired pending count=%d err=%v", count, err)
		if count, err := db.PendingJobCount(ctx); err != nil || count != 102 {
			t.Fatalf("current pending count=%d err=%v", count, err)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if count, err := db.PendingJobCount(canceled); count != 0 || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled pending count=%d err=%v", count, err)
		}
	})
}

func TestPendingJobCountUsesTimeAfterConnectionWait(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		job := mustCreateJob(t, db, testJob(base, JobPendingApproval), jobOptions())
		setJobApprovalDeadline(t, db.db, job.ID, time.Now().Add(75*time.Millisecond))
		db.db.SetMaxOpenConns(1)
		conn, err := db.db.Conn(ctx)
		testutil.NoError(t, err)
		defer conn.Close()
		type countResult struct {
			count int
			err   error
		}
		result := make(chan countResult, 1)
		go func() {
			count, err := db.PendingJobCount(ctx)
			result <- countResult{count, err}
		}()
		select {
		case got := <-result:
			t.Fatalf("count did not wait for the connection: %+v", got)
		case <-time.After(150 * time.Millisecond):
		}
		testutil.NoError(t, conn.Close())
		select {
		case got := <-result:
			testutil.Requiref(t, got.err == nil && got.count == 0, "count after expiry while waiting: %+v", got)
		case <-time.After(time.Second):
			t.Fatal("count did not finish after releasing the connection")
		}
	})
}

func TestJobNULJSONRoundTrip(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := context.Background()
		input := testJob(base, JobPendingApproval)
		input.ArgsJSON = json.RawMessage(`{"key\u0000name":"before\u0000after","literal":"\\u0000"}`)
		job := mustCreateJob(t, db, input, jobOptions())
		preview, err := db.PendingJobPreviews(ctx, 1024)
		if err != nil || len(preview) != 1 || preview[0].ArgsTruncated || !equalJobJSON(preview[0].ArgsJSON, input.ArgsJSON) {
			t.Fatalf("NUL approval preview: %+v (%v)", preview, err)
		}
		mustApproveJob(t, db, job)
		started, err := db.StartJob(ctx, job.ID, job.DeviceID, 1)
		if err != nil || !equalJobJSON(started.ArgsJSON, input.ArgsJSON) {
			t.Fatalf("NUL arguments did not round trip: %q (%v)", started.ArgsJSON, err)
		}
		result := json.RawMessage(`{"text":"before\u0000after","literal":"\\u0000"}`)
		if _, changed, err := db.CompleteJob(ctx, job.ID, completionForJob(started, JobSucceeded, result)); err != nil || !changed {
			t.Fatalf("complete changed=%v err=%v", changed, err)
		}
		got, err := db.GetJob(ctx, job.ID, true)
		if err != nil || !equalJobJSON(got.ResultJSON, result) {
			t.Fatalf("NUL result did not round trip: %q (%v)", got.ResultJSON, err)
		}
		var args string
		var pendingPreview sql.NullString
		if err := db.db.QueryRowContext(ctx, `SELECT args_json, args_preview_json FROM tool_jobs WHERE job_id = $1`, job.ID).Scan(&args, &pendingPreview); err != nil || args != "{}" || pendingPreview.Valid {
			t.Fatalf("NUL args not purged: %q preview=%v err=%v", args, pendingPreview.Valid, err)
		}
	})
}

func TestJobJSONTextEdgeCases(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		cases := []json.RawMessage{
			json.RawMessage(`{"value":1e1000000}`),
			json.RawMessage(`{"value":"\ud800"}`),
			json.RawMessage(`{"nested":` + strings.Repeat("[", 140) + `0` + strings.Repeat("]", 140) + `}`),
		}
		for _, args := range cases {
			input := testJob(base, JobQueued)
			input.ArgsJSON = args
			job := mustCreateJob(t, db, input, jobOptions())
			started, err := db.StartJob(context.Background(), job.ID, job.DeviceID, len(cases))
			if err != nil || string(started.ArgsJSON) != string(args) {
				t.Fatalf("JSON edge case did not round trip: %q (%v)", started.ArgsJSON, err)
			}
			result := append(json.RawMessage(`{"text":"`), 0xff, 0xfe)
			result = append(result, '"', '}')
			finished, changed, err := db.CompleteJob(t.Context(), job.ID, completionForJob(started, JobSucceeded, result))
			if err != nil || !changed || string(finished.ResultJSON) != `{"text":"�"}` || finished.ResultBytes != int64(len(finished.ResultJSON)) {
				t.Fatalf("result sanitization: %q changed=%v err=%v", finished.ResultJSON, changed, err)
			}
		}
		unsafe := testJob(base, JobPendingApproval)
		unsafe.ArgsShapeJSON = json.RawMessage(`{"secret-key":1}`)
		if _, _, err := db.CreateJob(context.Background(), unsafe, jobOptions()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted unsafe shape field: %v", err)
		}
	})
}
