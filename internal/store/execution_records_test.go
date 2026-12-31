package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestJobCompletionPurgesArgsButRetainsTargetSummaryForOwnerOnly(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		input := base
		input.Status = JobQueued
		input.ToolName = device.ToolRunCommand
		input.ArgsJSON = json.RawMessage(`{"cwd":"srv/api","command":"go test ./... --token=top-secret-token","stdin":"secret-stdin"}`)
		created := mustCreateJob(t, db, input, jobOptions())
		wantSummary := `[srv/api] go test ./... --token=[redacted]`
		if created.TargetSummary != wantSummary {
			t.Fatalf("created TargetSummary = %q, want %q", created.TargetSummary, wantSummary)
		}
		started, err := db.StartJob(ctx, created.ID, created.DeviceID, 1)
		testutil.NoError(t, err)
		result := json.RawMessage(`{"stdout":"PASS\n","stderr":"","exit_code":0}`)
		finished, changed, err := db.CompleteJob(ctx, created.ID, completionForJob(started, JobSucceeded, result))
		testutil.Requiref(t, err == nil && changed, "CompleteJob changed=%v err=%v", changed, err)
		if finished.TargetSummary != wantSummary {
			t.Fatalf("finished TargetSummary = %q, want %q", finished.TargetSummary, wantSummary)
		}
		var rawArgs, storedSummary string
		testutil.NoError(t, db.db.QueryRowContext(ctx, `SELECT args_json, target_summary FROM tool_jobs WHERE job_id = $1`, created.ID).Scan(&rawArgs, &storedSummary))
		if rawArgs != "{}" || storedSummary != wantSummary {
			t.Fatalf("terminal storage args=%q target_summary=%q", rawArgs, storedSummary)
		}

		ownerPage, err := db.ListExecutions(ctx, ExecutionFilter{Mode: ExecutionAll, OwnerUserID: base.OwnerUserID, Limit: 10})
		testutil.NoError(t, err)
		if len(ownerPage.Records) != 1 || ownerPage.Records[0].TargetSummary != wantSummary {
			t.Fatalf("owner ListExecutions = %+v", ownerPage.Records)
		}

		auditPage, err := db.ListExecutions(ctx, ExecutionFilter{Mode: ExecutionAll, Audit: true, OwnerUserID: base.OwnerUserID, Limit: 10})
		testutil.NoError(t, err)
		if len(auditPage.Records) != 1 || auditPage.Records[0].TargetSummary != "" {
			t.Fatalf("audit ListExecutions leaked TargetSummary: %+v", auditPage.Records)
		}
	})
}

func TestExecutionPagesLocateMatchesWithinCurrentScope(t *testing.T) {
	db := postgresTestStore(t)
	base := prepareJobTestStore(t, db)
	ctx := t.Context()
	now := time.Now()
	call := ToolCall{
		OwnerUserID: base.OwnerUserID, DeviceID: base.DeviceID, ToolName: "read_file",
		ClientID: base.ClientID, GrantID: base.GrantID, AuthType: base.AuthType,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		ResultJSON: json.RawMessage(`{"value":"result text"}`),
	}
	// Identical timestamps exercise the ID tie-break across page boundaries.
	for i := 1; i <= 104; i++ {
		call.ID = fmt.Sprintf("call_%03d", 105-i)
		call.RequestID = fmt.Sprintf("request-%03d", i)
		call.TargetSummary = fmt.Sprintf("src/module-%03d/config.go", i)
		if i == 101 {
			call.TargetSummary = strings.Repeat("目录/", 65) + "module-101/" + strings.Repeat("src/", 80) + "final.go"
		}
		call.DurationMS = int64(i - 1)
		testutil.NoError(t, db.InsertToolCall(ctx, call))
	}
	filter := ExecutionFilter{OwnerUserID: base.OwnerUserID, Mode: ExecutionAll, Page: 1, Limit: 20}
	read := func() ExecutionPage {
		t.Helper()
		page, err := db.ListExecutions(ctx, filter)
		testutil.NoError(t, err)
		return page
	}
	first := read()
	if first.Total != 104 || first.Page != 1 || len(first.Records) != 20 ||
		first.Records[0].ID != "call_104" || first.Records[19].ID != "call_085" || first.NextCursor != "" {
		t.Fatalf("unexpected first page: %+v", first)
	}
	filter.Page = 2
	next := read()
	testutil.Requiref(t, next.Records[0].ID == "call_084", "next page started at %s", next.Records[0].ID)
	filter.Sort = ExecutionDurationDesc
	if second := read(); second.Records[0].DurationMS != 83 || second.Records[19].DurationMS != 64 {
		t.Fatalf("duration order must precede pagination: %+v", second)
	}
	filter.Sort = ExecutionCreatedDesc
	filter.Query = "MODULE-101"
	found := read()
	if found.Total != 1 || found.Page != 1 || len(found.Records) != 1 || found.Records[0].ID != "call_004" ||
		!strings.HasPrefix(found.Records[0].TargetSummary, "目录/") || !strings.HasSuffix(found.Records[0].TargetSummary, "final.go") ||
		!strings.Contains(found.Records[0].TargetSummary, "…") {
		t.Fatalf("full-summary search or list preview changed: %+v", found)
	}
	filter.Query = ""
	filter.Anchor = found.Records[0].ID
	for _, c := range []struct{ size, page int }{{20, 6}, {50, 3}, {100, 2}} {
		filter.Limit = c.size
		got := read()
		if got.Total != 104 || got.Page != c.page || len(got.Records) != 4 || got.Records[0].ID != filter.Anchor {
			t.Fatalf("limit %d did not keep record 101 on page %d: %+v", c.size, c.page, got)
		}
	}
	filter.Limit, filter.Page, filter.Anchor = 20, 99, "call_missing"
	if last := read(); last.Page != 6 || len(last.Records) != 4 {
		t.Fatalf("removed anchor did not clamp to last page: %+v", last)
	}
	filter.Page, filter.Anchor = 1, "call_085"
	call.ID, call.RequestID, call.CreatedAt = "call_new", "new", now.Add(time.Second)
	testutil.NoError(t, db.InsertToolCall(ctx, call))
	if refreshed := read(); refreshed.Total != 105 || refreshed.Page != 2 || refreshed.Records[0].ID != filter.Anchor {
		t.Fatalf("refresh did not follow record 20 to page 2: %+v", refreshed)
	}
	filter.Sort = ExecutionCreatedAsc
	if reverse := read(); reverse.Page != 5 || reverse.Records[4].ID != filter.Anchor {
		t.Fatalf("anchor rank ignored ascending sort: %+v", reverse)
	}
	for _, q := range []string{"result text", "module-%", "module_101"} {
		filter.Query = q
		if empty := read(); empty.Total != 0 || empty.Page != 1 || len(empty.Records) != 0 {
			t.Fatalf("unexpected search result for %q: %+v", q, empty)
		}
	}
	filter.Query = "job TEST token"
	if named := read(); named.Total != 105 {
		t.Fatalf("PAT name matched %d records", named.Total)
	}
}

func TestExecutionPageSnapshotDuringConcurrentInserts(t *testing.T) {
	db := postgresTestStore(t)
	base := prepareJobTestStore(t, db)
	ctx := t.Context()
	now := time.Now()
	insert := func(i int) error {
		return db.InsertToolCall(ctx, ToolCall{
			ID: fmt.Sprintf("call_%03d", i), RequestID: fmt.Sprintf("req_%03d", i),
			OwnerUserID: base.OwnerUserID, DeviceID: base.DeviceID, ToolName: base.ToolName,
			ClientID: base.ClientID, GrantID: base.GrantID, AuthType: base.AuthType,
			CreatedAt: now.Add(time.Duration(i)), ExpiresAt: now.Add(time.Hour),
		})
	}
	testutil.NoError(t, insert(0))
	var writes sync.WaitGroup
	writes.Go(func() {
		for i := 1; i <= 64; i++ {
			if err := insert(i); err != nil {
				t.Errorf("insert %d: %v", i, err)
				return
			}
		}
	})
	defer writes.Wait()
	// The first call remains last in every snapshot, including at a page boundary.
	f := ExecutionFilter{OwnerUserID: base.OwnerUserID, Mode: ExecutionSync, Page: 1, Limit: 20, Anchor: "call_000"}
	for range 20 {
		page, err := db.ListExecutions(ctx, f)
		testutil.NoError(t, err)
		n := len(page.Records)
		if n == 0 || page.Records[n-1].ID != f.Anchor || (page.Page-1)*f.Limit+n != page.Total {
			t.Fatalf("total, rank and rows came from different snapshots: %+v", page)
		}
	}
}

func TestAuditCompletionWindowPrecedesCountRankAndPage(t *testing.T) {
	db := postgresTestStore(t)
	base := prepareJobTestStore(t, db)
	other := otherJobOwner(t, db, base)
	ctx := t.Context()
	from := time.Now().Add(-time.Hour)
	to := from.Add(20 * time.Nanosecond)
	// The 21 in-scope jobs all started before the window. Its neighbors miss by one nanosecond.
	mustExec(t, db.db, `INSERT INTO tool_jobs (
		job_id, owner_user_id, device_id, tool_name, args_json, args_bytes, status, auth_type,
		grant_id, client_id, token_epoch, user_epoch, request_id, timeout_seconds, created_at, finished_at, expires_at, exec_ms)
		SELECT 'job_range_' || i, $1, $2, $3, '{}', 2, 'failed', $4,
			$5, $6, $7, $8, 'req_' || i, 60, $9::bigint - 1000 - i, $9::bigint + i - 1, $10, i
		FROM generate_series(0, 22) i`,
		base.OwnerUserID, base.DeviceID, base.ToolName, base.AuthType, base.GrantID, base.ClientID,
		base.TokenEpoch, base.UserEpoch, from.UnixNano(), to.Add(2*time.Hour).UnixNano())
	mustExec(t, db.db, `INSERT INTO tool_jobs (
		job_id, owner_user_id, device_id, tool_name, args_json, args_bytes, status, auth_type,
		grant_id, client_id, token_epoch, user_epoch, request_id, timeout_seconds, created_at, finished_at, expires_at)
		VALUES ('job_expired', $1, $2, $3, '{}', 2, 'failed', $4, $5, $6, $7, $8, 'expired', 60, $9, $9, $10),
			('job_other', $11, $12, $3, '{}', 2, 'cancelled', $4, $13, $14, $7, $8, 'other', 60, $9, $9, $15)`,
		base.OwnerUserID, base.DeviceID, base.ToolName, base.AuthType, base.GrantID, base.ClientID,
		base.TokenEpoch, base.UserEpoch, from.UnixNano(), to.Add(time.Second).UnixNano(),
		other.OwnerUserID, other.DeviceID, other.GrantID, other.ClientID, to.Add(2*time.Hour).UnixNano())
	f := ExecutionFilter{
		Audit: true, Mode: ExecutionAsync, Finished: &ExecutionFinishWindow{From: from, To: to},
		Page: 1, Limit: 20, Sort: ExecutionDurationAsc, Anchor: "job_range_21",
	}
	read := func() ExecutionPage {
		t.Helper()
		page, err := db.ListExecutions(ctx, f)
		testutil.NoError(t, err)
		return page
	}
	if got := read(); got.Total != 22 || got.Page != 2 || len(got.Records) != 2 ||
		got.Records[0].ID != f.Anchor || got.Records[1].ID != "job_other" {
		t.Fatalf("all owners, by duration: %+v", got)
	}
	f.Statuses, f.Query = []JobStatus{JobFailed}, "job_range"
	if got := read(); got.Total != 21 || got.Page != 2 || len(got.Records) != 1 || !got.Records[0].FinishedAt.Equal(to) {
		t.Fatalf("inclusive upper boundary: %+v", got)
	}
	f.Anchor, f.OwnerUserID = "job_range_22", base.OwnerUserID
	if got := read(); got.Total != 21 || got.Page != 1 || len(got.Records) != 20 || !got.Records[0].FinishedAt.Equal(from) {
		t.Fatalf("inclusive lower boundary or excluded anchor: %+v", got)
	}

	// The jobs finish in the opposite order to their creation, one nanosecond apart.
	for _, tc := range []struct {
		sort        ExecutionSort
		first, last string
	}{
		{"", "job_range_21", "job_range_1"},
		{"finished_desc", "job_range_21", "job_range_1"},
		{"finished_asc", "job_range_1", "job_range_21"},
	} {
		f.Sort, f.Anchor = tc.sort, ""
		if got := read(); got.Total != 21 || got.Page != 1 || len(got.Records) != 20 || got.Records[0].ID != tc.first {
			t.Fatalf("%q: first completion page starts with wrong record", tc.sort)
		}
		f.Anchor = tc.last
		if got := read(); got.Total != 21 || got.Page != 2 || len(got.Records) != 1 || got.Records[0].ID != tc.last {
			t.Fatalf("%q: wrong rank for %s", tc.sort, tc.last)
		}
	}

	// Clearing the dashboard interval must not revive expired jobs awaiting cleanup.
	mustExec(t, db.db, `UPDATE tool_jobs SET status = 'running', finished_at = NULL, expires_at = $1
		WHERE job_id = 'job_range_0'`, from.UnixNano())
	for _, mode := range []ExecutionMode{ExecutionAsync, ExecutionAll} {
		f = ExecutionFilter{Audit: true, Mode: mode, Page: 1, Limit: 20, Query: "job_expired"}
		if got := read(); got.Total != 0 || len(got.Records) != 0 {
			t.Fatalf("%s: expired job returned after clearing completion interval", mode)
		}
		f.Query = "job_range_0"
		if got := read(); got.Total != 1 || got.Records[0].Status != JobRunning {
			t.Fatalf("%s: active job lost before completion: %+v", mode, got)
		}
	}
}

func TestAuditDeviceGenerationBoundsSearchCountAndRank(t *testing.T) {
	db := postgresTestStore(t)
	base := prepareJobTestStore(t, db)
	ctx := t.Context()
	d, err := db.DeviceOwned(ctx, base.DeviceID, base.OwnerUserID)
	testutil.NoError(t, err)
	// Job 0 predates registration by one nanosecond but finishes in the requested window.
	mustExec(t, db.db, `INSERT INTO tool_jobs (
		job_id, owner_user_id, device_id, tool_name, args_json, args_bytes, status, auth_type,
		grant_id, client_id, token_epoch, user_epoch, request_id, timeout_seconds, created_at, finished_at, expires_at)
		SELECT 'job_device_' || i, $1, $2, $3, '{}', 2, 'failed', $4,
			$5, $6, $7, $8, 'req_' || i, 60, $9::bigint + i - 1, $9::bigint + 100 + i,
			CASE WHEN i=22 THEN $9::bigint + 200 ELSE $10::bigint END
		FROM generate_series(0, 22) i`,
		base.OwnerUserID, base.DeviceID, base.ToolName, base.AuthType, base.GrantID, base.ClientID,
		base.TokenEpoch, base.UserEpoch, d.CreatedAt.UnixNano(), d.CreatedAt.Add(time.Hour).UnixNano())
	f := ExecutionFilter{
		Audit: true, Mode: ExecutionAsync, Page: 1, Limit: 20, Sort: ExecutionFinishedAsc,
		OwnerUserID: d.OwnerUserID, DeviceID: d.ID, Generation: d.Generation,
		Finished: &ExecutionFinishWindow{From: d.CreatedAt, To: d.CreatedAt.Add(time.Microsecond)},
		Statuses: []JobStatus{JobFailed}, Query: base.ToolName, Anchor: "job_device_0",
	}
	page, err := db.ListExecutions(ctx, f)
	testutil.NoError(t, err)
	if page.Total != 21 || page.Page != 1 || len(page.Records) != 20 || page.Records[0].ID != "job_device_1" {
		t.Fatalf("device creation boundary: %+v", page)
	}
	f.Anchor = "job_device_21"
	page, err = db.ListExecutions(ctx, f)
	testutil.NoError(t, err)
	if page.Total != 21 || page.Page != 2 || len(page.Records) != 1 || page.Records[0].ID != f.Anchor {
		t.Fatalf("device-scoped rank: %+v", page)
	}
	for _, id := range []string{"job_device_0", "job_device_22"} {
		f.Query = id
		page, err = db.ListExecutions(ctx, f)
		testutil.NoError(t, err)
		testutil.Requiref(t, page.Total == 0 && len(page.Records) == 0, "search matched out-of-scope job %s", id)
	}
}

func TestExecutionDurationSortAcrossModes(t *testing.T) {
	db := postgresTestStore(t)
	base := prepareJobTestStore(t, db)
	ctx := t.Context()
	queued := mustCreateJob(t, db, base, jobOptions())
	completed := mustCreateJob(t, db, base, jobOptions())
	started, err := db.StartJob(ctx, completed.ID, completed.DeviceID, 1)
	testutil.NoError(t, err)
	result := completionForJob(started, JobSucceeded, json.RawMessage(`{"stdout":"ok"}`))
	result.ExecMS = new(int64(30))
	_, changed, err := db.CompleteJob(ctx, started.ID, result)
	testutil.NoError(t, err)
	testutil.Require(t, changed, "job did not complete")
	call := ToolCall{
		ID: "call_zero", RequestID: "zero", OwnerUserID: base.OwnerUserID, DeviceID: base.DeviceID,
		ToolName: base.ToolName, ClientID: base.ClientID, GrantID: base.GrantID, AuthType: base.AuthType,
		CreatedAt: queued.CreatedAt, ExpiresAt: queued.ExpiresAt,
	}
	testutil.NoError(t, db.InsertToolCall(ctx, call))
	call.ID, call.RequestID, call.DurationMS = "call_slow", "slow", 90
	testutil.NoError(t, db.InsertToolCall(ctx, call))
	for _, tc := range []struct {
		sort ExecutionSort
		want []string
	}{
		{ExecutionDurationAsc, []string{"call_zero", completed.ID, "call_slow", queued.ID}},
		{ExecutionDurationDesc, []string{"call_slow", completed.ID, "call_zero", queued.ID}},
	} {
		page, err := db.ListExecutions(ctx, ExecutionFilter{
			Mode: ExecutionAll, OwnerUserID: base.OwnerUserID, Page: 1, Limit: 20, Sort: tc.sort, Anchor: completed.ID,
		})
		testutil.NoError(t, err)
		testutil.Requiref(t, page.Total == 4 && len(page.Records) == 4, "unexpected page %+v", page)
		for i, want := range tc.want {
			testutil.Requiref(t, page.Records[i].ID == want, "%s row %d = %s, want %s", tc.sort, i, page.Records[i].ID, want)
		}
	}
}
