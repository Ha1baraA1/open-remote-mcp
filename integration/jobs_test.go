package integration

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

// productJobFixture uses the same real Hub, Agent, OAuth grants and database as
// TestProduct. It keeps track of the current Hub and Agent through restarts.
type productJobFixture struct {
	client                        *http.Client
	base, consoleBase, adminBase  string
	access, otherAccess, clientID string
	workspace, agentPath          string
	hub, agent                    *process
	agentToken                    string
	startHub                      func(*testing.T) *process
	collector                     *traceCollector
	owner                         *testing.T
}

type jobEvent struct {
	Seq    int64  `json:"seq"`
	Stream string `json:"stream"`
	Chunk  string `json:"chunk"`
}

type jobView struct {
	Job             mcpJob     `json:"job"`
	Events          []jobEvent `json:"events"`
	EventsTruncated bool       `json:"events_truncated"`
	LastSeq         int64      `json:"last_seq"`
	Generation      string     `json:"stream_generation"`
}

type mcpJob struct {
	ID             string                `json:"job_id"`
	Status         store.JobStatus       `json:"status"`
	ApprovalSource device.ApprovalSource `json:"approval_source"`
	TimeoutSeconds int                   `json:"timeout_seconds"`
	StartedAt      *time.Time            `json:"started_at"`
	ElapsedMS      *int64                `json:"elapsed_ms"`
	LastOutputAt   *time.Time            `json:"last_output_at"`
	FinishedAt     *time.Time            `json:"finished_at"`
	ExecMS         *int64                `json:"exec_ms"`
	IsError        bool                  `json:"is_error"`
	ErrorCode      string                `json:"error_code"`
	ExitCode       *int                  `json:"exit_code"`
	ResultJSON     json.RawMessage       `json:"result"`
}

func callJob(t *testing.T, client *http.Client, base, access string, id int, name string, args map[string]any) jobView {
	t.Helper()
	result, err := callTool(t.Context(), client, base, access, id, name, args)
	var view jobView
	if err != nil || result.IsError || json.Unmarshal(result.Structured, &view) != nil || view.Job.ID == "" {
		t.Fatalf("%s: %s (%v)", name, result.Structured, err)
	}
	if name == "get_job" && view.Job.Status.Terminal() {
		var raw struct{ Job map[string]json.RawMessage }
		testutil.NoError(t, json.Unmarshal(result.Structured, &raw))
		for _, field := range []string{"grant_id", "client_id", "owner_user_id", "approved_by", "args_json"} {
			if _, ok := raw.Job[field]; ok {
				t.Errorf("get_job exposed internal field %q", field)
			}
		}
	}
	return view
}

func submitPendingJob(t *testing.T, client *http.Client, base, access string, id int, args map[string]any) string {
	t.Helper()
	job := callJob(t, client, base, access, id, "submit_job", args).Job
	if job.Status != store.JobPendingApproval {
		t.Fatalf("expected pending job, got %s", job.Status)
	}
	return job.ID
}

func (f *productJobFixture) submit(t *testing.T, access, command string, extra map[string]any) jobView {
	t.Helper()
	args := map[string]any{
		"device": "agent1", "tool": "run_command", "arguments": map[string]any{"command": command},
	}
	maps.Copy(args, extra)
	return callJob(t, f.client, f.base, access, 2100, "submit_job", args)
}

func (f *productJobFixture) get(t *testing.T, id string, since int64) jobView {
	t.Helper()
	return callJob(t, f.client, f.base, f.access, 2100, "get_job", map[string]any{"job_id": id, "since_seq": since, "include_result": true})
}

func (f *productJobFixture) waitJob(t *testing.T, id string, ready func(jobView) bool) jobView {
	t.Helper()
	var view jobView
	waitFor(t, f.hub, func() bool {
		view = callJob(t, f.client, f.base, f.access, 2100, "get_job", map[string]any{
			"job_id": id, "since_seq": view.LastSeq, "wait_seconds": 2,
		})
		if ready(view) {
			return true
		}
		if view.Job.Status.Terminal() {
			t.Fatalf("job %s reached an unexpected terminal state: %+v", id, view.Job)
		}
		return false
	})
	return view
}

func (f *productJobFixture) waitStatus(t *testing.T, id string, status store.JobStatus) jobView {
	t.Helper()
	return f.waitJob(t, id, func(view jobView) bool { return view.Job.Status == status })
}

type approval struct {
	ID, DeviceID, ToolName, Arguments, Mode string
	CredentialBound                         bool
	Scope                                   struct{ Workspace, AllowedRootsSHA256 string }
}

type approvalQueue struct{ Approvals []approval }

func (f *productJobFixture) approval(t *testing.T, id, command string) {
	t.Helper()
	var queue approvalQueue
	body := readConsoleJSON(t, f.client, f.consoleBase, "/api/approvals", &queue)
	if !slices.ContainsFunc(queue.Approvals, func(a approval) bool {
		return a.ID == id && a.DeviceID == "agent1" && a.ToolName == "run_command" && a.Mode == "async" &&
			a.Scope.Workspace == f.workspace && len(a.Scope.AllowedRootsSHA256) == 64 &&
			strings.Contains(a.Arguments, command) && strings.Contains(a.Arguments, "async-approval-secret")
	}) {
		t.Fatalf("persisted async approval missing from Console: %s", body)
	}
}

func (f *productJobFixture) policy(t *testing.T, mode string, confirm bool) {
	t.Helper()
	putConsolePolicy(t, f.client, f.consoleBase, "agent1", "run_command", mode, proxyConsoleHeaders(confirm))
}

type consoleJobView struct {
	ID             string                `json:"id"`
	Status         store.JobStatus       `json:"status"`
	OwnerUserID    string                `json:"ownerUserId"`
	ApprovalSource device.ApprovalSource `json:"approvalSource"`
}

func (f *productJobFixture) exercise(t *testing.T) {
	t.Helper()
	f.policy(t, "ask", false)
	const approvedCommand = "sleep 10; printenv MCP_INTEGRATION_VALUE"
	env := map[string]string{"MCP_INTEGRATION_VALUE": "async-approval-secret"}
	options := map[string]any{
		"timeout_seconds": json.Number("9.0e1"), "wait_seconds": json.Number("0.0"), "idempotency_key": "approval-retry",
		"arguments": map[string]any{"command": approvedCommand, "timeout_seconds": json.Number("60.0"), "env": env},
	}
	approved := f.submit(t, f.access, approvedCommand, options)
	if !strings.HasPrefix(approved.Job.ID, "job_") || approved.Job.Status != store.JobPendingApproval {
		t.Fatalf("submit did not create a persistent approval: %+v", approved.Job)
	}

	// The same OAuth client and owner use distinct grants.
	expectToolFailure(t, f.client, f.base, f.otherAccess, 2102, "get_job", map[string]any{"job_id": approved.Job.ID}, "")

	// Approval and its arguments must survive a process restart, independently
	// of the old in-memory queue and WebSocket connection.
	f.hub.stop()
	f.hub = f.startHub(t)
	waitFor(t, f.agent, func() bool { return deviceOnline(f.client, f.base, f.access, "agent1", true) })
	// Equivalent numeric spellings must identify the same persisted submission.
	options["timeout_seconds"] = 90
	options["arguments"] = map[string]any{"command": approvedCommand, "timeout_seconds": 60, "env": env}
	if retry := f.submit(t, f.access, approvedCommand, options); retry.Job.ID != approved.Job.ID || retry.Job.Status != store.JobPendingApproval {
		t.Fatalf("submission retry after restart did not recover the pending job: %+v", retry.Job)
	}
	f.approval(t, approved.Job.ID, approvedCommand)
	expectConsoleJSON(t, f.client, http.MethodPost, f.consoleBase, "/api/approvals/"+approved.Job.ID+"/resolve",
		map[string]string{"decision": "approve"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	completed := f.waitStatus(t, approved.Job.ID, store.JobSucceeded)
	if !strings.Contains(string(completed.Job.ResultJSON), "async-approval-secret") || completed.Job.StartedAt == nil ||
		completed.Job.FinishedAt == nil || completed.Job.TimeoutSeconds != 90 || completed.Job.ApprovalSource != device.ApprovalHuman {
		t.Fatalf("approved command did not produce a durable result: %+v", completed.Job)
	}
	var detail struct {
		Job    consoleJobView  `json:"job"`
		Result json.RawMessage `json:"result"`
	}
	readConsoleJSON(t, f.client, f.consoleBase, "/api/jobs/"+approved.Job.ID, &detail)
	if detail.Job.ID != approved.Job.ID || detail.Job.Status != store.JobSucceeded || detail.Job.ApprovalSource != device.ApprovalHuman ||
		detail.Job.OwnerUserID == "" || !strings.Contains(string(detail.Result), "async-approval-secret") {
		t.Fatalf("Console job detail omitted the durable result: %+v", detail)
	}
	waitFor(t, f.hub, func() bool {
		status, _, body, err := do(f.client, http.MethodGet, f.adminBase+"/metrics", nil, nil)
		return err == nil && status == http.StatusOK && slices.Contains(strings.Split(string(body), "\n"), `remote_mcp_jobs_completed_total{status="succeeded"} 1`)
	})
	execution := f.collector.checkWorkflow(t, approved.Job.ID, *completed.Job.StartedAt, *completed.Job.FinishedAt, "async-approval-secret", f.workspace)
	checkJobAudit(t, f.hub.logs.String(), approved.Job.ID, detail.Job.OwnerUserID, execution, "async-approval-secret", f.workspace, f.access)
	checkExecutionMetric(t, f.client, f.adminBase, "async", "run_command", "none", "ok", 1)

	revokedID := f.checkRevokedApproval(t)
	f.policy(t, "allow", true)
	f.checkJobFailureTraces(t)
	f.checkStreamingReconnect(t)
	cancelledID := f.checkRunningCancellation(t)
	var list struct{ Jobs []consoleJobView }
	readConsoleJSON(t, f.client, f.consoleBase, "/api/jobs?device=agent1&status=succeeded,denied", &list)
	got := make(map[string]store.JobStatus, len(list.Jobs))
	for _, job := range list.Jobs {
		if job.Status != store.JobSucceeded && job.Status != store.JobDenied {
			t.Errorf("multi-status Console filter returned %s (%s)", job.ID, job.Status)
		}
		got[job.ID] = job.Status
	}
	if got[approved.Job.ID] != store.JobSucceeded || got[revokedID] != store.JobDenied || got[cancelledID] != "" {
		t.Fatalf("multi-status Console filter omitted a requested job or returned the cancelled job: %v", got)
	}
	f.policy(t, "", true)
}

func (f *productJobFixture) checkJobFailureTraces(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		command, source, reason, code string
		arguments                     map[string]any
		exitCode                      *int
	}{
		{"exit 7", "command", "nonzero_exit", "nonzero_exit", nil, new(7)},
		{"sleep 3", "command", "timeout", "command_timeout", map[string]any{
			"timeout_seconds": 5, "arguments": map[string]any{"command": "sleep 3", "timeout_seconds": 1},
		}, nil},
		{"sleep 3", "executor", "timeout", "timeout", map[string]any{"timeout_seconds": 1}, nil},
	} {
		t.Run(tc.code, func(t *testing.T) {
			submitted := f.submit(t, f.access, tc.command, tc.arguments)
			job := f.waitStatus(t, submitted.Job.ID, store.JobFailed).Job
			if job.ErrorCode != tc.code || tc.exitCode != nil && (job.ExitCode == nil || *job.ExitCode != *tc.exitCode) {
				t.Fatalf("unexpected command job: %+v", job)
			}
			waitFor(t, f.hub, func() bool {
				span := findSpan(f.collector.snapshot(), "job.execute", "mcp.job.id", job.ID)
				if span == nil {
					return false
				}
				checkResultAttributes(t, span, tc.source, tc.reason)
				checkProcessTiming(t, span, 0)
				if tc.exitCode != nil && traceAttr(span, "mcp.exit_code").GetIntValue() != int64(*tc.exitCode) {
					t.Fatalf("job span omitted exit code %d", *tc.exitCode)
				}
				return true
			})
			checkExecutionMetric(t, f.client, f.adminBase, "async", "run_command", tc.source, tc.reason, 1)
		})
	}
}

func (f *productJobFixture) checkRevokedApproval(t *testing.T) string {
	t.Helper()
	flow := beginAuthorization(t, f.client, f.base, f.clientID, "async-revocation")
	revoked := flow.finishOIDC(t, productProviderID)
	claims := readAccessClaims(t, revoked.Access)
	const command = "printf revoked-secret > async-revoked-executed"
	job := f.submit(t, revoked.Access, command, nil)
	if job.Job.Status != store.JobPendingApproval {
		t.Fatalf("grant revocation setup: %+v", job.Job)
	}
	expectConsoleJSON(t, f.client, http.MethodDelete, f.consoleBase, "/api/grants/"+claims.GrantID, nil,
		proxyConsoleHeaders(false), http.StatusOK, nil)
	var detail struct{ Job consoleJobView }
	waitFor(t, f.hub, func() bool {
		readConsoleJSON(t, f.client, f.consoleBase, "/api/jobs/"+job.Job.ID, &detail)
		return detail.Job.Status == store.JobDenied
	})
	expectConsoleProblem(t, f.client, http.MethodPost, f.consoleBase, "/api/approvals/"+job.Job.ID+"/resolve",
		map[string]string{"decision": "approve"}, proxyConsoleHeaders(false), http.StatusNotFound, "approval_unavailable")
	if _, err := os.Stat(filepath.Join(f.workspace, "async-revoked-executed")); !os.IsNotExist(err) {
		t.Fatalf("revoked job executed or marker could not be checked: %v", err)
	}
	return job.Job.ID
}

func (f *productJobFixture) waitAgentJobFinished(t *testing.T, id string) {
	t.Helper()
	waitFor(t, f.agent, func() bool {
		for _, line := range strings.Split(f.agent.logs.String(), "\n") {
			var record struct {
				Message string `json:"msg"`
				JobID   string `json:"job_id"`
			}
			if json.Unmarshal([]byte(line), &record) == nil && record.Message == "agent job execution" && record.JobID == id {
				return true
			}
		}
		return false
	})
}

func (f *productJobFixture) waitStdout(t *testing.T, id, marker string) jobView {
	t.Helper()
	return f.waitJob(t, id, func(view jobView) bool {
		return view.Job.Status == store.JobRunning && slices.ContainsFunc(view.Events, func(event jobEvent) bool {
			return event.Stream == "stdout" && strings.Contains(event.Chunk, marker)
		})
	})
}

func (f *productJobFixture) checkJobResume(t *testing.T) {
	t.Helper()
	f.policy(t, "allow", true)
	defer f.policy(t, "", true)
	const command = `printf x >> resume-runs
echo before
while [ ! -f resume-release ]; do sleep 0.1; done
echo after
while [ ! -f resume-finish ]; do sleep 0.1; done`
	args := map[string]any{
		"device": "agent1", "tool": "run_command", "arguments": map[string]any{"command": command},
		"idempotency_key": "disconnect-retry", "wait_seconds": 30,
	}
	ctx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	done := startToolCall(ctx, f.client, f.base, f.access, 2110, "submit_job", args)

	// Observe the persisted job and its cursor before dropping the still-pending HTTP request.
	var active struct{ Jobs []mcpJob }
	waitFor(t, f.hub, func() bool {
		list, err := callTool(t.Context(), f.client, f.base, f.access, 2111, "list_jobs", map[string]any{"device": "agent1", "status": "running"})
		if err != nil || list.IsError || json.Unmarshal(list.Structured, &active) != nil {
			t.Fatalf("list running jobs: %s (%v)", list.Structured, err)
		}
		return len(active.Jobs) == 1
	})
	before := f.waitStdout(t, active.Jobs[0].ID, "before")
	disconnect()
	if got := <-done; got.err == nil || !strings.Contains(got.err.Error(), context.Canceled.Error()) {
		t.Fatalf("expected a disconnected submission: %s (%v)", got.result.Structured, got.err)
	}

	args["wait_seconds"] = 0
	retry := callJob(t, f.client, f.base, f.access, 2112, "submit_job", args)
	if retry.Job.ID != before.Job.ID || retry.Job.Status != store.JobRunning {
		t.Fatalf("retry did not recover the running job: %+v", retry.Job)
	}
	testutil.NoError(t, os.WriteFile(filepath.Join(f.workspace, "resume-release"), nil, 0600))
	after := callJob(t, f.client, f.base, f.access, 2113, "get_job", map[string]any{
		"job_id": retry.Job.ID, "stream_generation": before.Generation, "since_seq": before.LastSeq, "wait_seconds": 25,
	})
	var stdout strings.Builder
	for _, event := range after.Events {
		if event.Stream == "stdout" {
			stdout.WriteString(event.Chunk)
		}
	}
	if after.EventsTruncated || after.Generation != before.Generation || after.LastSeq <= before.LastSeq || stdout.String() != "after\n" {
		t.Fatalf("resumed job lost or replayed output: %+v", after)
	}
	testutil.NoError(t, os.WriteFile(filepath.Join(f.workspace, "resume-finish"), nil, 0600))
	completed := f.waitStatus(t, before.Job.ID, store.JobSucceeded)
	var result struct{ Value struct{ Stdout string } }
	testutil.NoError(t, json.Unmarshal(completed.Job.ResultJSON, &result))
	testutil.Requiref(t, result.Value.Stdout == "before\nafter\n", "incomplete result: %s", completed.Job.ResultJSON)
	runs, err := os.ReadFile(filepath.Join(f.workspace, "resume-runs"))
	testutil.NoError(t, err)
	testutil.Requiref(t, string(runs) == "x", "job executed %d times", len(runs))
}

func (f *productJobFixture) checkStreamingReconnect(t *testing.T) {
	t.Helper()
	const command = "printf stream-before-outage; while [ ! -f async-release ]; do sleep 0.1; done; printf stream-after-outage; : > async-finished"
	job := f.submit(t, f.access, command, map[string]any{"timeout_seconds": 120})
	streamed := f.waitStdout(t, job.Job.ID, "stream-before-outage")
	if streamed.LastSeq <= 0 || streamed.Generation == "" || streamed.Job.ElapsedMS == nil || *streamed.Job.ElapsedMS < 0 || streamed.Job.LastOutputAt == nil {
		t.Fatalf("streaming event missing cursor or activity: %+v", streamed)
	}
	cursor := map[string]any{
		"job_id": job.Job.ID, "stream_generation": streamed.Generation,
		"since_seq": json.Number(strconv.FormatInt(streamed.LastSeq, 10) + "0e-1"),
	}
	resumed := callJob(t, f.client, f.base, f.access, 2100, "get_job", cursor)
	if resumed.EventsTruncated || resumed.Generation != streamed.Generation || resumed.LastSeq < streamed.LastSeq ||
		slices.ContainsFunc(resumed.Events, func(event jobEvent) bool { return event.Seq <= streamed.LastSeq }) {
		t.Fatalf("get_job lost its exact cursor: %+v", resumed)
	}
	f.hub.stop()
	testutil.NoError(t, os.WriteFile(filepath.Join(f.workspace, "async-release"), nil, 0600))
	waitFor(t, f.agent, func() bool { _, err := os.Stat(filepath.Join(f.workspace, "async-finished")); return err == nil })
	// The Agent emits this audit record only after buffering the unacknowledged
	// result. Wait for it with the Hub down to exercise the resend path.
	f.waitAgentJobFinished(t, job.Job.ID)
	f.hub = f.startHub(t)
	waitFor(t, f.agent, func() bool { return deviceOnline(f.client, f.base, f.access, "agent1", true) })
	completed := f.waitStatus(t, job.Job.ID, store.JobSucceeded)
	if !strings.Contains(string(completed.Job.ResultJSON), "stream-before-outage") || !strings.Contains(string(completed.Job.ResultJSON), "stream-after-outage") {
		t.Fatalf("reconnected Agent did not recover the complete result: %s", completed.Job.ResultJSON)
	}
	// Sequence numbers can repeat after restart. Check the gap from the start, then resume with the full cursor.
	afterRestart := f.get(t, job.Job.ID, 0)
	testutil.Requiref(t, afterRestart.EventsTruncated, "get_job did not report the lost pre-restart event buffer: %+v", afterRestart)
	reset := callJob(t, f.client, f.base, f.access, 2100, "get_job", cursor)
	if !reset.EventsTruncated || reset.Generation == "" || reset.Generation == streamed.Generation {
		t.Fatalf("get_job did not report the stream generation change: %+v", reset)
	}
}

func (f *productJobFixture) checkRunningCancellation(t *testing.T) string {
	t.Helper()
	const command = "trap 'printf terminated > async-cancel-signal; exit 0' TERM; printf cancel-ready; while :; do sleep 1; done"
	job := f.submit(t, f.access, command, map[string]any{"timeout_seconds": 120})
	f.waitStdout(t, job.Job.ID, "cancel-ready")
	cancelled := callJob(t, f.client, f.base, f.access, 2100, "cancel_job", map[string]any{"job_id": job.Job.ID})
	if cancelled.Job.Status != store.JobCancelled {
		t.Fatalf("cancel_job did not cancel running job: %+v", cancelled.Job)
	}
	waitFor(t, f.agent, func() bool { _, err := os.Stat(filepath.Join(f.workspace, "async-cancel-signal")); return err == nil })
	f.waitAgentJobFinished(t, job.Job.ID)
	if view := f.get(t, job.Job.ID, 0); view.Job.Status != store.JobCancelled {
		t.Fatalf("late Agent result changed cancelled status: %+v", view.Job)
	}
	return job.Job.ID
}
