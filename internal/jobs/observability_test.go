package jobs

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestJobResultObservationsAndValidatedTimings(t *testing.T) {
	for _, tc := range []struct {
		name, tool, code string
		result           device.Result
		stats            *proto.ExecStats
		want             telemetry.Result
		process          *int64
	}{
		{name: "success with zero process time", tool: "run_command", result: device.Result{Value: "ok"}, stats: &proto.ExecStats{ExecMs: 12, ProcessMs: new(int64(0))}, want: telemetry.Result{Source: "none", Reason: "ok"}, process: new(int64(0))},
		{name: "nonzero", tool: "run_command", code: "nonzero_exit", result: device.Result{Value: "output", Meta: &device.ResultMeta{ExitCode: new(7), Truncated: true}}, stats: &proto.ExecStats{ExecMs: 12, ProcessMs: new(int64(10))}, want: telemetry.Result{Source: "command", Reason: "nonzero_exit"}, process: new(int64(10))},
		{name: "command timeout", tool: "run_command", code: "command_timeout", result: device.StatusFailure("command_timeout", "timeout"), want: telemetry.Result{Source: "command", Reason: "timeout"}},
		{name: "outer timeout", tool: "run_command", code: "timeout", result: device.StatusFailure("timeout", "timeout"), want: telemetry.Result{Source: "executor", Reason: "timeout"}},
		{name: "command failure", tool: "run_command", code: "command_failed", result: device.StatusFailure("command_failed", "failed"), want: telemetry.Result{Source: "executor", Reason: "command_failed"}},
		{name: "panic", tool: "read_file", code: "panic", result: device.StatusFailure("panic", "failed"), want: telemetry.Result{Source: "executor", Reason: "panic"}},
		{name: "executor cancellation", tool: "read_file", code: "cancelled", result: device.StatusFailure("cancelled", "cancelled"), want: telemetry.Result{Source: "executor", Reason: "cancelled"}},
		{name: "disabled agent tool", tool: "read_file", code: "denied", result: device.StatusFailure("denied", "tool is disabled on this Agent"), want: telemetry.Result{Source: "policy", Reason: "denied"}},
		{name: "unapproved context change", tool: "read_file", code: "tool_error", result: device.ApprovalScopeFailure(), want: telemetry.Result{Source: "executor", Reason: "tool_error"}},
		{name: "wrong tool command failure", tool: "read_file", code: "tool_error", result: device.StatusFailure("command_failed", "failed"), want: telemetry.Result{Source: "executor", Reason: "tool_error"}},
		{name: "wrong tool command timeout", tool: "read_file", code: "tool_error", result: device.StatusFailure("command_timeout", "failed"), want: telemetry.Result{Source: "executor", Reason: "tool_error"}},
		{name: "forged hub failure", tool: "read_file", code: "tool_error", result: device.StatusFailure("internal_error", "failed"), want: telemetry.Result{Source: "executor", Reason: "tool_error"}},
		{name: "missing nonzero exit", tool: "run_command", code: "tool_error", result: device.StatusFailure("nonzero_exit", "failed"), want: telemetry.Result{Source: "executor", Reason: "tool_error"}},
		{name: "negative process", tool: "run_command", result: device.Result{Value: "ok"}, stats: &proto.ExecStats{ExecMs: 12, ProcessMs: new(int64(-1))}, want: telemetry.Result{Source: "none", Reason: "ok"}},
		{name: "process exceeds execution", tool: "run_command", result: device.Result{Value: "ok"}, stats: &proto.ExecStats{ExecMs: 12, ProcessMs: new(int64(13))}, want: telemetry.Result{Source: "none", Reason: "ok"}},
		{name: "non-command process", tool: "read_file", result: device.Result{Value: "ok"}, stats: &proto.ExecStats{ExecMs: 12, ProcessMs: new(int64(10))}, want: telemetry.Result{Source: "none", Reason: "ok"}},
		{name: "busy has no execution timing", tool: "run_command", code: "busy", result: device.StatusFailure("busy", "busy"), stats: &proto.ExecStats{ExecMs: 12, ProcessMs: new(int64(10))}, want: telemetry.Result{Source: "executor", Reason: "busy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, transport, ctx, _ := fixture(t)
			var logs bytes.Buffer
			s.cfg.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			observer := &recordingJobObserver{}
			s.cfg.Observer = observer
			var persistErrors int
			s.cfg.OnResultPersistError = func() { persistErrors++ }
			recorder := tracetest.NewSpanRecorder()
			provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			defer provider.Shutdown(context.Background())
			ctx = telemetry.NewWithProvider(provider).Context(ctx)
			job := submitAndDispatch(t, s, ctx, tc.tool)
			for range 2 {
				testutil.Require(t, s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, tc.result, tc.stats), "result was not acknowledged")
			}
			stored, err := db.GetJob(ctx, job.ID, false)
			if err != nil || stored.ErrorCode != tc.code || (stored.ProcessMS == nil) != (tc.process == nil) ||
				tc.process != nil && *stored.ProcessMS != *tc.process {
				t.Fatalf("stored result: code=%q process=%v error=%v", stored.ErrorCode, stored.ProcessMS, err)
			}
			if len(observer.jobs) != 1 || observer.jobs[0].Result != tc.want || observer.jobs[0].Truncated != (tc.result.Meta != nil && tc.result.Meta.Truncated) || persistErrors != 0 {
				t.Fatalf("observations = %+v, persist errors = %d, want one %+v", observer.jobs, persistErrors, tc.want)
			}
			var audit map[string]any
			if err := json.Unmarshal(logs.Bytes(), &audit); err != nil {
				t.Fatalf("audit = %q: %v", logs.String(), err)
			}
			if audit["result_source"] != tc.want.Source || audit["result_reason"] != tc.want.Reason || (audit["agent_process_ms"] == nil) != (tc.process == nil) ||
				tc.process != nil && audit["agent_process_ms"] != float64(*tc.process) {
				t.Fatalf("audit = %v", audit)
			}
			spans := recorder.Ended()
			testutil.Requiref(t, len(spans) == 1 && spans[0].Name() == "job.execute", "spans = %+v", spans)
			attrs := make(map[attribute.Key]attribute.Value)
			for _, a := range spans[0].Attributes() {
				attrs[a.Key] = a.Value
			}
			process, exists := attrs["agent.process_ms"]
			if attrs["mcp.result.source"].AsString() != tc.want.Source || attrs["mcp.result.reason"].AsString() != tc.want.Reason ||
				exists != (tc.process != nil) || exists && process.AsInt64() != *tc.process {
				t.Fatalf("span attributes = %v", attrs)
			}
		})
	}
}

func TestAgentDenialRequiresAuthenticatedJobSender(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	observer := &recordingJobObserver{}
	s.cfg.Observer = observer
	job := submitAndDispatch(t, s, ctx, "read_file")
	denied := device.StatusFailure("denied", "tool is disabled on this Agent")
	testutil.Require(t, !s.JobResult(ctx, job.DeviceID, job.OwnerUserID, "wrong-token", 1, job.ID, denied, nil), "unauthenticated denial was acknowledged")
	stored, err := db.GetJob(ctx, job.ID, false)
	if err != nil || stored.Status != store.JobRunning || len(observer.jobs) != 0 {
		t.Fatalf("unauthenticated denial changed the job: %+v, %v", stored, err)
	}
	testutil.Require(t, s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, denied, nil), "authenticated denial was not acknowledged")
	if len(observer.jobs) != 1 || observer.jobs[0].Result != (telemetry.Result{Source: "policy", Reason: "denied"}) {
		t.Fatalf("authenticated denial observations = %+v", observer.jobs)
	}
}

func TestUnstartedJobsObserveDenialWithoutExecutionSpan(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
	observer := &recordingJobObserver{}
	s.cfg.Observer = observer
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer provider.Shutdown(context.Background())
	ctx = telemetry.NewWithProvider(provider).Context(ctx)
	job := submit(t, s, ctx, "write_file").Job
	testutil.NoError(t, s.ResolveApproval(ctx, job.OwnerUserID, job.ID, false, device.ApprovalHuman))
	if len(observer.jobs) != 1 || observer.jobs[0].ErrorCode != "" || observer.jobs[0].Result != (telemetry.Result{Source: "policy", Reason: "denied"}) {
		t.Fatalf("denial observation = %+v", observer.jobs)
	}
	for _, span := range recorder.Ended() {
		testutil.Require(t, span.Name() != "job.execute", "unstarted approval denial produced a job.execute span")
	}
}

func TestRunningJobRevocationObservationSurvivesLateResult(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	observer := &recordingJobObserver{}
	s.cfg.Observer = observer
	job := submitAndDispatch(t, s, ctx, "read_file")
	revokeTestGrant(t, db, ctx)
	for range 2 {
		if !s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, device.Result{Value: "discarded"}, nil) {
			t.Fatal("revoked result was not acknowledged")
		}
	}
	if len(observer.jobs) != 1 || observer.jobs[0].Status != "cancelled" || observer.jobs[0].ErrorCode != "revoked" ||
		observer.jobs[0].Result != (telemetry.Result{Source: "policy", Reason: "denied"}) {
		t.Fatalf("revocation observations = %+v", observer.jobs)
	}
}

func TestRunningJobScopeRevocationObservesPolicyDenial(t *testing.T) {
	s, _, transport, ctx, dsn := fixture(t)
	observer := &recordingJobObserver{}
	s.cfg.Observer = observer
	job := submitAndDispatch(t, s, ctx, "read_file")
	raw, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	defer raw.Close()
	if _, err := raw.ExecContext(ctx, `UPDATE access_tokens SET allowed_tools = '["write_file"]' WHERE grant_id = $1`, job.GrantID); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, s.scan(ctx))
	if !s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, device.Result{Value: "discarded"}, nil) {
		t.Fatal("late result was not acknowledged")
	}
	if len(observer.jobs) != 1 || observer.jobs[0].Status != "cancelled" || observer.jobs[0].ErrorCode != "revoked" ||
		observer.jobs[0].Result != (telemetry.Result{Source: "policy", Reason: "denied"}) {
		t.Fatalf("scope revocation observations = %+v", observer.jobs)
	}
}

func TestJobResultPersistenceFailureObservation(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	job := submitAndDispatch(t, s, ctx, "read_file")
	observer := &recordingJobObserver{}
	s.cfg.Observer = observer
	var logs bytes.Buffer
	s.cfg.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	var failures int
	s.cfg.OnResultPersistError = func() { failures++ }
	errs := []error{store.ErrNotFound, store.ErrInvalid, fmt.Errorf("secret: %w", errors.New("database failed"))}
	s.db = &hookStore{jobStore: db, completeJob: func(ctx context.Context, id string, completion store.JobCompletion) (store.Job, bool, error) {
		if len(errs) > 0 {
			err := errs[0]
			errs = errs[1:]
			return store.Job{}, false, err
		}
		return db.CompleteJob(ctx, id, completion)
	}}
	for i, ack := range []bool{true, false, false, true, true} {
		if got := s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, device.Result{Value: "ok"}, nil); got != ack {
			t.Fatalf("attempt %d ack = %v, want %v", i, got, ack)
		}
	}
	if failures != 2 || len(observer.jobs) != 1 || observer.jobs[0].Result != (telemetry.Result{Source: "none", Reason: "ok"}) {
		t.Fatalf("failed writes=%d observations=%+v", failures, observer.jobs)
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected two errors and one terminal audit: %s", logs.String())
	}
	for i, reason := range []string{"internal_error", "unavailable"} {
		var entry map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &entry); err != nil || entry["result_source"] != "hub" || entry["result_reason"] != reason || strings.Contains(lines[i], "secret") {
			t.Fatalf("persist error log %d: %s, %v", i, lines[i], err)
		}
	}
}
