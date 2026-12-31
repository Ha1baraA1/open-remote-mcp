package jobs

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type countedOutput struct {
	calls *int
	value string
}

func (v countedOutput) MarshalJSON() ([]byte, error) {
	*v.calls++
	return json.Marshal(v.value)
}

func TestJobResultClassificationAndLimits(t *testing.T) {
	for _, tc := range []struct {
		name, tool, wantCode string
		result               device.Result
		stats                *proto.ExecStats
		wantStatus           store.JobStatus
		wantExit             *int
		wantExec             bool
		wantText             string
	}{
		{
			name: "new file already exists", tool: "write_file",
			result:     device.StatusFailure("file_exists", "exists"),
			wantStatus: store.JobFailed, wantCode: "file_exists", wantText: `"status":"file_exists"`,
		},
		{
			name: "stale edit", tool: "edit_file",
			result:     device.StatusFailure("file_changed", "changed"),
			wantStatus: store.JobFailed, wantCode: "file_changed", wantText: `"status":"file_changed"`,
		},
		{
			name: "directory sync failed after publish", tool: "write_file",
			result:     device.StatusFailure("file_published_unsynced", "published"),
			wantStatus: store.JobFailed, wantCode: "file_published_unsynced",
		},
		{
			name: "unrelated tool cannot report a file conflict", tool: "run_command",
			result:     device.StatusFailure("file_changed", "changed"),
			wantStatus: store.JobFailed, wantCode: "tool_error",
		},
		{
			name: "edit cannot report a create conflict", tool: "edit_file",
			result:     device.StatusFailure("file_exists", "exists"),
			wantStatus: store.JobFailed, wantCode: "tool_error",
		},
		{
			name: "remote nonzero", tool: "run_command",
			result:     device.Result{Value: map[string]any{"stdout": "output"}, Meta: &device.ResultMeta{ExitCode: new(7)}},
			wantStatus: store.JobFailed, wantCode: "nonzero_exit", wantExit: new(7), wantText: "output",
		},
		{
			name: "typed command output", tool: "run_command",
			result: device.Result{Value: struct {
				Stdout string `json:"stdout"`
			}{Stdout: "typed output"}, Meta: &device.ResultMeta{ExitCode: new(3), Status: "nonzero_exit"}, IsError: true},
			wantStatus: store.JobFailed, wantCode: "nonzero_exit", wantExit: new(3), wantText: "typed output",
		},
		{
			name: "busy drops execution stats", tool: "read_file",
			result: device.StatusFailure("busy", "device busy"), stats: &proto.ExecStats{ExecMs: 12},
			wantStatus: store.JobFailed, wantCode: "busy",
		},
		{
			name: "timeout keeps execution stats", tool: "read_file",
			result: device.StatusFailure("timeout", "deadline exceeded"), stats: &proto.ExecStats{ExecMs: 12},
			wantStatus: store.JobFailed, wantCode: "timeout", wantExec: true,
		},
		{
			name: "unencodable", tool: "read_file", result: device.Result{Value: map[string]any{"bad": make(chan int)}},
			wantStatus: store.JobFailed, wantCode: "result_too_large", wantText: "tool result exceeded the size limit",
		},
		{
			name: "oversized result", tool: "run_command",
			result: device.Result{
				Value: map[string]any{"stdout": strings.Repeat("x", limits.ToolResultBytes+1024)},
				Meta:  &device.ResultMeta{ExitCode: new(9)},
			},
			wantStatus: store.JobFailed, wantCode: "nonzero_exit", wantExit: new(9), wantText: `"truncated":true`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, transport, ctx, _ := fixture(t)
			job := submitAndDispatch(t, s, ctx, tc.tool)
			testutil.Require(t, s.JobResult(ctx, "pc", transport.owner, transport.hash, 1, job.ID, tc.result, tc.stats), "result was not committed")
			view, err := s.Get(ctx, job.ID, 0, true)
			if err != nil || view.Job.Status != tc.wantStatus || view.Job.ErrorCode != tc.wantCode ||
				(view.Job.ExecMS != nil) != tc.wantExec || tc.wantExec && *view.Job.ExecMS != tc.stats.ExecMs ||
				len(view.Job.ResultJSON) > limits.ToolResultBytes || int64(len(view.Job.ResultJSON)) != view.Job.ResultBytes ||
				(tc.wantText != "" && !strings.Contains(string(view.Job.ResultJSON), tc.wantText)) {
				t.Fatalf("result status=%s code=%s exec=%v bytes=%d err=%v", view.Job.Status, view.Job.ErrorCode, view.Job.ExecMS, len(view.Job.ResultJSON), err)
			}
			if (view.Job.ExitCode == nil) != (tc.wantExit == nil) || tc.wantExit != nil && *view.Job.ExitCode != *tc.wantExit {
				t.Fatalf("exit code = %v, want %v", view.Job.ExitCode, tc.wantExit)
			}
		})
	}
}

func TestJobResultMarshalsOrdinaryOutputOnce(t *testing.T) {
	s, _, transport, ctx, _ := fixture(t)
	job := submitAndDispatch(t, s, ctx, "read_file")
	calls := 0
	result := device.Result{Value: map[string]any{"content": countedOutput{calls: &calls, value: strings.Repeat("x", 1<<20)}}}
	testutil.Require(t, s.JobResult(ctx, "pc", transport.owner, transport.hash, 1, job.ID, result, nil), "result was not committed")
	testutil.Requiref(t, calls == 1, "serialized output %d times, want once", calls)
}

func TestNonzeroExitRequiresAuthoritativeCommandTool(t *testing.T) {
	for _, tc := range []struct {
		name, tool, metaStatus string
		status                 store.JobStatus
		code                   string
		isError, hasExit       bool
		exit                   int
	}{
		{name: "command", tool: "run_command", status: store.JobFailed, code: "nonzero_exit", isError: true, hasExit: true, exit: 7},
		{name: "command zero exit", tool: "run_command", status: store.JobSucceeded, hasExit: true},
		{name: "other tool", tool: "read_file", status: store.JobSucceeded, exit: 7},
		{name: "other tool with forged status", tool: "read_file", metaStatus: "nonzero_exit", status: store.JobSucceeded, exit: 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, transport, ctx, _ := fixture(t)
			job := submitAndDispatch(t, s, ctx, tc.tool)
			calls := 0
			result := device.Result{Value: map[string]any{
				"count":   json.Number("9223372036854775807"),
				"content": countedOutput{calls: &calls, value: "retained"},
			}, Meta: &device.ResultMeta{ExitCode: new(tc.exit), Status: tc.metaStatus}}
			testutil.Require(t, s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, result, nil), "result was not acknowledged")
			stored, err := db.GetJob(ctx, job.ID, true)
			if err != nil || stored.Status != tc.status || stored.ErrorCode != tc.code || stored.IsError != tc.isError ||
				(stored.ExitCode != nil) != tc.hasExit || tc.hasExit && *stored.ExitCode != tc.exit ||
				stored.ResultBytes != int64(len(stored.ResultJSON)) || calls != 1 {
				t.Fatalf("stored result=%+v encodings=%d error=%v", stored, calls, err)
			}
			var decoded device.Result
			if err := json.Unmarshal(stored.ResultJSON, &decoded); err != nil || decoded.IsError != tc.isError || decoded.Meta == nil ||
				(decoded.Meta.ExitCode != nil) != tc.hasExit || tc.hasExit && (*decoded.Meta.ExitCode != tc.exit || decoded.Meta.Status != tc.code) ||
				!tc.hasExit && decoded.Meta.Status != "" || !strings.Contains(string(stored.ResultJSON), `9223372036854775807`) {
				t.Fatalf("stored JSON=%s decoded=%+v error=%v", stored.ResultJSON, decoded, err)
			}
		})
	}
}

func TestJobResultUsesOnlyTypedMetadata(t *testing.T) {
	s, _, transport, ctx, _ := fixture(t)
	for _, tc := range []struct {
		name       string
		wantStatus store.JobStatus
		wantCode   string
		meta       *device.ResultMeta
	}{
		{name: "value-only", wantStatus: store.JobSucceeded},
		{name: "conflicts-with-meta", wantStatus: store.JobFailed, wantCode: "timeout", meta: &device.ResultMeta{Status: "timeout"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job := submitAndDispatch(t, s, ctx, "run_command")
			result := device.Result{Value: map[string]any{"exit_code": 7, "status": "busy"}, Meta: tc.meta, IsError: tc.meta != nil}
			testutil.Require(t, s.JobResult(ctx, "pc", transport.owner, transport.hash, 1, job.ID, result, nil), "result was not committed")
			view, err := s.Get(ctx, job.ID, 0, false)
			if err != nil || view.Job.Status != tc.wantStatus || view.Job.ErrorCode != tc.wantCode || view.Job.ExitCode != nil {
				t.Fatalf("classification read from value: %+v, %v", view.Job, err)
			}
		})
	}
}
