package telemetry

import (
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

func TestClassifyAgentResult(t *testing.T) {
	for _, tc := range []struct {
		tool, status         string
		isError, nonzeroExit bool
		approvalBound        bool
		want                 Result
	}{
		{"run_command", "", false, true, false, Result{"command", "nonzero_exit"}},
		{"run_command", "command_timeout", true, false, false, Result{"command", "timeout"}},
		{"run_command", "timeout", true, false, false, Result{"executor", "timeout"}},
		{"run_command", "command_failed", true, false, false, Result{"executor", "command_failed"}},
		{"read_file", "timeout", true, false, false, Result{"executor", "timeout"}},
		{"write_file", "timeout", true, false, false, Result{"executor", "timeout"}},
		{"write_file", "file_exists", true, false, false, Result{"executor", "file_exists"}},
		{"edit_file", "file_changed", true, false, false, Result{"executor", "file_changed"}},
		{"write_file", "file_published_unsynced", true, false, false, Result{"executor", "file_published_unsynced"}},
		{"edit_file", "file_exists", true, false, false, Result{"executor", "tool_error"}},
		{"read_file", "file_changed", true, false, false, Result{"executor", "tool_error"}},
		{"run_command", "file_published_unsynced", true, false, false, Result{"executor", "tool_error"}},
		{"read_image", "cancelled", true, false, false, Result{"executor", "cancelled"}},
		{"read_file", "panic", true, false, false, Result{"executor", "panic"}},
		{"read_file", "busy", true, false, false, Result{"executor", "busy"}},
		{"read_file", "approval_context_changed", true, false, true, Result{"policy", "denied"}},
		{"read_file", "approval_context_changed", true, false, false, Result{"executor", "tool_error"}},
		{"read_file", "command_timeout", true, false, false, Result{"executor", "tool_error"}},
		{"read_file", "nonzero_exit", true, true, false, Result{"executor", "tool_error"}},
		{"read_file", "unavailable", true, false, false, Result{"executor", "tool_error"}},
		{"read_file", "disconnected", true, false, false, Result{"executor", "tool_error"}},
		{"read_file", "result_unavailable", true, false, false, Result{"executor", "tool_error"}},
		{"read_file", "panic", false, false, false, Result{"none", "ok"}},
	} {
		result := device.Result{IsError: tc.isError, Meta: &device.ResultMeta{Status: tc.status}}
		if tc.nonzeroExit {
			exit := 7
			result.Meta.ExitCode = &exit
		}
		if got := ClassifyAgentResult(tc.tool, result, tc.approvalBound); got != tc.want || !got.Valid() {
			t.Errorf("%s %q (error=%t, nonzero=%t, approval=%t): got %+v, want %+v", tc.tool, tc.status, tc.isError, tc.nonzeroExit, tc.approvalBound, got, tc.want)
		}
	}
}

func TestClassifyJob(t *testing.T) {
	for _, tc := range []struct {
		status, code string
		want         Result
	}{
		{"succeeded", "", Result{"none", "ok"}},
		{"denied", "", Result{"policy", "denied"}},
		{"approval_timeout", "approval_timeout", Result{"policy", "approval_timeout"}},
		{"cancelled", "policy_changed", Result{"policy", "denied"}},
		{"cancelled", "revoked", Result{"policy", "denied"}},
		{"cancelled", "cancelled", Result{"request", "cancelled"}},
		{"failed", "cancelled", Result{"executor", "cancelled"}},
		{"failed", "command_timeout", Result{"command", "timeout"}},
		{"failed", "timeout", Result{"executor", "timeout"}},
		{"failed", "panic", Result{"executor", "panic"}},
		{"failed", "agent_restarted", Result{"executor", "agent_restarted"}},
		{"failed", "file_exists", Result{"executor", "file_exists"}},
		{"failed", "file_changed", Result{"executor", "file_changed"}},
		{"failed", "file_published_unsynced", Result{"executor", "file_published_unsynced"}},
		{"failed", "agent_disconnected", Result{"tunnel", "agent_disconnected"}},
		{"failed", "execution_outcome_unknown", Result{"tunnel", "execution_outcome_unknown"}},
		{"failed", "dispatch_timeout", Result{"hub", "dispatch_timeout"}},
		{"failed", "execution_timeout", Result{"hub", "execution_timeout"}},
		{"failed", "dispatch_failed", Result{"hub", "internal_error"}},
		{"failed", "dispatch_invalid", Result{"request", "invalid"}},
		{"failed", "unreviewed_code", Result{"unknown", "tool_error"}},
	} {
		if got := ClassifyJob(tc.status, tc.code); got != tc.want || !got.Valid() {
			t.Errorf("%s %q: got %+v, want %+v", tc.status, tc.code, got, tc.want)
		}
	}
}
