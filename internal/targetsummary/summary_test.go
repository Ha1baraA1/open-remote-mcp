package targetsummary

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestToolArgsRedactsSecretsAndOmitsBulkyPayloads(t *testing.T) {
	redactor, err := config.NewReviewRedactor(config.RedactionConfig{
		ExtraPatterns: []string{`corp-secret-[0-9]+`},
	})
	testutil.NoError(t, err)

	cases := []struct {
		name string
		tool string
		args string
		want string
	}{
		{
			name: "run_command_multiline_cwd_env_scrub",
			tool: device.ToolRunCommand,
			args: `{"cwd":"dev/app","command":"# build & deploy\ngit status -sb\ncurl -fsSL --token=super-secret-val --api-key space-secret-val -H 'Authorization: Bearer my-jwt-secret' https://api.example/v1","stdin":"PRIVATE_STDIN_BODY","env":{"GOFLAGS":"-race","API_KEY":"NEVER_STORE_ENV_VALUE"}}`,
			want: "[dev/app] # build & deploy\ngit status -sb\ncurl -fsSL --token=[redacted] --api-key [redacted] -H 'Authorization: [redacted]' https://api.example/v1 (env: API_KEY, GOFLAGS)",
		},
		{
			name: "read_file_range_and_tail",
			tool: device.ToolReadFile,
			args: `{"path":"internal/store/jobs.go","start_line":10,"end_line":80}`,
			want: `internal/store/jobs.go:10-80`,
		},
		{
			name: "read_file_tail",
			tool: device.ToolReadFile,
			args: `{"path":"logs/app.log","tail_lines":200}`,
			want: `logs/app.log (tail 200)`,
		},
		{
			name: "write_file_omits_content",
			tool: device.ToolWriteFile,
			args: `{"path":"scripts/deploy.sh","mode":"0755","content":"#!/bin/sh\nSECRET_CONTENT_MARKER=12345"}`,
			want: `scripts/deploy.sh (mode 0755)`,
		},
		{
			name: "edit_file_batch_omits_diff_bodies",
			tool: device.ToolEditFile,
			args: `{"path":"web/src/pages/workflows/jobs.tsx","edits":[{"old_text":"PRIVATE_OLD","new_text":"PRIVATE_NEW"},{"old_text":"A","new_text":"B"}]}`,
			want: `web/src/pages/workflows/jobs.tsx (2 edits)`,
		},
		{
			name: "move_file",
			tool: device.ToolMoveFile,
			args: `{"source":"tmp/draft.md","destination":"docs/final.md"}`,
			want: `tmp/draft.md → docs/final.md`,
		},
		{
			name: "list_directory_depth",
			tool: device.ToolListDirectory,
			args: `{"path":"internal","depth":3}`,
			want: `internal (depth 3)`,
		},
		{
			name: "search_content_with_glob",
			tool: device.ToolSearchContent,
			args: `{"path":"internal","pattern":"TargetSummary","glob":"*.go"}`,
			want: `/TargetSummary/ in internal (*.go)`,
		},
		{
			name: "search_files_with_exclude",
			tool: device.ToolSearchFiles,
			args: `{"path":"web/src","pattern":"*.tsx","exclude":"*.test.tsx"}`,
			want: `*.tsx in web/src (!*.test.tsx)`,
		},
		{
			name: "session_send_control_key",
			tool: device.ToolSessionSend,
			args: `{"name":"build","key":"C-c"}`,
			want: `build ← key:C-c`,
		},
		{
			name: "capability_scrubs_sensitive_params_and_drops_contract_hash",
			tool: "cap.k3s_logs",
			args: `{"contract_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","arguments":{"namespace":"prod","lines":100,"api_token":"raw-secret","note":"corp-secret-99"}}`,
			want: `api_token=[redacted] lines=100 namespace=prod note=[redacted]`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ToolArgs(tc.tool, json.RawMessage(tc.args), redactor, nil)
			if got != tc.want {
				t.Fatalf("ToolArgs(%s) = %q, want %q", tc.tool, got, tc.want)
			}
		})
	}

	// Verify UTF-8 safe byte clamping on >16 KiB multibyte commands while preserving <=16 KiB commands in full.
	mediumCmd := `{"command":"echo ` + strings.Repeat("中文日志测试", 60) + `"}`
	unclamped := ToolArgs(device.ToolRunCommand, json.RawMessage(mediumCmd), redactor, nil)
	if strings.HasSuffix(unclamped, "…") || len(unclamped) <= 512 {
		t.Fatalf("expected medium command (>512B, <16KiB) to stay unclamped, got len=%d", len(unclamped))
	}
	longCmd := `{"command":"echo ` + strings.Repeat("中文日志测试", 1200) + `"}`
	clamped := ToolArgs(device.ToolRunCommand, json.RawMessage(longCmd), redactor, nil)
	if !utf8.ValidString(clamped) || len(clamped) > 16<<10 || !strings.HasSuffix(clamped, "…") {
		t.Fatalf("unexpected clamped summary: len=%d valid=%v", len(clamped), utf8.ValidString(clamped))
	}
}
