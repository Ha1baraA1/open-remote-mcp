package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func TestMCPCallHistoryRecordsResultsWithoutImagePayloads(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "test"})
	testutil.NoError(t, err)
	actor := store.Actor{UserID: owner.ID, SessionEpoch: owner.SessionEpoch, SessionHash: "session"}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	cfg, rev := db.GlobalOutputRedactionSnapshot()
	cfg.Enabled = true
	_, err = db.SetOutputRedactionForActor(ctx, rev, cfg, actor)
	testutil.NoError(t, err)
	auth := testAuthenticator{identity: oauth.Identity{
		UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "client", GrantID: "grant", AuthType: "pat",
	}}
	router := &outputRouter{
		testRouter: &testRouter{devices: []device.Info{{ID: "pc", OwnerUserID: owner.ID, Online: true}}},
		result: device.Result{
			Value: map[string]any{"stdout": "TOKEN=raw-secret-token", "stderr": "raw-stderr-output", "device": "private-forged"},
			Meta:  &device.ResultMeta{ExitCode: new(7), Truncated: true},
		},
	}
	service := &fakeJobs{maxBytes: 1024, view: jobs.View{Job: store.Job{ID: "job_1", DeviceID: "pc", Status: store.JobQueued}}}
	metrics := NewToolMetrics(prometheus.NewPedanticRegistry())
	log := slog.New(slog.DiscardHandler)
	var saved []store.ToolCall
	const retention = 3 * 24 * time.Hour
	history, drain := StartCallHistory(func(ctx context.Context, call store.ToolCall) error {
		if err := db.InsertToolCall(ctx, call); err != nil {
			return err
		}
		saved = append(saved, call)
		return nil
	}, retention, metrics, log)
	t.Cleanup(func() { testutil.NoError(t, drain(context.Background())) })
	tools := append(terminal.Tools(), device.Tool{
		Name: device.ToolReadImage,
		InputSchema: device.ObjectSchema(map[string]any{
			"path": device.StringProperty("path"),
		}, "path"),
	})
	recent := WithRecentActivity(func(device.ResolvedTarget, string) *device.DispatchActivity {
		return &device.DispatchActivity{LastExecutionDispatchAt: time.Now().UTC()}
	})
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router, tools, log, metrics, WithJobs(service), history, recent)
	testutil.NoError(t, err)
	client := newHTTPTestMCP(t, handler, "private-bearer", "2026-07-28")
	start := time.Now()
	command := map[string]any{"command": "deploy --token=private-arg-token", "stdin": "private-stdin"}
	cases := []struct {
		name, device, reason, wantTarget string
		args                             map[string]any
		before                           func()
	}{
		{"ping", "", "ok", "", map[string]any{}, nil},
		{"list_devices", "", "ok", "", map[string]any{}, nil},
		{"list_devices", "", "ok", "+global", map[string]any{"include_global": true}, nil},
		{"get_device_context", "", "ok", "pc", map[string]any{"device": "pc"}, nil},
		{"submit_job", "", "ok", "run_command: deploy --token=[redacted]", map[string]any{"tool": "run_command", "arguments": command}, nil},
		{"get_job", "", "ok", "job_1", map[string]any{"job_id": "job_1"}, nil},
		{"list_jobs", "", "ok", "", map[string]any{}, nil},
		{"cancel_job", "", "ok", "job_1", map[string]any{"job_id": "job_1"}, nil},
		{"run_command", "pc", "nonzero_exit", "deploy --token=[redacted]", command, nil},
		{"session_send", "pc", "ok", "build ← [text] ⏎", map[string]any{"name": "build", "text": "private prompt response\nsecond line", "enter": true}, func() {
			router.result = device.Result{Value: map[string]any{"sent": true}}
		}},
		{"read_image", "pc", "ok", "screenshots/ui.png", map[string]any{"path": "screenshots/ui.png"}, func() {
			router.result = device.Result{
				Value: map[string]any{"path": "screenshots/ui.png", "mime_type": "image/png", "width": 800, "height": 600, "bytes": 128},
				Image: &device.Image{Data: []byte("PNG-RAW-BINARY-MARKER"), MIMEType: "image/png"},
			}
		}},
		{"run_command", "pc", "ok", "echo large", map[string]any{"command": "echo large"}, func() {
			router.result = device.Result{
				Value: map[string]any{"stdout": strings.Repeat("x", limits.SyncCallResultBytes+4096), "stderr": "", "exit_code": 0},
				Meta:  &device.ResultMeta{ExitCode: new(0)},
			}
		}},
		{"run_command", store.UnresolvedCallDevice, "unknown_device", "", map[string]any{"device": "private-target", "command": "cat /private-path"}, nil},
	}
	for _, tc := range cases {
		if tc.before != nil {
			tc.before()
		}
		got := callJob(t, client, tc.name, tc.args)
		testutil.Requiref(t, got.IsError == (tc.reason == "unknown_device"), "unexpected %s response: %s", tc.name, structuredJobJSON(t, got))
		if tc.name == "get_device_context" {
			testutil.Require(t, bytes.Contains(structuredJobJSON(t, got), []byte(`"last_execution_dispatch_at"`)), "missing live activity")
		}
		if tc.name == "run_command" && tc.reason == "nonzero_exit" {
			mcpPayload := string(structuredJobJSON(t, got))
			testutil.Requiref(t, strings.Contains(mcpPayload, "[redacted]") && !strings.Contains(mcpPayload, "raw-secret-token"),
				"MCP egress must remain redacted: %s", mcpPayload)
		}
	}
	testutil.NoError(t, drain(ctx))
	testutil.Requiref(t, len(saved) == len(cases), "flushed %d calls, want %d", len(saved), len(cases))
	for i, tc := range cases {
		call := saved[i]
		if call.ToolName != tc.name || call.DeviceID != tc.device || call.OutcomeReason != tc.reason ||
			call.TargetSummary != tc.wantTarget ||
			call.OwnerUserID != owner.ID || call.ClientID != "client" || call.AuthType != "pat" || call.GrantID != "grant" ||
			call.RequestID == "" || call.ID != "call_"+call.RequestID || call.CreatedAt.Before(start) ||
			call.ExpiresAt.Before(call.CreatedAt.Add(retention)) || call.ExpiresAt.After(time.Now().Add(retention)) {
			t.Fatalf("incorrect %s metadata: %+v", tc.name, call)
		}
		testutil.Requiref(t, len(call.ResultJSON) > 0 && len(call.ResultJSON) <= limits.SyncCallResultBytes && json.Valid(call.ResultJSON),
			"%s missing or invalid ResultJSON (len=%d): %s", tc.name, len(call.ResultJSON), call.ResultJSON)
		if tc.name == "get_device_context" {
			testutil.Requiref(t, bytes.Contains(call.ResultJSON, []byte(`"info"`)) && !bytes.Contains(call.ResultJSON, []byte(`"activity"`)),
				"expected device context without temporary activity in history: %s", call.ResultJSON)
		}
		if tc.reason == "nonzero_exit" {
			if call.ExitCode == nil || *call.ExitCode != 7 || !call.Truncated || !call.Redacted || call.OutcomeSource != "command" {
				t.Fatalf("lost command outcome: %+v", call)
			}
			// Console history retains original device output (matching async tool_jobs), while overwriting forged device IDs.
			raw := string(call.ResultJSON)
			testutil.Requiref(t, strings.Contains(raw, `"stdout":"TOKEN=raw-secret-token"`) && strings.Contains(raw, `"stderr":"raw-stderr-output"`) && strings.Contains(raw, `"device":"pc"`),
				"run_command console history did not retain raw device output with authoritative device: %s", raw)
		}
		if tc.name == device.ToolReadImage {
			raw := string(call.ResultJSON)
			testutil.Requiref(t, strings.Contains(raw, `"path":"screenshots/ui.png"`) && strings.Contains(raw, `"mime_type":"image/png"`) && !strings.Contains(raw, "PNG-RAW-BINARY-MARKER") && !strings.Contains(raw, `"image"`),
				"read_image must persist metadata and path without binary image bytes: %s", raw)
		}
		if tc.wantTarget == "echo large" {
			testutil.Requiref(t, strings.Contains(string(call.ResultJSON), `"truncated":true`) && !call.Truncated,
				"oversized sync result should trim stored copy without altering MCP execution truncated flag: %+v", call)
		}
		if call.IsError != (tc.reason == "unknown_device") || call.IsError && call.ErrorCode != "unknown_device" {
			t.Fatalf("incorrect error metadata: %+v", call)
		}
	}
	encoded, err := json.Marshal(saved)
	testutil.NoError(t, err)
	for _, secret := range []string{"private-bearer", "private-arg-token", "private-stdin", "private prompt response", "private-forged", "/private-path"} {
		testutil.Requiref(t, !bytes.Contains(encoded, []byte(secret)), "history leaked %q: %s", secret, encoded)
	}
	// Unknown device IDs may appear only in the routing error ResultJSON, never in metadata DeviceID or TargetSummary.
	last := saved[len(saved)-1]
	testutil.Requiref(t, last.DeviceID == store.UnresolvedCallDevice && last.TargetSummary == "" && strings.Contains(string(last.ResultJSON), `"status":"unknown_device"`),
		"unexpected unknown_device record: %+v", last)
}

func TestCallHistoryDropsWithoutBlockingAndFlushesPastWriteFailure(t *testing.T) {
	var logs bytes.Buffer
	metrics := NewToolMetrics(prometheus.NewPedanticRegistry())
	blocked, release := make(chan struct{}), make(chan struct{})
	written := 0
	history, drain := StartCallHistory(func(ctx context.Context, call store.ToolCall) error {
		if call.ID == "first" {
			close(blocked)
			select {
			case <-release:
				return errors.New("private-database-message")
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		written++
		return nil
	}, time.Hour, metrics, slog.New(slog.NewTextHandler(&logs, nil)))
	s := &server{}
	history(s)
	s.recordCall(store.ToolCall{ID: "first"})
	testutil.Receive(t, blocked, time.Second, "history worker did not start")
	for range callHistoryCapacity + 1 {
		s.recordCall(store.ToolCall{})
	}
	close(release)
	testutil.NoError(t, drain(t.Context()))
	s.recordCall(store.ToolCall{ID: "late"})
	var dropped, failed dto.Metric
	testutil.NoError(t, metrics.historyDropped.Write(&dropped))
	testutil.NoError(t, metrics.historyWriteErrors.Write(&failed))
	if written != callHistoryCapacity || dropped.GetCounter().GetValue() != 2 || failed.GetCounter().GetValue() != 1 {
		t.Fatalf("written=%d dropped=%v failed=%v", written, dropped.GetCounter(), failed.GetCounter())
	}
	testutil.Require(t, logs.Len() > 0 && !bytes.Contains(logs.Bytes(), []byte("private-")), "missing or unsafe database failure log")
}

func TestCallHistoryDrainDeadlineCancelsBlockedWrite(t *testing.T) {
	metrics := NewToolMetrics(prometheus.NewPedanticRegistry())
	started := make(chan struct{})
	history, drain := StartCallHistory(func(ctx context.Context, call store.ToolCall) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}, time.Hour, metrics, slog.New(slog.DiscardHandler))
	s := &server{}
	history(s)
	s.recordCall(store.ToolCall{})
	testutil.Receive(t, started, time.Second, "history worker did not start")
	s.recordCall(store.ToolCall{})
	shutdown, cancel := context.WithCancel(t.Context())
	cancel()
	testutil.Require(t, errors.Is(drain(shutdown), context.Canceled), "shutdown did not honor cancellation")
	wait, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	testutil.NoError(t, drain(wait))
	var dropped dto.Metric
	testutil.NoError(t, metrics.historyDropped.Write(&dropped))
	testutil.Require(t, dropped.GetCounter().GetValue() == 1, "missing discarded entry after shutdown timeout")
}
