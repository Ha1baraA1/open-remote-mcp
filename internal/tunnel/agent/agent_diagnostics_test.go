package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

type testTransport func(*http.Request) (*http.Response, error)

func (transport testTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func expectLogs(t *testing.T, logs string, expected ...string) {
	t.Helper()
	for _, want := range expected {
		testutil.Requiref(t, strings.Contains(logs, want), "missing %s in agent log: %s", want, logs)
	}
}

func TestAgentErrorSummaryRedactsAndTruncates(t *testing.T) {
	long := "closed " + strings.Repeat("错", 100)
	got := cleanAgentText(long, "")
	if len(got) == 0 || len(got) > 256 || !utf8.ValidString(got) || !strings.HasPrefix(long, got) {
		t.Fatalf("unexpected truncated summary %q", got)
	}
	if got := cleanAgentText("auth failed: "+testAgentToken+" password=other-secret", testAgentToken); strings.Contains(got, testAgentToken) || strings.Contains(got, "other-secret") {
		t.Fatalf("credentials were not redacted: %q", got)
	}
}

func TestAgentConnectionAndRegistrationFailureLogsContext(t *testing.T) {
	t.Run("dial", func(t *testing.T) {
		var logs bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logs, nil))
		options := RunOptions{
			ReconnectWait: testStopReconnect,
			httpClient: &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("declined " + testAgentToken)
			})},
		}
		err := RunWithOptions(t.Context(), pipeAgentURL, "pc", testAgentToken, testHostFacts("/home/pc", "/bin/sh"),
			noToolResult, logger, testUpdateHooks("pc"), options)
		testutil.Requiref(t, errors.Is(err, context.Canceled), "agent returned %v", err)
		out := logs.String()
		expectLogs(t, out, `"msg":"agent connection failed"`, `"device_id":"pc"`, `"backoff_ms":1000`, `[REDACTED]`)
		testutil.Requiref(t, !strings.Contains(out, testAgentToken), "connection failure log leaked token: %s", out)
	})
	t.Run("registration", func(t *testing.T) {
		var logs bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logs, nil))
		h := startPipeAgent(t, testUpdateHooks("pc"), noToolResult, logger, RunOptions{})
		h.accept()
		h.write(proto.KindPing, "", nil)
		h.wait()
		out := logs.String()
		expectLogs(t, out, `"msg":"agent registration failed"`, `"device_id":"pc"`, `"error":"invalid tunnel envelope"`)
	})
}

func TestAgentToolExecutionAndDisconnectLogsContext(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	exec := testExecutor(func(_ context.Context, req device.ExecRequest) device.Result {
		switch req.Name {
		case "run_command":
			code := 7
			return device.Result{Value: map[string]any{"exit_code": 2}, Meta: &device.ResultMeta{ExitCode: &code}}
		default:
			return device.Failure("permission denied: /private/agent/details")
		}
	})
	h := startPipeAgent(t, testUpdateHooks("pc"), exec, logger, RunOptions{})
	h.accept()
	h.ack(42)
	trace := proto.CallTrace{RequestID: "request-1", GrantID: "grant-1"}
	for _, tc := range []struct{ id, name, args string }{
		{"c1", "run_command", `{"command":"echo private-command"}`}, {"c2", "read_file", `{"path":"/private/tool/argument"}`},
	} {
		h.write(proto.KindToolCall, tc.id, proto.ToolCall{Name: tc.name, Args: json.RawMessage(tc.args), Trace: trace})
		h.read(proto.KindToolResult, tc.id)
	}
	testutil.NoError(t, h.peer.Write(h.ctx, websocket.MessageText, []byte(`{"type":"unknown_message_type"}`)))
	_, _, closeErr := h.peer.Read(h.ctx)
	var closed websocket.CloseError
	if !errors.As(closeErr, &closed) || closed.Code != websocket.StatusGoingAway || closed.Reason != "protocol_error" {
		t.Fatalf("unexpected close after invalid envelope: %v", closeErr)
	}
	h.wait()
	out := logs.String()
	expectLogs(t, out,
		`"tool_name":"run_command"`, `"outcome":"nonzero_exit"`, `"exit_code":7`, `"request_id":"request-1"`,
		`"tool_name":"read_file"`, `"outcome":"error"`, `"error":"details redacted"`,
		`"msg":"agent disconnected"`, `"reason":"protocol_error"`, `"conn_id":42`,
	)
	for _, private := range []string{"private-command", "/private/tool/argument", "/private/agent/details"} {
		testutil.Requiref(t, !strings.Contains(out, private), "unexpected literal %q in agent log: %s", private, out)
	}
}

func TestAgentRuntimeSettingsLogsAppliedAndFailed(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	hooks := testUpdateHooks("pc")
	hooks.Runtime.Apply = func(_ context.Context, req proto.RuntimeSet) (proto.RuntimeState, []string, error) {
		if !req.Debug {
			return proto.RuntimeState{}, nil, errors.New("bad dir")
		}
		return proto.RuntimeState{Debug: true, LogOutput: "stdout"}, []string{"/protected"}, nil
	}
	h := startPipeAgent(t, hooks, noToolResult, logger, RunOptions{})
	h.accept()
	h.ack(9)
	h.write(proto.KindRuntimeSet, "r1", proto.RuntimeSet{Debug: true, LogOutput: "stdout"})
	if ack := h.read(proto.KindRuntimeAck, "r1").(*proto.RuntimeAck); ack.State == nil || !ack.State.Debug {
		t.Fatalf("unexpected success ACK %+v", ack)
	}
	h.write(proto.KindRuntimeSet, "r2", proto.RuntimeSet{LogOutput: "stdout"})
	if ack := h.read(proto.KindRuntimeAck, "r2").(*proto.RuntimeAck); ack.Error == nil || ack.Error.Code != "rejected" {
		t.Fatalf("unexpected failure ACK %+v", ack)
	}
	_ = h.peer.Close(websocket.StatusNormalClosure, "done")
	h.wait()
	out := logs.String()
	expectLogs(t, out,
		`"msg":"agent runtime settings applied"`, `"debug":true`, `"log_output":"stdout"`,
		`"msg":"agent runtime settings failed"`, `"error":"bad dir"`, `"reason":"normal_close"`,
	)
}
