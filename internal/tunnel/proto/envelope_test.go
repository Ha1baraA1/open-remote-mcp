package proto

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestDecodeEnvelopeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame string
		want  error
	}{
		{"unknown kind", `{"type":"old_tool_call"}`, ErrUnknownKind},
		{"unknown envelope field", `{"type":"ping","version":1}`, ErrInvalidEnvelope},
		{"duplicate envelope field", `{"type":"ping","type":"ping"}`, ErrInvalidEnvelope},
		{"folded envelope field", `{"type":"ping","Type":"ping"}`, ErrInvalidEnvelope},
		{"trailing frame", `{"type":"ping"}{"type":"pong"}`, ErrInvalidEnvelope},
		{"nonobject frame", `[]`, ErrInvalidEnvelope},
		{"missing ID", `{"type":"tool.cancel"}`, ErrInvalidEnvelope},
		{"invalid ID", `{"type":"tool.cancel","id":"call 5"}`, ErrInvalidEnvelope},
		{"forbidden ID", `{"type":"ping","id":""}`, ErrInvalidEnvelope},
		{"forbidden payload", `{"type":"ping","payload":null}`, ErrInvalidPayload},
		{"missing payload", `{"type":"tool.call","id":"q"}`, ErrInvalidPayload},
		{"empty payload", `{"type":"tool.call","id":"q","payload":{ }}`, ErrInvalidPayload},
		{"payload array", `{"type":"tool.call","id":"q","payload":[{}]}`, ErrInvalidPayload},
		{"unknown payload member", `{"type":"runtime.set","id":"q","payload":{"reset":true,"log_file":"/test"}}`, ErrInvalidPayload},
		{"duplicate payload member", `{"type":"runtime.set","id":"q","payload":{"reset":true,"RESET":true}}`, ErrInvalidPayload},
		{"identity outside trace", `{"type":"tool.call","id":"q","payload":{"name":"read_file","args":{},"trace":{"request_id":"r","grant_id":"g","client_id":"bad"}}}`, ErrInvalidPayload},
		{"too large", `{"type":"ping"}` + strings.Repeat(" ", 1<<10), ErrFrameTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Decode([]byte(tc.frame), SideHub); !errors.Is(err, tc.want) {
				t.Fatalf("Decode = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRequiredFieldsWithValidZeroValues(t *testing.T) {
	for _, tc := range []struct {
		kind  Kind
		from  Side
		frame string
	}{
		{KindJobProgress, SideAgent, `{"type":"job.progress","id":"job","payload":{"stream":"status"}}`},
		{KindJobProgress, SideAgent, `{"type":"job.progress","id":"job","payload":{"stream":"status","chunk":null}}`},
		{KindToolResult, SideAgent, `{"type":"tool.result","id":"call","payload":{"result":{}}}`},
		{KindToolResult, SideAgent, `{"type":"tool.result","id":"call","payload":{"result":null}}`},
		{KindToolResult, SideAgent, `{"type":"tool.result","id":"call","payload":{"stats":{"exec_ms":0}}}`},
		{KindToolResult, SideAgent, `{"type":"tool.result","id":"call","payload":{"result":{"value":null},"stats":{}}}`},
		{KindRuntimeAck, SideAgent, `{"type":"runtime.ack","id":"runtime","payload":{"state":{"log_output":"stdout"},"isolated_paths":["/control"]}}`},
	} {
		if _, _, err := Decode([]byte(tc.frame), tc.from); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("%v with an omitted zero-valued field returned %v", tc.kind, err)
		}
	}
	frame := []byte(`{"type":"tool.result","id":"call","payload":{"result":{"value":null},"stats":{"exec_ms":0}}}`)
	if _, _, err := Decode(frame, SideAgent); err != nil {
		t.Fatalf("legitimate null value and zero timing: %v", err)
	}
	for _, kind := range []Kind{KindRegister, KindConfigAck} {
		frame := goldenFrame(t, kind)
		withoutTerminal := bytes.Replace(frame, []byte(`"terminal":{"shell":"/bin/sh","login_env":false,"env":{}}`), []byte(`"terminal":null`), 1)
		if _, _, err := Decode(withoutTerminal, SideAgent); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("%v with null terminal returned %v", kind, err)
		}
		for _, replacement := range [][]byte{nil, []byte(`"login_env":null,`)} {
			bad := bytes.Replace(frame, []byte(`"login_env":false,`), replacement, 1)
			if _, _, err := Decode(bad, SideAgent); !errors.Is(err, ErrInvalidPayload) {
				t.Errorf("%v with missing or null reported login_env returned %v", kind, err)
			}
		}
	}
}

func TestRegisterCapabilityApprovalRejectsNull(t *testing.T) {
	_, payload, err := Decode(goldenFrame(t, KindRegister), SideAgent)
	testutil.NoError(t, err)
	reg := payload.(*Register)
	reg.Facts.Capabilities = []device.CapabilityManifest{{
		Name: "diag", Summary: "Run diagnostics", ContractHash: strings.Repeat("a", 64),
		InputSchema:       json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		MaxTimeoutSeconds: 20, RequireApproval: true,
	}}
	frame, err := Encode(KindRegister, "", reg)
	testutil.NoError(t, err)
	for _, value := range []string{"true", "false", "null"} {
		raw := bytes.Replace(frame, []byte(`"require_approval":true`), []byte(`"require_approval":`+value), 1)
		_, decoded, err := Decode(raw, SideAgent)
		if value == "null" {
			if !errors.Is(err, ErrInvalidPayload) {
				t.Fatalf("registration with null require_approval: %v", err)
			}
			continue
		}
		testutil.NoError(t, err)
		if got := decoded.(*Register).Facts.Capabilities[0].RequireApproval; got != (value == "true") {
			t.Errorf("decoded require_approval = %t, want %s", got, value)
		}
	}
}

func TestPongHeartbeatPayload(t *testing.T) {
	for _, input := range []any{nil, (*HeartbeatStats)(nil)} {
		frame, err := Encode(KindPong, "", input)
		testutil.Requiref(t, err == nil && string(frame) == `{"type":"pong"}`, "empty pong = %s, %v", frame, err)
		_, decoded, err := Decode(frame, SideAgent)
		testutil.Requiref(t, err == nil && decoded == nil, "decode empty pong = %v, %v", decoded, err)
	}

	stats := HeartbeatStats{UptimeSec: 15, MemBytes: 123456, MemLimitBytes: 128 << 20, Goroutines: 3,
		ActiveCalls: 1, ActiveJobs: 2, PendingResults: 4, PendingResultBytes: 512}
	for _, input := range []any{stats, &stats, HeartbeatStats{}} {
		frame, err := Encode(KindPong, "", input)
		if err != nil || len(frame) > maxHeartbeatFrame {
			t.Fatalf("encode pong = %s, %v", frame, err)
		}
		_, decoded, err := Decode(frame, SideAgent)
		testutil.Requiref(t, err == nil, "decode pong = %v", err)
		want := stats
		if input == (HeartbeatStats{}) {
			want = HeartbeatStats{}
		}
		if got, ok := decoded.(*HeartbeatStats); !ok || *got != want {
			t.Fatalf("decoded pong = %#v, want %+v", decoded, want)
		}
	}
	if _, err := Encode(KindPong, "", HeartbeatStats{MemBytes: -1}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("negative heartbeat encoded: %v", err)
	}
	if _, err := Encode(KindPong, "", struct{}{}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("wrong heartbeat type encoded: %v", err)
	}
}

func TestPongHeartbeatRejectsInvalidPayloads(t *testing.T) {
	valid := map[string]any{
		"uptime_sec": 0, "mem_bytes": 0, "mem_limit_bytes": 0, "goroutines": 0,
		"active_calls": 0, "active_jobs": 0, "pending_results": 0, "pending_result_bytes": 0,
	}
	for name := range valid {
		for _, tc := range []struct {
			name  string
			value any
			omit  bool
		}{
			{"missing", nil, true}, {"null", nil, false}, {"negative", -1, false},
			{"fraction", 1.5, false}, {"string", "1", false},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				fields := make(map[string]any, len(valid))
				for key, value := range valid {
					fields[key] = value
				}
				if tc.omit {
					delete(fields, name)
				} else {
					fields[name] = tc.value
				}
				frame, err := json.Marshal(map[string]any{"type": "pong", "payload": fields})
				testutil.NoError(t, err)
				if _, _, err := Decode(frame, SideAgent); !errors.Is(err, ErrInvalidPayload) {
					t.Fatalf("accepted %s: %v", frame, err)
				}
			})
		}
	}
	const all = `"uptime_sec":0,"mem_bytes":0,"mem_limit_bytes":0,"goroutines":0,"active_calls":0,"active_jobs":0,"pending_results":0,"pending_result_bytes":0`
	for _, payload := range []string{
		`null`, `{}`, `[]`,
		`{` + all + `,"extra":0}`,
		`{` + all + `,"uptime_sec":0}`,
		`{"Uptime_sec":0,"mem_bytes":0,"mem_limit_bytes":0,"goroutines":0,"active_calls":0,"active_jobs":0,"pending_results":0,"pending_result_bytes":0}`,
		`{"uptime_sec":9223372036854775808,"mem_bytes":0,"mem_limit_bytes":0,"goroutines":0,"active_calls":0,"active_jobs":0,"pending_results":0,"pending_result_bytes":0}`,
		`{"uptime_sec":0,"mem_bytes":0,"mem_limit_bytes":0,"goroutines":2147483648,"active_calls":0,"active_jobs":0,"pending_results":0,"pending_result_bytes":0}`,
	} {
		frame := []byte(`{"type":"pong","payload":` + payload + `}`)
		if _, _, err := Decode(frame, SideAgent); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("accepted %s: %v", frame, err)
		}
	}
	tooLarge := []byte(`{"type":"pong","payload":{` + all + `}}` + strings.Repeat(" ", maxHeartbeatFrame))
	if _, _, err := Decode(tooLarge, SideAgent); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized pong = %v", err)
	}
}

func TestResultProcessMillisValidation(t *testing.T) {
	for _, kind := range []Kind{KindToolResult, KindJobResult} {
		for _, tc := range []struct {
			name       string
			stats      string
			wantValid  bool
			wantMillis *int64
		}{
			{"old result", `{"exec_ms":1}`, true, nil},
			{"zero", `{"exec_ms":0,"process_ms":0}`, true, new(int64)},
			{"within execution", `{"exec_ms":3,"process_ms":2}`, true, new(int64(2))},
			{"equal execution", `{"exec_ms":3,"process_ms":3}`, true, new(int64(3))},
			{"negative", `{"exec_ms":3,"process_ms":-1}`, false, nil},
			{"greater than execution", `{"exec_ms":3,"process_ms":4}`, false, nil},
			{"null", `{"exec_ms":3,"process_ms":null}`, false, nil},
			{"fraction", `{"exec_ms":3,"process_ms":0.1}`, false, nil},
		} {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				frame := []byte(`{"type":"` + string(kind) + `","id":"id","payload":{"result":{"value":null},"stats":` + tc.stats + `}}`)
				_, payload, err := Decode(frame, SideAgent)
				if !tc.wantValid {
					testutil.Requiref(t, errors.Is(err, ErrInvalidPayload), "invalid result = %v", err)
					return
				}
				testutil.NoError(t, err)
				got := payload.(*ToolResult).Stats.ProcessMs
				if (got == nil) != (tc.wantMillis == nil) || got != nil && *got != *tc.wantMillis {
					t.Fatalf("process_ms = %v, want %v", got, tc.wantMillis)
				}
			})
		}
	}
}

func TestRegisterHeadNegotiatesBeforeStrictPayload(t *testing.T) {
	want := Version + 1
	frame := fmt.Appendf(nil, `{"type":"register","payload":{"proto":%d,"device_id":"node-a","agent":{"version":"v1.2.3","os":"linux","arch":"amd64","variant":"standard","can_update":false},"future_config":{"future_payload":{"threads":5}}}}`, want)
	head, err := DecodeRegisterHead(frame)
	if err != nil || head.Proto != want || head.DeviceID != "node-a" || head.Agent.Variant != "standard" {
		t.Fatalf("decode compatible head = %+v, %v", head, err)
	}
	if _, _, err := Decode(frame, SideAgent); err == nil {
		t.Fatal("accepted unfamiliar registration as the current payload")
	}
	current := goldenFrame(t, KindRegister)
	known, err := DecodeRegisterHead(current)
	testutil.Requiref(t, err == nil && known.Proto == Version, "decode current head = %+v, %v", known, err)
	ambiguous := bytes.Replace(current, []byte(`"proto":`), []byte(`"PROTO":1,"proto":`), 1)
	if _, err := DecodeRegisterHead(ambiguous); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("ambiguous frozen head returned %v", err)
	}
	missing := bytes.Replace(current, []byte(`,"can_update":false`), nil, 1)
	if _, err := DecodeRegisterHead(missing); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("frozen head without can_update returned %v", err)
	}
}

func TestEncodeValidatesPayloadTypeAndNormalizesMissingArguments(t *testing.T) {
	call := ToolCall{Name: "list_directory", Trace: CallTrace{RequestID: "request", GrantID: "grant"}}
	for _, input := range []any{call, &call} {
		frame, err := Encode(KindToolCall, "call", input)
		testutil.NoError(t, err)
		_, payload, err := Decode(frame, SideHub)
		testutil.Requiref(t, err == nil && string(payload.(*ToolCall).Args) == "{}" && call.Args == nil, "argument normalization: %s, %v", frame, err)
	}
	for _, payload := range []any{nil, (*ToolCall)(nil), JobStart{}, json.RawMessage(`{}`)} {
		if _, err := Encode(KindToolCall, "call", payload); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("unexpected acceptance of %T: %v", payload, err)
		}
	}
}

func TestEncodedResultUsesEntireFrameBudget(t *testing.T) {
	const id = "call"
	base := device.Result{Value: ""}
	frame, err := Encode(KindToolResult, id, ToolResult{Result: base})
	testutil.NoError(t, err)
	base.Value = strings.Repeat("x", MaxResultMessage-len(frame))
	payload, full, err := EncodeToolResult(KindToolResult, id, base, nil)
	if err != nil || len(full) != MaxResultMessage || !json.Valid(full) ||
		full[len(full)-1] == '\n' || payload.Result.Meta != nil || payload.Result.Value != base.Value {
		t.Fatalf("exact-limit result has %d bytes, meta %+v, error %v", len(full), payload.Result.Meta, err)
	}
}

func TestEncodeToolResultFitsAndMarksImageOmission(t *testing.T) {
	exitCode := 7
	value := map[string]any{"path": "/work/image.png", "text": strings.Repeat("x", MaxResultMessage/2)}
	result := device.Result{
		Value: value,
		Meta:  &device.ResultMeta{ExitCode: &exitCode},
		Image: &device.Image{Data: make([]byte, MaxResultMessage/2), MIMEType: "image/png"},
	}
	for _, kind := range []Kind{KindToolResult, KindJobResult} {
		wire, frame, err := EncodeToolResult(kind, "id", result, nil)
		testutil.NoError(t, err)
		if len(frame) > MaxResultMessage || wire.Result.Image != nil || wire.Result.Meta == nil ||
			!wire.Result.Meta.Truncated || wire.Result.Meta.ExitCode == nil || *wire.Result.Meta.ExitCode != exitCode {
			t.Fatalf("fitted %v frame has %d bytes, image=%v, meta=%+v", kind, len(frame), wire.Result.Image != nil, wire.Result.Meta)
		}
		_, decoded, err := Decode(frame, SideAgent)
		testutil.NoError(t, err)
		fields := decoded.(*ToolResult).Result.Value.(map[string]any)
		if fields["image_omitted"] != true || fields["path"] != value["path"] || result.Meta.Truncated || value["image_omitted"] != nil {
			t.Fatal("image omission lost summary metadata or changed the input result")
		}
	}
}

func TestEncodeToolResultFallsBackWhenValueCannotBeEncoded(t *testing.T) {
	_, frame, err := EncodeToolResult(KindToolResult, "id", device.Result{Value: math.NaN()}, nil)
	if err != nil || len(frame) == 0 || len(frame) > MaxResultMessage {
		t.Fatalf("fallback frame size = %d, error = %v", len(frame), err)
	}
	_, payload, err := Decode(frame, SideAgent)
	testutil.NoError(t, err)
	result := payload.(*ToolResult).Result
	if !result.IsError || result.Meta == nil || !result.Meta.Truncated || result.Meta.Status != "result_too_large" {
		t.Fatalf("unexpected fallback %+v", result)
	}
}

func TestCallCancelledSetsWireStatus(t *testing.T) {
	for _, tc := range []struct {
		input  error
		status string
	}{
		{context.Canceled, "cancelled"},
		{context.DeadlineExceeded, "timeout"},
	} {
		result, status := CallCancelled(tc.input)
		if !result.IsError || status != tc.status || result.Meta == nil || result.Meta.Status != status {
			t.Fatalf("CallCancelled(%v) = %+v, %s", tc.input, result, status)
		}
	}
}
