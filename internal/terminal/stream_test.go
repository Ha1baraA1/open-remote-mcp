package terminal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestLimitedBuffer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
		tail  bool
	}{
		{name: "head", limit: 7},
		{name: "tail", limit: 7, tail: true},
		{name: "one byte", limit: 1, tail: true},
		{name: "zero bytes", tail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &limitedBuffer{limit: tc.limit, tail: tc.tail}
			var output string
			truncated := false
			writes := []string{"", "hello", "abc", "d", "ef", "ghijk", "1234567", "89", "0123456789", "", "xy"}
			for _, write := range writes {
				n, err := b.Write([]byte(write))
				testutil.Requiref(t, n == len(write) && err == nil, "Write(%q) = %d, %v", write, n, err)
				output += write
				if len(output) > tc.limit {
					truncated = true
					if tc.tail {
						output = output[len(output)-tc.limit:]
					} else {
						output = output[:tc.limit]
					}
				}
				if got := b.String(); got != output || b.Truncated() != truncated {
					t.Fatalf("after Write(%q): got %q, truncated %v; want %q, truncated %v", write, got, b.Truncated(), output, truncated)
				}
				if tc.tail && cap(b.buf) > tc.limit {
					t.Fatalf("buffer capacity %d exceeds limit %d", cap(b.buf), tc.limit)
				}
			}
		})
	}

	b := &limitedBuffer{limit: maxOutput, tail: true}
	_, _ = b.Write([]byte("small output"))
	if b.String() != "small output" || cap(b.buf) >= b.limit {
		t.Fatalf("small output allocated full tail capacity: %d", cap(b.buf))
	}

	exact := &limitedBuffer{limit: 7, tail: true}
	_, _ = exact.Write([]byte("1234567"))
	testutil.Require(t, exact.String() == "1234567" && !exact.Truncated(), "an exact-size write must not be truncated")
}

func TestAgentDebugLogsCommandBytesBeyondCapturedResult(t *testing.T) {
	var level slog.LevelVar
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: &level}))
	ctx := diagnostics.WithAgentExecution(context.Background(), logger, slog.String("job_id", "job_1"),
		"pc", "run_command", json.RawMessage(`{"command":"run-test"}`))
	stdout := &limitedBuffer{limit: 8}
	writer := diagnostics.AgentCommandWriter(ctx, "stdout", stdout)
	if _, err := io.WriteString(writer, "before"); err != nil {
		t.Fatal(err)
	}
	level.Set(slog.LevelDebug)
	data := []byte(strings.Repeat("界", 3000) + "\xffafter")
	if n, err := writer.Write(data); n != len(data) || err != nil {
		t.Fatalf("write = %d, %v", n, err)
	}
	level.Set(slog.LevelInfo)
	if _, err := io.WriteString(writer, "debug-disabled"); err != nil {
		t.Fatal(err)
	}
	testutil.Require(t, stdout.Truncated() && len(stdout.String()) == 8, "debug output changed the bounded command result")
	var got bytes.Buffer
	decoder := json.NewDecoder(&logs)
	for decoder.More() {
		var record struct {
			JobID    string `json:"job_id"`
			Stream   string `json:"stream"`
			Encoding string `json:"encoding"`
			Output   string `json:"output"`
		}
		testutil.NoError(t, decoder.Decode(&record))
		testutil.Requiref(t, record.JobID == "job_1" && record.Stream == "stdout", "unexpected DEBUG record: %+v", record)
		switch record.Encoding {
		case "base64":
			chunk, err := base64.StdEncoding.DecodeString(record.Output)
			testutil.NoError(t, err)
			got.Write(chunk)
		case "utf-8":
			got.WriteString(record.Output)
		default:
			t.Fatalf("unexpected encoding %q", record.Encoding)
		}
	}
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("logged %d bytes, want %d original bytes during DEBUG", got.Len(), len(data))
	}
}

func TestCommandProgressUTF8ChunksAndBoundedResult(t *testing.T) {
	type event struct{ stream, chunk string }
	var events []event
	stdout, stderr := &limitedBuffer{limit: 8}, &limitedBuffer{limit: 8}
	out, errOut, closeProgress := commandWriters(stdout, stderr, func(stream, chunk string) {
		events = append(events, event{stream, chunk})
	})
	text := strings.Repeat("a", progressChunkBytes-1) + "🐧" + strings.Repeat("界", progressChunkBytes) + "終"
	bytes := []byte(text)
	for _, part := range [][]byte{bytes[:progressChunkBytes+1], bytes[progressChunkBytes+1 : progressChunkBytes+2], bytes[progressChunkBytes+2:]} {
		if n, err := out.Write(part); err != nil || n != len(part) {
			t.Fatalf("write = %d, %v", n, err)
		}
	}
	invalid := []byte{'x', 0xff, 'y', 0xe2, 0x82}
	_, _ = errOut.Write(invalid)
	closeProgress()
	var gotOut, gotErr strings.Builder
	for _, event := range events {
		if len(event.chunk) == 0 || len(event.chunk) > progressChunkBytes || !utf8.ValidString(event.chunk) {
			t.Fatalf("invalid progress chunk: bytes=%d valid=%v", len(event.chunk), utf8.ValidString(event.chunk))
		}
		switch event.stream {
		case "stdout":
			gotOut.WriteString(event.chunk)
		case "stderr":
			gotErr.WriteString(event.chunk)
		default:
			t.Fatalf("unexpected stream: %q", event.stream)
		}
	}
	if gotOut.String() != text || gotErr.String() != "x�y��" {
		t.Fatalf("stream contents differ: stdout bytes=%d stderr=%q", gotOut.Len(), gotErr.String())
	}
	if stdout.String() != text[:8] || !stdout.Truncated() || stderr.String() != string(invalid) || stderr.Truncated() {
		t.Fatalf("bounded output changed: stdout=%q truncated=%v stderr=%q truncated=%v", stdout.String(), stdout.Truncated(), stderr.String(), stderr.Truncated())
	}
}

func TestCommandProgressFlushesBeforeCompletion(t *testing.T) {
	t.Parallel()
	events := make(chan string, 4)
	stdout, stderr := &limitedBuffer{limit: 32}, &limitedBuffer{limit: 32}
	out, _, closeProgress := commandWriters(stdout, stderr, func(_, chunk string) { events <- chunk })
	_, _ = out.Write([]byte{'a', 0xe7})
	select {
	case got := <-events:
		testutil.Requiref(t, got == "a", "first timed chunk = %q", got)
	case <-time.After(3 * time.Second):
		t.Fatal("partial output was not flushed while command remained open")
	}
	_, _ = out.Write([]byte{0x95, 0x8c})
	closeProgress()
	select {
	case got := <-events:
		testutil.Requiref(t, got == "界", "final chunk = %q", got)
	default:
		t.Fatal("final UTF-8 character was not flushed")
	}
}

func TestCommandProgressSerializesConcurrentStreams(t *testing.T) {
	var events []string
	stdout, stderr := &limitedBuffer{limit: 64}, &limitedBuffer{limit: 64}
	out, errOut, closeProgress := commandWriters(stdout, stderr, func(stream, chunk string) {
		events = append(events, stream+chunk)
	})
	var wg sync.WaitGroup
	for _, writer := range []io.Writer{out, errOut} {
		wg.Go(func() { _, _ = writer.Write([]byte(strings.Repeat("x", progressChunkBytes))) })
	}
	wg.Wait()
	closeProgress()
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
}

func TestCommandArgsOmitUnsetTimeout(t *testing.T) {
	raw, err := json.Marshal(commandArgs{Command: "echo hello"})
	testutil.NoError(t, err)
	if _, timeout, err := decodeCommand(raw, 0); err != nil || timeout != defaultCommandSeconds*time.Second {
		t.Fatalf("decode %s: timeout=%s err=%v", raw, timeout, err)
	}
}

func TestCommandTimeout(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		override time.Duration
		want     time.Duration
		wantErr  bool
	}{
		{name: "synchronous default", raw: `{"command":"true"}`, want: 20 * time.Second},
		{name: "synchronous explicit", raw: `{"command":"true","timeout_seconds":1}`, want: time.Second},
		{name: "synchronous upper bound", raw: `{"command":"true","timeout_seconds":45}`, want: 45 * time.Second},
		{name: "above synchronous upper bound", raw: `{"command":"true","timeout_seconds":46}`, wantErr: true},
		{name: "job supplies the default", raw: `{"command":"true"}`, override: 5 * time.Minute, want: 5 * time.Minute},
		{name: "job keeps a shorter explicit timeout", raw: `{"command":"true","timeout_seconds":1}`, override: 5 * time.Minute, want: time.Second},
		{name: "job accepts long command timeout", raw: `{"command":"true","timeout_seconds":7200}`, override: 5 * time.Minute, want: 5 * time.Minute},
		{name: "job rejects too long command timeout", raw: `{"command":"true","timeout_seconds":7201}`, override: 5 * time.Minute, wantErr: true},
		{name: "job rejects invalid override", raw: `{"command":"true"}`, override: maxJobTimeout + time.Second, wantErr: true},
		{name: "job rejects a timeout below one second", raw: `{"command":"true"}`, override: time.Second - time.Nanosecond, wantErr: true},
		{name: "invalid command timeout", raw: `{"command":"true","timeout_seconds":0}`, override: time.Second, wantErr: true},
		{name: "null command timeout", raw: `{"command":"true","timeout_seconds":null}`, wantErr: true},
		{name: "duplicate timeout", raw: `{"command":"true","timeout_seconds":1,"TIMEOUT_SECONDS":2}`, wantErr: true},
		{name: "unknown milliseconds parameter", raw: `{"command":"true","timeout_ms":1000}`, override: time.Second, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got, err := decodeCommand(json.RawMessage(tc.raw), tc.override)
			if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
				t.Fatalf("timeout=%s error=%v, want %s error=%v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestRawCommandOutputBudget(t *testing.T) {
	for _, stderrFirst := range []bool{false, true} {
		var capture commandCapture
		stdout := commandStream{capture: &capture}
		stderr := commandStream{capture: &capture, stderr: true}
		output := bytes.Repeat([]byte{'x'}, maxOutput+1)
		diagnostics := bytes.Repeat([]byte{'y'}, stderrReserve)
		if stderrFirst {
			_, _ = stderr.Write(diagnostics)
			_, _ = stdout.Write(output)
		} else {
			_, _ = stdout.Write(output)
			_, _ = stderr.Write(diagnostics)
		}
		result := capture.result(nil, false)
		value, ok := result.Value.(commandResult)
		if result.IsError || !ok || !value.Truncated || result.Meta == nil || !result.Meta.Truncated ||
			result.Meta.ExitCode == nil || *result.Meta.ExitCode != 0 {
			t.Fatalf("incorrect result metadata when stderrFirst=%v", stderrFirst)
		}
		if len(value.Stdout)+len(value.Stderr)+4 != maxOutput || value.Stderr != string(diagnostics) {
			t.Fatalf("stderrFirst=%v stdout=%d stderr=%d", stderrFirst, len(value.Stdout), len(value.Stderr))
		}
	}

	var capture commandCapture
	_, _ = (commandStream{capture: &capture, stderr: true}).Write(bytes.Repeat([]byte{'y'}, 2*stderrReserve))
	if result := capture.result(nil, false).Value.(commandResult); result.Truncated || len(result.Stderr) != 2*stderrReserve {
		t.Fatalf("stderr-only command retained %d bytes", len(result.Stderr))
	}
}

func TestCommandOutputJSONBudget(t *testing.T) {
	var capture commandCapture
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = (commandStream{capture: &capture}).Write(bytes.Repeat([]byte{'<'}, 2<<20))
	})
	wg.Go(func() {
		output := append(bytes.Repeat([]byte{'>'}, 1<<20), []byte{0xff, 0xf0, 0x9f}...)
		_, _ = (commandStream{capture: &capture, stderr: true}).Write(output)
	})
	wg.Wait()

	result := capture.result(nil, false)
	value, ok := result.Value.(commandResult)
	if !ok || len(value.Stderr) < stderrReserve || !value.Truncated || result.Meta == nil || !result.Meta.Truncated {
		t.Fatal("escaped output lost stderr reserve or truncation metadata")
	}
	checkCommandFrameSize(t, result)

	result = capture.result(context.DeadlineExceeded, false)
	failure, ok := result.Value.(map[string]any)
	if !ok || !result.IsError || result.Meta == nil || result.Meta.Status != "timeout" || !result.Meta.Truncated ||
		failure["error"] != context.DeadlineExceeded.Error() || failure["status"] != "timeout" {
		t.Fatal("failed command lost timeout metadata")
	}
	checkCommandFrameSize(t, result)

	result = capture.result(context.DeadlineExceeded, true)
	failure, ok = result.Value.(map[string]any)
	if !ok || !result.IsError || result.Meta == nil || result.Meta.Status != "command_timeout" || !result.Meta.Truncated ||
		failure["error"] != context.DeadlineExceeded.Error() || failure["status"] != "command_timeout" {
		t.Fatal("failed command lost command_timeout metadata")
	}
	checkCommandFrameSize(t, result)

	var invalid commandCapture
	_, _ = (commandStream{capture: &invalid, stderr: true}).Write([]byte{'x', 0xff, 0xf0, 0x9f})
	raw, err := json.Marshal(invalid.result(nil, false).Value)
	var decoded commandResult
	if err != nil || json.Unmarshal(raw, &decoded) != nil || decoded.Stderr != "x���" {
		t.Fatalf("invalid bytes produced %q, decode result %q, error %v", raw, decoded.Stderr, err)
	}
}

func checkCommandFrameSize(t *testing.T, result device.Result) {
	t.Helper()
	// Mirror the D08 result envelope without depending on the transport layer.
	type execStats struct {
		ExecMS          int64 `json:"exec_ms"`
		DroppedProgress int64 `json:"dropped_progress,omitempty"`
	}
	type toolResult struct {
		Result device.Result `json:"result"`
		Stats  execStats     `json:"stats"`
	}
	for _, kind := range []string{"tool.result", "job.result"} {
		frame := struct {
			Type    string     `json:"type"`
			ID      string     `json:"id"`
			Payload toolResult `json:"payload"`
		}{Type: kind, ID: strings.Repeat("<", 128), Payload: toolResult{Result: result, Stats: execStats{ExecMS: 1<<63 - 1}}}
		if kind == "job.result" {
			frame.Payload.Stats.DroppedProgress = 1<<63 - 1
		}
		encoded, err := json.Marshal(frame)
		if err != nil || len(encoded) > limits.ToolResultBytes {
			t.Fatalf("encoded %s has %d bytes, error %v", kind, len(encoded), err)
		}
	}
}
