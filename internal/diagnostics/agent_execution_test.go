package diagnostics

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestAgentExecutionLogsInputAtEntryOnce(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	args := json.RawMessage(`{"value":"original"}`)
	ctx := WithAgentExecution(t.Context(), log, slog.String("call_id", "concurrent"), "pc", "test", args)
	if !strings.Contains(out.String(), `"msg":"agent tool input"`) {
		t.Fatalf("input was not recorded at entry: %s", out.String())
	}

	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { LogAgentResult(ctx, device.Result{Value: "ok"}) })
	}
	wg.Go(func() {
		for range 1000 {
			args[0] = 'x'
		}
	})
	wg.Wait()
	if count := strings.Count(out.String(), `"msg":"agent tool input"`); count != 1 {
		t.Fatalf("logged input %d times: %s", count, out.String())
	}
	if !strings.Contains(out.String(), `"arguments":{"value":"original"}`) {
		t.Fatalf("input was not captured independently of the caller's buffer: %s", out.String())
	}
}

func TestAgentExecutionBoundsDebugInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
	}{
		{"large input", strings.Repeat("界", maxDebugInputJSONBytes)},
		{"HTML escaping expands small input", strings.Repeat("<", maxDebugInputJSONBytes/2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
			args := json.RawMessage(`{"value":"begin-` + tc.value + `-end"}`)
			WithAgentExecution(t.Context(), log, slog.String("call_id", "input-preview"), "pc", "test", args)
			var record struct {
				Arguments json.RawMessage `json:"arguments"`
			}
			testutil.NoError(t, json.Unmarshal(out.Bytes(), &record))
			if size := len(record.Arguments); size > maxDebugInputJSONBytes {
				t.Fatalf("encoded arguments are %d bytes; limit is %d", size, maxDebugInputJSONBytes)
			}
			var preview struct {
				Prefix    string `json:"preview"`
				Truncated bool   `json:"log_truncated"`
			}
			testutil.NoError(t, json.Unmarshal(record.Arguments, &preview))
			if !preview.Truncated || !strings.HasPrefix(preview.Prefix, `{"value":"begin-`) || strings.Contains(preview.Prefix, "-end") {
				t.Fatal("expected a bounded, marked preview of the input prefix")
			}
		})
	}
}

func TestAgentCommandOutputBudgetAcrossStreams(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := WithAgentExecution(t.Context(), log, slog.String("job_id", "budget"), "pc", "run_command", json.RawMessage(`{}`))
	input := bytes.Repeat([]byte{0, '<', '&', 0xff}, 64<<10)
	var stdout, stderr bytes.Buffer
	writers := []io.Writer{AgentCommandWriter(ctx, "stdout", &stdout), AgentCommandWriter(ctx, "stderr", &stderr)}
	var wg sync.WaitGroup
	for _, writer := range writers {
		wg.Go(func() {
			n, err := writer.Write(input)
			if err != nil || n != len(input) {
				t.Errorf("forwarded %d of %d bytes: %v", n, len(input), err)
			}
		})
	}
	wg.Wait()
	LogAgentResult(ctx, device.Result{Value: map[string]any{"stdout": "result-output", "stderr": ""}})
	if !bytes.Equal(stdout.Bytes(), input) || !bytes.Equal(stderr.Bytes(), input) {
		t.Fatal("debug budget changed command output delivered to the next writer")
	}

	var outputBytes, outputRecords, truncations int
	for _, line := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte{'\n'}) {
		var record struct {
			Msg      string `json:"msg"`
			Encoding string `json:"encoding"`
			Output   string `json:"output"`
		}
		testutil.NoError(t, json.Unmarshal(line, &record))
		switch record.Msg {
		case "agent command output":
			outputRecords++
			payload := []byte(record.Output)
			if record.Encoding == "base64" {
				var err error
				payload, err = base64.StdEncoding.DecodeString(record.Output)
				testutil.NoError(t, err)
			}
			outputBytes += len(payload)
		case "agent command output truncated":
			truncations++
		}
	}
	if outputBytes != maxDebugCommandOutputBytes || outputRecords > maxDebugCommandOutputRecords || truncations != 1 {
		t.Fatalf("logged %d bytes in %d records with %d truncation notices", outputBytes, outputRecords, truncations)
	}
	if !strings.Contains(out.String(), `"stdout":"result-output"`) {
		t.Fatalf("truncated stream incorrectly removed output from the result: %s", out.String())
	}
}

func TestAgentCommandOutputRecordBudget(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := WithAgentExecution(t.Context(), log, slog.String("job_id", "small-writes"), "pc", "run_command", json.RawMessage(`{}`))
	w := AgentCommandWriter(ctx, "stdout", io.Discard)
	for range maxDebugCommandOutputRecords + 100 {
		if _, err := w.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if count := strings.Count(out.String(), `"msg":"agent command output"`); count != maxDebugCommandOutputRecords {
		t.Fatalf("logged %d output records", count)
	}
	if count := strings.Count(out.String(), `"msg":"agent command output truncated"`); count != 1 {
		t.Fatalf("logged %d truncation notices", count)
	}
}
