package diagnostics

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type previewCommandResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
}

func resultLog(t *testing.T, result device.Result, streamed bool) (json.RawMessage, map[string]any) {
	t.Helper()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := WithAgentExecution(t.Context(), logger, slog.String("call_id", "preview-test"), "pc", "test", json.RawMessage(`{}`))
	if streamed {
		if _, err := AgentCommandWriter(ctx, "stdout", io.Discard).Write([]byte("streamed")); err != nil {
			t.Fatal(err)
		}
	}
	LogAgentResult(ctx, result)
	var raw json.RawMessage
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte{'\n'}) {
		var record map[string]json.RawMessage
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("invalid log JSON: %v", err)
		}
		if value, ok := record["result"]; ok {
			raw = value
		}
	}
	if len(raw) == 0 || len(raw) > maxDebugResultJSONBytes {
		t.Fatalf("result JSON length %d; want 1..%d", len(raw), maxDebugResultJSONBytes)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid result JSON: %v", err)
	}
	return raw, decoded
}

func TestResultPreviewKeepsSmallValues(t *testing.T) {
	values := []any{
		map[string]any{"entries": []map[string]any{{"path": "a<&.go", "size": 3}}, "skipped": 2, "truncated": false},
		map[string]any{"matches": []string{"one", "two"}, "truncated": false},
		previewCommandResult{ExitCode: 3, Stdout: "ok\n", Stderr: "错误", Truncated: false},
		map[string]any{"last_activity": time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), "empty": []string{}},
		map[string]any{"raw": json.RawMessage(`{"value":"<ok>","items":[1,2]}`)},
		map[string]any{"raw": json.RawMessage(`"` + strings.Repeat("x", 5000) + `"`)},
	}
	for _, value := range values {
		t.Run(reflect.TypeOf(value).String(), func(t *testing.T) {
			exitCode := 3
			result := device.Result{
				Value: value, IsError: true,
				Meta: &device.ResultMeta{ExitCode: &exitCode, Status: "nonzero_exit"},
			}
			_, got := resultLog(t, result, false)
			wantRaw, err := json.Marshal(result)
			testutil.NoError(t, err)
			var want map[string]any
			testutil.NoError(t, json.Unmarshal(wantRaw, &want))
			testutil.Requiref(t, reflect.DeepEqual(got, want), "small result changed: got %#v, want %#v", got, want)
		})
	}
}

func TestResultPreviewSamplesActualListShapes(t *testing.T) {
	entries := make([]map[string]any, 1000)
	matches := make([]string, 1000)
	for i := range entries {
		entries[i] = map[string]any{"path": "./" + strings.Repeat("界<&\n", 200), "line": i + 1, "text": strings.Repeat("match", 600)}
		matches[i] = "./" + strings.Repeat("file<&\n", 200)
	}
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"entries", entries},
		{"matches", matches},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := map[string]any{tc.name: tc.value, "truncated": false, "skipped": 3}
			_, result := resultLog(t, device.Result{Value: value}, false)
			testutil.Requiref(t, result["log_truncated"] == true, "missing log truncation flag: %#v", result)
			fields := result["value"].(map[string]any)
			if fields[tc.name+"_count"] != float64(1000) || fields["truncated"] != false || fields["skipped"] != float64(3) {
				t.Fatalf("missing total or tool metadata: %#v", fields)
			}
			sample, ok := fields[tc.name].([]any)
			if !ok || len(sample) == 0 || len(sample) >= 1000 {
				t.Fatalf("missing list sample: %#v", fields[tc.name])
			}
			if tc.name == "entries" {
				entry := sample[0].(map[string]any)
				if entry["line"] != float64(1) || entry["path"] == "" || entry["text_bytes"] != float64(3000) {
					t.Fatalf("entry sample lost useful fields: %#v", entry)
				}
			}
			testutil.Require(t, len(entries) == 1000 && len(matches) == 1000 && len(entries[0]["text"].(string)) == 3000, "logging modified the original result")
		})
	}
}

func TestResultPreviewEscapingUTF8AndImage(t *testing.T) {
	content := strings.Repeat("界<&\n\"\u2028", 10000)
	image := &device.Image{MIMEType: "image/png", Data: bytes.Repeat([]byte{0x89, 0x50, 0x4e, 0x47}, 20000)}
	raw, result := resultLog(t, device.Result{
		Value: map[string]any{"path": "sample.png", "content": content, "truncated": false},
		Image: image, IsError: true,
	}, false)
	fields := result["value"].(map[string]any)
	prefix, ok := fields["content"].(string)
	if !ok || !utf8.ValidString(prefix) || !strings.HasPrefix(content, prefix) || fields["content_bytes"] != float64(len(content)) {
		t.Fatalf("bad UTF-8 preview or byte count: %#v", fields)
	}
	testutil.Requiref(t, result["is_error"] == true && result["log_truncated"] == true, "missing result flags: %#v", result)
	img := result["image"].(map[string]any)
	if img["mime_type"] != "image/png" || img["bytes"] != float64(len(image.Data)) || bytes.Contains(raw, []byte("iVBORw")) {
		t.Fatalf("image data was not summarized: %#v", img)
	}
	testutil.Requiref(t, fields["path"] == "sample.png" && fields["truncated"] == false, "lost file metadata: %#v", fields)
}

func TestResultPreviewRetainsStreamedOutput(t *testing.T) {
	command := previewCommandResult{ExitCode: 7, Stdout: strings.Repeat("输出", 20000), Stderr: strings.Repeat("错误", 20000)}
	for _, streamed := range []bool{true, false} {
		_, result := resultLog(t, device.Result{Value: command}, streamed)
		fields := result["value"].(map[string]any)
		for _, key := range []string{"stdout", "stderr"} {
			prefix, ok := fields[key].(string)
			if !ok || prefix == "" || !utf8.ValidString(prefix) || fields[key+"_bytes"] != float64(len(command.Stdout)) {
				t.Fatalf("missing bounded %s preview (streamed=%v): %#v", key, streamed, fields)
			}
		}
	}
	testutil.Require(t, len(command.Stdout) == 120000 && len(command.Stderr) == 120000, "logging modified command output")
}

func TestResultPreviewCountsDoNotReplaceExistingFields(t *testing.T) {
	value := map[string]any{
		"content": strings.Repeat("x", 20000), "content_bytes": "original",
		"matches": make([]string, 1000), "matches_count": "original",
	}
	_, result := resultLog(t, device.Result{Value: value}, false)
	fields := result["value"].(map[string]any)
	testutil.Requiref(t, fields["content_bytes"] == "original" && fields["matches_count"] == "original", "preview overwrote existing fields: %#v", fields)
	if fields["content"].(map[string]any)["bytes"] != float64(20000) || fields["matches"].(map[string]any)["total"] != float64(1000) {
		t.Fatalf("missing counts for colliding names: %#v", fields)
	}
}

func TestResultPreviewBoundsCyclicPointersAndUnknownValues(t *testing.T) {
	var cycle any
	cycle = &cycle
	value := map[string]any{"cycle": cycle, "nested": map[string]any{"loop": cycle}}
	_, result := resultLog(t, device.Result{Value: value}, false)
	testutil.Requiref(t, result["log_truncated"] == true, "cyclic value was not marked as truncated: %#v", result)
	fields := result["value"].(map[string]any)
	testutil.Requiref(t, fields["cycle"] == nil && fields["nested"].(map[string]any)["loop"] == nil, "cyclic value was not omitted: %#v", fields)
}

type previewUnknownMarshaler struct{}

func (previewUnknownMarshaler) MarshalJSON() ([]byte, error) {
	panic("unknown marshaler must not run in a bounded debug preview")
}

func TestResultPreviewBoundsUnusualValues(t *testing.T) {
	invalidUTF8 := strings.Repeat("界\xff<&\n", 10000)
	manyFields := make(map[string]any)
	for i := 0; i < 40; i++ {
		manyFields[strings.Repeat("<&", 20)+string(rune('A'+i))] = strings.Repeat("<&\n", 10000)
	}
	values := []any{
		invalidUTF8,
		manyFields,
		json.RawMessage(`"` + strings.Repeat("x", 20000) + `"`),
		previewUnknownMarshaler{},
	}
	for i, value := range values {
		_, result := resultLog(t, device.Result{
			Value: value, IsError: true,
			Image: &device.Image{MIMEType: strings.Repeat("界<&", 10000), Data: []byte{1, 2, 3}},
		}, false)
		testutil.Requiref(t, result["log_truncated"] == true && result["is_error"] == true, "case %d missing truncation/error flags: %#v", i, result)
		image := result["image"].(map[string]any)
		if image["bytes"] != float64(3) || image["mime_type_bytes"] != float64(len(strings.Repeat("界<&", 10000))) {
			t.Fatalf("case %d has incorrect image summary: %#v", i, image)
		}
	}
}
