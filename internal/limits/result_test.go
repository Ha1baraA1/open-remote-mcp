package limits_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type resultEnvelope struct {
	ID      string        `json:"id"`
	Result  device.Result `json:"result"`
	Padding string        `json:"padding,omitempty"`
}

func encodeResult(result device.Result) ([]byte, error) {
	return json.Marshal(resultEnvelope{ID: "call-id", Result: result})
}

func TestFitJSONResultFastPath(t *testing.T) {
	result := device.Result{
		Value: map[string]any{"path": "notes.txt"},
		Image: &device.Image{Data: []byte("small-image"), MIMEType: "image/png"},
	}
	wantFrame, err := encodeResult(result)
	testutil.NoError(t, err)
	calls := 0
	got, frame := limits.FitJSONResult(result, len(wantFrame), func(r device.Result) ([]byte, error) {
		calls++
		return encodeResult(r)
	})
	if calls != 1 || !reflect.DeepEqual(got, result) || string(frame) != string(wantFrame) {
		t.Fatalf("intact fit encoded %d times, result %+v, frame %s", calls, got, frame)
	}
}

func TestFitJSONResultOmitsImageWithoutMutatingResult(t *testing.T) {
	exitCode := 5
	fields := map[string]any{"path": "notes.txt"}
	result := device.Result{
		Value: fields,
		Image: &device.Image{Data: make([]byte, 1000), MIMEType: "image/png"},
		Meta:  &device.ResultMeta{ExitCode: &exitCode},
	}
	got, frame := limits.FitJSONResult(result, 256, encodeResult)
	value := resultValue(t, frame, 256)
	if string(value["image_omitted"]) != "true" || string(value["path"]) != `"notes.txt"` || got.Image != nil ||
		got.Meta == nil || !got.Meta.Truncated || got.Meta.ExitCode == nil || *got.Meta.ExitCode != exitCode {
		t.Fatalf("image omission lost result details: %+v, %s", got, frame)
	}
	testutil.Require(t, !result.Meta.Truncated && result.Image != nil && fields["image_omitted"] == nil, "FitJSONResult mutated the original result")
}

func TestFitJSONResultTrimsStringAndPrioritizesSummary(t *testing.T) {
	exitCode := 4
	text := strings.Repeat("界<&\n\\", 200)
	fields := map[string]any{
		"path": "notes.txt", "device": "pc", "exit_code": 4, "status": "failed", "content": text,
	}
	for i := 0; i < 20; i++ {
		fields[string(rune('A'+i))] = true
	}
	result := device.Result{Value: fields, IsError: true, Meta: &device.ResultMeta{ExitCode: &exitCode, Status: "failed"}}
	got, frame := limits.FitJSONResult(result, 480, encodeResult)
	value := resultValue(t, frame, 480)
	var content string
	if err := json.Unmarshal(value["content"], &content); err != nil || content == "" || len(content) >= len(text) || !strings.HasPrefix(text, content) {
		t.Fatalf("expected a strict text prefix, got %q (error %v)", content, err)
	}
	for field, want := range map[string]string{"path": `"notes.txt"`, "device": `"pc"`, "status": `"failed"`, "exit_code": "4", "truncated": "true"} {
		if string(value[field]) != want {
			t.Fatalf("result field %s = %s, want %s", field, value[field], want)
		}
	}
	testutil.Requiref(t, got.IsError && got.Meta != nil && got.Meta.Truncated && got.Meta.Status == "failed", "lost typed error metadata: %+v", got)
}

func TestFitJSONResultReadFilePage(t *testing.T) {
	const precise = "9007199254740993"
	for _, tc := range []struct {
		name, prefix, tail, wantEnd string
		raw                         bool
	}{
		{"partial line", "甲\n乙", "丙\n末", "42", false},
		{"trailing LF", "甲\n", "乙\n末\n", "41", true},
		{"blank CRLF line", "甲\r\n\r\n", "末\r\n", "42", false},
		{"empty prefix", "", "甲\n乙\n末", "0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]any{
				"path": "notes.txt", "start_line": json.Number("41"), "end_line": 43,
				"file_bytes": json.Number(precise), "total_lines": json.RawMessage(precise),
				"redacted": true, "lossy": true, "content": tc.prefix, "truncated": true,
			}
			preview, err := encodeResult(device.Result{Value: fields, Meta: &device.ResultMeta{Truncated: true}})
			testutil.NoError(t, err)
			fields["content"], fields["truncated"] = tc.prefix+strings.Repeat("界", 100)+tc.tail, false
			result := device.Result{Value: fields}
			if tc.raw {
				raw, err := json.Marshal(fields)
				testutil.NoError(t, err)
				result.Value = json.RawMessage(raw)
			}
			budget := len(preview) + 1 // Too little space for the next UTF-8 rune.
			got, frame := limits.FitJSONResult(result, budget, encodeResult)
			value := resultValue(t, frame, budget)
			var content string
			testutil.NoError(t, json.Unmarshal(value["content"], &content))
			if got.IsError || got.Meta == nil || !got.Meta.Truncated || content != tc.prefix || string(value["end_line"]) != tc.wantEnd ||
				string(value["start_line"]) != "41" || string(value["file_bytes"]) != precise || string(value["total_lines"]) != precise ||
				string(value["truncated"]) != "true" || string(value["redacted"]) != "true" || string(value["lossy"]) != "true" {
				t.Fatalf("invalid fitted page: %s", frame)
			}
			if fields["end_line"] != 43 || fields["truncated"] != false {
				t.Fatal("mutated the original page")
			}
		})
	}
}

func TestFitJSONResultOmitsWholeRevisionBeforeTrimmingPage(t *testing.T) {
	fields := map[string]any{
		"path": "notes.txt", "content": strings.Repeat("a", 500), "file_bytes": 500,
		"start_line": 1, "end_line": 1, "truncated": false,
	}
	page, err := json.Marshal(fields)
	testutil.NoError(t, err)
	original := device.Result{Value: json.RawMessage(page)}
	without, err := encodeResult(original)
	testutil.NoError(t, err)
	revision := "r1." + strings.Repeat("A", 43)
	fields["file_revision"] = revision
	raw, err := json.Marshal(fields)
	testutil.NoError(t, err)
	for _, value := range []any{fields, json.RawMessage(raw)} {
		result := device.Result{Value: value}
		full, err := encodeResult(result)
		testutil.NoError(t, err)
		_, exact := limits.FitJSONResult(result, len(full), encodeResult)
		if string(resultValue(t, exact, len(full))["file_revision"]) != strconv.Quote(revision) {
			t.Fatalf("lost the fitting revision: %s", exact)
		}
		for _, budget := range []int{len(full) - 1, len(without), len(without) - 100} {
			_, want := limits.FitJSONResult(original, budget, encodeResult)
			_, got := limits.FitJSONResult(result, budget, encodeResult)
			if string(got) != string(want) {
				t.Fatalf("revision changed the page at budget %d: got %s, want %s", budget, got, want)
			}
		}
	}
	if fields["file_revision"] != revision {
		t.Fatal("fitting mutated the shared result")
	}
}

func TestFitJSONResultReadFileRedactedLines(t *testing.T) {
	const budget = 320
	for _, tc := range []struct {
		name       string
		start, end any
	}{
		{"multiline replacement", 3, 5},
		{"hidden start", "[redacted]", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]any{
				"path": "notes.txt", "file_bytes": 500, "content": "[redacted]\n" + strings.Repeat("z", 500),
				"start_line": tc.start, "end_line": tc.end, "truncated": true, "redacted": true,
			}
			got, frame := limits.FitJSONResult(device.Result{Value: fields}, budget, encodeResult)
			assertTooLarge(t, got)
			value := resultValue(t, frame, budget)
			if !strings.Contains(string(value["error"]), "smaller line range") || string(value["redacted"]) != "true" ||
				value["content"] != nil || value["end_line"] != nil {
				t.Fatalf("ambiguous page returned a resume cursor: %s", frame)
			}
		})
	}
}

func TestFitJSONResultReadFilePreservesHiddenMetadata(t *testing.T) {
	const budget = 300
	fields := map[string]any{
		"path": "notes.txt", "file_bytes": "[redacted]", "content": strings.Repeat("x\n", 500),
		"start_line": 10, "end_line": "[redacted]", "truncated": "[redacted]", "redacted": true,
	}
	raw, err := json.Marshal(fields)
	testutil.NoError(t, err)
	got, frame := limits.FitJSONResult(device.Result{Value: json.RawMessage(raw)}, budget, encodeResult)
	value := resultValue(t, frame, budget)
	if got.IsError || got.Meta == nil || !got.Meta.Truncated || len(value["content"]) <= 2 || value["total_lines"] != nil ||
		string(value["end_line"]) != `"[redacted]"` || string(value["truncated"]) != `"[redacted]"` || string(value["file_bytes"]) != `"[redacted]"` {
		t.Fatalf("changed hidden metadata: %s", frame)
	}
}

func TestFitJSONResultLeavesUncutAndUnrelatedLineRangesAlone(t *testing.T) {
	const budget = 300
	fields := map[string]any{
		"path": "notes.txt", "file_bytes": 500, "content": "[redacted]\nlast", "other": strings.Repeat("x", 500),
		"start_line": 3, "end_line": 5, "truncated": false, "redacted": true,
	}
	_, frame := limits.FitJSONResult(device.Result{Value: fields}, budget, encodeResult)
	value := resultValue(t, frame, budget)
	if string(value["content"]) != `"[redacted]\nlast"` || string(value["end_line"]) != "5" {
		t.Fatalf("changed the original range of an intact page: %s", frame)
	}
	delete(fields, "file_bytes")
	delete(fields, "other")
	fields["content"] = strings.Repeat("z", 500)
	_, frame = limits.FitJSONResult(device.Result{Value: fields}, budget, encodeResult)
	value = resultValue(t, frame, budget)
	if len(value["content"]) <= 2 || string(value["end_line"]) != "5" {
		t.Fatalf("changed unrelated line metadata: %s", frame)
	}
}

func TestFitJSONResultKeepsImageOmissionAfterValueTruncation(t *testing.T) {
	result := device.Result{
		Value: map[string]any{"path": "image.png", "description": strings.Repeat("描述", 500)},
		Image: &device.Image{Data: make([]byte, 1024), MIMEType: "image/png"},
	}
	got, frame := limits.FitJSONResult(result, 220, encodeResult)
	value := resultValue(t, frame, 220)
	if got.Image != nil || string(value["image_omitted"]) != "true" || string(value["truncated"]) != "true" ||
		string(value["path"]) != `"image.png"` || got.Meta == nil || !got.Meta.Truncated {
		t.Fatalf("lost omission marker or metadata after value truncation: %s", frame)
	}
}

func TestFitJSONResultTrimsArraysByWholeElement(t *testing.T) {
	for _, tc := range []struct {
		name  string
		items any
	}{
		{"any slice", []any{int64(12345678901234567), strings.Repeat("x", 300), "tail"}},
		{"typed slice", []int64{12345678901234567, 12345678901234568, 12345678901234569, 12345678901234570, 12345678901234571}},
		{"raw JSON", json.RawMessage(`[12345678901234567,12345678901234568,12345678901234569,12345678901234570,12345678901234571]`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := encodeResult(device.Result{
				Value: map[string]any{"truncated": true},
				Meta:  &device.ResultMeta{Truncated: true},
			})
			testutil.NoError(t, err)
			result := device.Result{Value: map[string]any{"items": tc.items}}
			for _, tc := range []struct {
				fieldBudget int
				want        string
			}{{10, "[]"}, {20, "[12345678901234567]"}} {
				budget := len(base) + len(`,"items":`) + tc.fieldBudget
				_, frame := limits.FitJSONResult(result, budget, encodeResult)
				if value := resultValue(t, frame, budget); string(value["items"]) != tc.want {
					t.Errorf("budget %d got array %q, want %s", tc.fieldBudget, value["items"], tc.want)
				}
			}
		})
	}
}

func TestFitJSONResultRechecksFinalEnvelope(t *testing.T) {
	const budget = 300
	encode := func(result device.Result) ([]byte, error) {
		envelope := resultEnvelope{ID: "call-id", Result: result}
		if fields, ok := result.Value.(map[string]any); ok && fields["path"] != nil {
			envelope.Padding = strings.Repeat("x", budget)
		}
		return json.Marshal(envelope)
	}
	got, frame := limits.FitJSONResult(device.Result{Value: map[string]any{"path": "work"}}, budget, encode)
	assertTooLarge(t, got)
	if value := resultValue(t, frame, budget); string(value["status"]) != `"result_too_large"` {
		t.Fatalf("incorrect fallback frame: %s", frame)
	}
}

func TestFitJSONResultFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		budget int
		encode func(device.Result) ([]byte, error)
	}{
		{"tiny budget", 1, encodeResult},
		{"encoder error", 256, func(device.Result) ([]byte, error) { return []byte("partial"), errors.New("cannot encode") }},
		{"empty frame", 256, func(device.Result) ([]byte, error) { return []byte{}, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, frame := limits.FitJSONResult(device.Result{Value: "contents"}, tc.budget, tc.encode)
			assertTooLarge(t, got)
			testutil.Requiref(t, frame == nil, "failed encoding returned a frame: %q", frame)
		})
	}
}

func resultValue(t *testing.T, frame []byte, budget int) map[string]json.RawMessage {
	t.Helper()
	var envelope struct {
		Result struct {
			Value map[string]json.RawMessage `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(frame, &envelope); len(frame) > budget || err != nil {
		t.Fatalf("invalid result frame (%d/%d bytes): %s, %v", len(frame), budget, frame, err)
	}
	return envelope.Result.Value
}

func assertTooLarge(t *testing.T, result device.Result) {
	t.Helper()
	if !result.IsError || result.Meta == nil || result.Meta.Status != "result_too_large" || !result.Meta.Truncated {
		t.Fatalf("expected result_too_large, got %+v", result)
	}
}
