package limits_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestUTF8Boundaries(t *testing.T) {
	for _, test := range []struct {
		data string
		want int
	}{
		{"", 0}, {"a", 0}, {"a\xc3", 1}, {"a\xe4\xb8", 2}, {"a\xf0\x9f\x90", 3},
		{"猫", 0}, {"\xff", 0}, {"\x80", 0}, {"\xe0\x80", 0}, {"\xf4\x90", 0},
	} {
		if got := limits.TrailingIncompleteUTF8([]byte(test.data)); got != test.want {
			t.Errorf("TrailingIncompleteUTF8(%q) = %d, want %d", test.data, got, test.want)
		}
	}
	if got := limits.TruncateUTF8("a猫b", 3); got != "a" {
		t.Errorf("TruncateUTF8 cut a rune: %q", got)
	}
	if got := limits.TruncateValidUTF8("a\xff\xff猫", 5); got != "a\uFFFD" {
		t.Errorf("TruncateValidUTF8 did not sanitize before truncation: %q", got)
	}
}

func TestValidText(t *testing.T) {
	for _, test := range []struct {
		data string
		want bool
	}{
		{"", true}, {"hello\t世界\n\r\uFFFD", true},
		{"a\x00b", false}, {"a\x7f", false}, {"a\u0085b", false}, {"\xc3", false},
	} {
		if got := limits.ValidText(test.data); got != test.want {
			t.Errorf("ValidText(%q) = %v, want %v", test.data, got, test.want)
		}
		if got := limits.ValidTextBytes([]byte(test.data)); got != test.want {
			t.Errorf("ValidTextBytes(%q) = %v, want %v", test.data, got, test.want)
		}
	}
}

func TestSanitizeLossyTextBytes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		data      string
		want      string
		wantFirst int
	}{
		{name: "empty", data: "", want: "", wantFirst: -1},
		{name: "valid utf8 and literal replacement char", data: "ok\t世界\r\n\uFFFD", want: "ok\t世界\r\n\uFFFD", wantFirst: -1},
		{name: "invalid utf8 bytes", data: "ab\xff\xfe界", want: "ab\uFFFD\uFFFD界", wantFirst: 2},
		{name: "c0 del and c1 controls", data: "a\x1b[31m\x08\x7f\u0085b", want: "a\uFFFD[31m\uFFFD\uFFFD\uFFFDb", wantFirst: 1},
		{name: "truncated trailing utf8", data: "end\xe7\x95", want: "end\uFFFD\uFFFD", wantFirst: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, first := limits.SanitizeLossyTextBytes([]byte(tc.data))
			if got != tc.want || first != tc.wantFirst || !limits.ValidText(got) {
				t.Fatalf("SanitizeLossyTextBytes(%q) = (%q, %d), want (%q, %d)", tc.data, got, first, tc.want, tc.wantFirst)
			}
		})
	}
}

func TestOTLPValidation(t *testing.T) {
	for _, endpoint := range []string{"http://localhost:1", "https://collector.example:65535/v1/traces", "http://[::1]:4318", "https://collector.example"} {
		if err := limits.ValidateOTLPEndpoint(endpoint); err != nil {
			t.Errorf("valid endpoint %q rejected: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{
		"", "host:4318", "file:///tmp/traces", "https://:4318", "https:opaque",
		"http://host:0", "http://host:65536", "http://host:https", "http://host:+3",
		"https://user:secret@host", "http://host?", "http://host?x=y", "http://host#", "http://host#fragment",
		"http://host/path with space", "http://host/\t", "http://host/\x7f", "http://host/\u00a0",
	} {
		if err := limits.ValidateOTLPEndpoint(endpoint); err == nil {
			t.Errorf("invalid endpoint %q accepted", endpoint)
		} else if strings.Contains(err.Error(), "secret") {
			t.Error("validation error exposed a credential")
		}
	}
	for _, name := range []string{"Agent.Hub_1-x", strings.Repeat("a", 128)} {
		if err := limits.ValidateTelemetryServiceName(name); err != nil {
			t.Errorf("valid service name %q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"", "hub service", "服务", "hub/trace", strings.Repeat("a", 129)} {
		if err := limits.ValidateTelemetryServiceName(name); err == nil {
			t.Errorf("invalid service name %q accepted", name)
		}
	}
}

func TestJSONEscapedStringPrefix(t *testing.T) {
	text := "a<\n\\\"\u2028猫\xff"
	for budget := 2; budget < 40; budget++ {
		prefix, size := limits.JSONEscapedStringPrefix(text, budget)
		got, err := json.Marshal(prefix)
		if err != nil || len(got) != size || size > budget {
			t.Fatalf("budget %d got %q with size %d and error %v", budget, got, size, err)
		}
		if len(prefix) < len(text) {
			_, next := utf8.DecodeRuneInString(text[len(prefix):])
			extended, _ := json.Marshal(text[:len(prefix)+next])
			if len(extended) <= budget {
				t.Fatalf("budget %d stopped too early at %q", budget, prefix)
			}
		}
	}
}

func TestPreviewJSONArgs(t *testing.T) {
	raw := json.RawMessage(`{"content":"` + strings.Repeat("猫<&", 150) + `","path":"notes.txt","cwd":"/work"}`)
	full, truncated := limits.PreviewJSONArgs(raw, len(raw))
	testutil.Require(t, bytes.Equal(full, raw) && !truncated, "preview changed input that already fit")
	got, truncated := limits.PreviewJSONArgs(raw, 200)
	var fields map[string]string
	if !truncated || len(got) > 200 || !utf8.Valid(got) || json.Unmarshal(got, &fields) != nil {
		t.Fatalf("invalid truncated preview: %q", got)
	}
	if fields["path"] != "notes.txt" || fields["cwd"] != "/work" || !strings.Contains(fields["content"], "(truncated,") {
		t.Fatalf("preview did not preserve context and mark content: %q", got)
	}

	for _, input := range []json.RawMessage{raw, json.RawMessage(`["cat", "dog"]`), json.RawMessage(`{"invalid":`), json.RawMessage("\"\xff\"")} {
		for budget := 1; budget < 64; budget++ {
			preview, _ := limits.PreviewJSONArgs(input, budget)
			if len(preview) > budget || !json.Valid(preview) || !utf8.Valid(preview) {
				t.Fatalf("budget %d got invalid preview: %q", budget, preview)
			}
		}
	}
	if preview, truncated := limits.PreviewJSONArgs(raw, 0); preview != nil || !truncated {
		t.Fatalf("zero-budget preview = %q, %v", preview, truncated)
	}
}

func TestArgumentShapeReportsTypesOnly(t *testing.T) {
	raw := json.RawMessage(`{"secret-name":"secret-value","number":-2,"true":true,"false":false,"object":{},"items":[],"null":null}`)
	var fields map[string]json.RawMessage
	testutil.NoError(t, json.Unmarshal(raw, &fields))
	fields["number"] = json.RawMessage("  \n-2")
	want := map[string]int{"fields": 7, "string": 1, "number": 1, "boolean": 2, "object": 1, "array": 1, "null": 1}
	if got := limits.ArgumentShape(raw); !reflect.DeepEqual(got, want) {
		t.Errorf("ArgumentShape = %v, want %v", got, want)
	}
	if got := limits.ArgumentShapeFromFields(fields); !reflect.DeepEqual(got, want) {
		t.Errorf("ArgumentShapeFromFields = %v, want %v", got, want)
	}
	if got := limits.ArgumentShape(json.RawMessage(`{"secret":true,`)); got["fields"] != 0 {
		t.Errorf("invalid input returned a partial shape: %v", got)
	}
}
