package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"go.opentelemetry.io/otel/trace"
)

func TestTraceHandlerInjectsOnlyValidContext(t *testing.T) {
	var output bytes.Buffer
	log := slog.New(NewTraceHandler(slog.NewJSONHandler(&output, nil))).With("component", "hub")
	traceID, err := trace.TraceIDFromHex("0123456789abcdef0123456789abcdef")
	testutil.NoError(t, err)
	spanID, err := trace.SpanIDFromHex("0123456789abcdef")
	testutil.NoError(t, err)
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: traceID, SpanID: spanID}))
	log.InfoContext(ctx, "audit")
	log.WithGroup("nested").ErrorContext(ctx, "error")
	log.InfoContext(context.Background(), "untraced")
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("unexpected logs: %s", output.String())
	}
	var first, second, third map[string]any
	for i, dst := range []*map[string]any{&first, &second, &third} {
		testutil.NoError(t, json.Unmarshal([]byte(lines[i]), dst))
	}
	if first["trace_id"] != traceID.String() || first["span_id"] != spanID.String() || first["component"] != "hub" {
		t.Fatalf("missing trace metadata: %#v", first)
	}
	nested, ok := second["nested"].(map[string]any)
	if !ok || nested["trace_id"] != traceID.String() || nested["span_id"] != spanID.String() {
		t.Fatalf("grouped record lost trace metadata: %#v", second)
	}
	if _, ok := third["trace_id"]; ok {
		t.Fatalf("untraced record has trace ID: %#v", third)
	}
}

func TestTraceHandlerPreservesExistingIDs(t *testing.T) {
	span := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{1}})
	ctx := trace.ContextWithSpanContext(t.Context(), span)
	var output bytes.Buffer
	log := slog.New(NewTraceHandler(slog.NewJSONHandler(&output, nil)))
	log.InfoContext(ctx, "record attribute", "trace_id", "supplied-trace")
	log.With(slog.Group("", "span_id", "bound-span")).InfoContext(ctx, "bound attribute")
	log.WithGroup("nested").With("trace_id", "bound-trace").InfoContext(ctx, "grouped attributes", "span_id", "supplied-span")

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	want := [][2]string{
		{"supplied-trace", span.SpanID().String()},
		{span.TraceID().String(), "bound-span"},
		{"bound-trace", "supplied-span"},
	}
	if len(lines) != len(want) {
		t.Fatalf("unexpected logs: %s", output.String())
	}
	for i, line := range lines {
		testutil.Requiref(t, strings.Count(line, `"trace_id":`) == 1 && strings.Count(line, `"span_id":`) == 1, "duplicate or missing trace identifiers: %s", line)
		var record map[string]any
		testutil.NoError(t, json.Unmarshal([]byte(line), &record))
		if nested, ok := record["nested"].(map[string]any); ok {
			record = nested
		}
		if record["trace_id"] != want[i][0] || record["span_id"] != want[i][1] {
			t.Fatalf("trace identifiers = %v, %v, want %v", record["trace_id"], record["span_id"], want[i])
		}
	}
}
