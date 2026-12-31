package telemetry

import (
	"context"
	"log/slog"

	"go.opentelemetry.io/otel/trace"
)

// NewTraceHandler adds valid trace identifiers to context-aware log records.
func NewTraceHandler(next slog.Handler) slog.Handler {
	return &traceHandler{next: next}
}

type traceHandler struct {
	next   slog.Handler
	fields traceFields
}

type traceFields uint8

const (
	traceIDField traceFields = 1 << iota
	spanIDField
	allTraceFields = traceIDField | spanIDField
)

func (h *traceHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *traceHandler) Handle(ctx context.Context, record slog.Record) error {
	if span := trace.SpanContextFromContext(ctx); span.IsValid() && h.fields != allTraceFields {
		fields := h.fields
		record.Attrs(func(attr slog.Attr) bool {
			fields |= fieldsForAttr(attr)
			return fields != allTraceFields
		})
		if fields != allTraceFields {
			record = record.Clone()
			if fields&traceIDField == 0 {
				record.AddAttrs(slog.String("trace_id", span.TraceID().String()))
			}
			if fields&spanIDField == 0 {
				record.AddAttrs(slog.String("span_id", span.SpanID().String()))
			}
		}
	}
	return h.next.Handle(ctx, record)
}

func (h *traceHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	fields := h.fields
	for _, attr := range attrs {
		fields |= fieldsForAttr(attr)
	}
	return &traceHandler{next: h.next.WithAttrs(attrs), fields: fields}
}

func (h *traceHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &traceHandler{next: h.next.WithGroup(name)}
}

func fieldsForAttr(attr slog.Attr) traceFields {
	switch attr.Key {
	case "trace_id":
		return traceIDField
	case "span_id":
		return spanIDField
	case "":
		if attr.Value.Kind() == slog.KindGroup {
			var fields traceFields
			for _, nested := range attr.Value.Group() {
				fields |= fieldsForAttr(nested)
			}
			return fields
		}
	}
	return 0
}
