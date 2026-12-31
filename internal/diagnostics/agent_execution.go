package diagnostics

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"runtime/debug"
	"slices"
	"sync"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

type agentExecutionKey struct{}

const (
	maxDebugInputJSONBytes       = 16 << 10
	maxDebugCommandOutputBytes   = 64 << 10
	maxDebugCommandOutputRecords = 256
)

type agentExecution struct {
	log    *slog.Logger
	fields [4]slog.Attr

	mu               sync.Mutex
	writers          []*agentCommandWriter
	outputBytes      int
	outputRecords    int
	outputTruncation bool
}

// WithAgentExecution adds local diagnostics to an execution context.
func WithAgentExecution(ctx context.Context, log *slog.Logger, id slog.Attr, deviceID, tool string, args json.RawMessage) context.Context {
	execution := &agentExecution{
		log: log,
		fields: [4]slog.Attr{
			id, slog.String("device_id", deviceID), slog.String("tool_name", tool),
			slog.String("request_id", device.CallInfoFrom(ctx).RequestID),
		},
	}
	if log.Enabled(ctx, slog.LevelDebug) {
		preview := sanitizeRawJSONForLog(args, maxDebugInputJSONBytes)
		log.LogAttrs(ctx, slog.LevelDebug, "agent tool input", append(execution.fields[:], slog.Any("arguments", preview))...)
	}
	return context.WithValue(ctx, agentExecutionKey{}, execution)
}

func sanitizeRawJSONForLog(raw json.RawMessage, maxBytes int) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) <= maxBytes && utf8.Valid(raw) {
		if encoded, err := json.Marshal(raw); err == nil && len(encoded) <= maxBytes {
			return encoded
		}
	}
	const start = `{"preview":`
	const end = `,"log_truncated":true}`
	budget := maxBytes - len(start) - len(end)
	if budget < 2 {
		return nil
	}
	sample := raw[:min(budget, len(raw))]
	sample = sample[:len(sample)-limits.TrailingIncompleteUTF8(sample)]
	prefix, _ := limits.JSONEscapedStringPrefix(string(sample), budget)
	preview, _ := json.Marshal(prefix)
	out := make(json.RawMessage, 0, len(start)+len(preview)+len(end))
	out = append(out, start...)
	out = append(out, preview...)
	return append(out, end...)
}

func (e *agentExecution) flushWriters() {
	e.mu.Lock()
	writers := slices.Clone(e.writers)
	e.mu.Unlock()
	for _, w := range writers {
		w.flush()
	}
}

// LogAgentResult records the executor result before tunnel size limits or
// cancellation handling replace any of its content.
func LogAgentResult(ctx context.Context, result device.Result) {
	e, _ := ctx.Value(agentExecutionKey{}).(*agentExecution)
	if e == nil {
		return
	}
	e.flushWriters()
	if !e.log.Enabled(ctx, slog.LevelDebug) {
		return
	}
	// Stream writes are best effort: retain a bounded result preview even when
	// output was also streamed, since a handler or a level change can drop it.
	sanitized := sanitizeResultForLog(result)
	e.log.LogAttrs(ctx, slog.LevelDebug, "agent tool result", append(e.fields[:], slog.Any("result", sanitized))...)
}

func LogAgentPanic(ctx context.Context, value any) {
	e, _ := ctx.Value(agentExecutionKey{}).(*agentExecution)
	if e == nil || !e.log.Enabled(ctx, slog.LevelDebug) {
		return
	}
	e.log.LogAttrs(ctx, slog.LevelDebug, "agent tool panic",
		append(e.fields[:], slog.Any("panic", value), slog.String("stack", string(debug.Stack())))...)
}

// AgentCommandWriter captures command bytes locally, independently of the
// bounded tool result and the best-effort progress stream. Both output streams
// share a per-execution debug-log budget; forwarding is never truncated here.
func AgentCommandWriter(ctx context.Context, stream string, next io.Writer) io.Writer {
	e, _ := ctx.Value(agentExecutionKey{}).(*agentExecution)
	if e == nil {
		return next
	}
	w := &agentCommandWriter{ctx: ctx, execution: e, stream: stream, next: next}
	e.mu.Lock()
	e.writers = append(e.writers, w)
	e.mu.Unlock()
	return w
}

type agentCommandWriter struct {
	ctx       context.Context
	execution *agentExecution
	stream    string
	next      io.Writer

	mu      sync.Mutex
	pending []byte
}

func (w *agentCommandWriter) Write(data []byte) (int, error) {
	n, err := w.next.Write(data)
	e := w.execution
	w.mu.Lock()
	defer w.mu.Unlock()
	if !e.log.Enabled(w.ctx, slog.LevelDebug) {
		w.pending = nil
		return n, err
	}
	buf := data
	if len(w.pending) > 0 {
		buf = append(w.pending, data...)
		w.pending = nil
	}
	tail := limits.TrailingIncompleteUTF8(buf)
	if tail > 0 {
		w.pending = append(w.pending[:0], buf[len(buf)-tail:]...)
		buf = buf[:len(buf)-tail]
	}
	w.emitChunksLocked(buf)
	return n, err
}

func (w *agentCommandWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.emitChunksLocked(w.pending)
	w.pending = nil
}

func (w *agentCommandWriter) emitChunksLocked(data []byte) {
	e := w.execution
	for len(data) > 0 {
		if !e.log.Enabled(w.ctx, slog.LevelDebug) {
			return
		}
		const chunkBytes = 4 << 10
		end := min(chunkBytes, len(data))
		if end < len(data) {
			end -= limits.TrailingIncompleteUTF8(data[:end])
		}
		accepted, notify := e.reserveCommandOutput(end)
		chunk := data[:accepted]
		data = data[accepted:]
		if accepted == 0 {
			if notify {
				w.logOutputTruncation()
			}
			return
		}
		encoding := "utf-8"
		var output string
		if utf8.Valid(chunk) {
			output = string(chunk)
		} else {
			encoding = "base64"
			output = base64.StdEncoding.EncodeToString(chunk)
		}
		e.log.LogAttrs(w.ctx, slog.LevelDebug, "agent command output",
			append(e.fields[:], slog.String("stream", w.stream), slog.String("encoding", encoding), slog.String("output", output))...)
		if notify {
			w.logOutputTruncation()
			return
		}
	}
}

func (e *agentExecution) reserveCommandOutput(size int) (int, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	accepted := 0
	if e.outputRecords < maxDebugCommandOutputRecords {
		accepted = min(size, maxDebugCommandOutputBytes-e.outputBytes)
	}
	if accepted > 0 {
		e.outputBytes += accepted
		e.outputRecords++
	}
	if accepted < size && !e.outputTruncation {
		e.outputTruncation = true
		return accepted, true
	}
	return accepted, false
}

func (w *agentCommandWriter) logOutputTruncation() {
	w.execution.log.LogAttrs(w.ctx, slog.LevelDebug, "agent command output truncated",
		append(w.execution.fields[:], slog.Int("bytes_limit", maxDebugCommandOutputBytes),
			slog.Int("records_limit", maxDebugCommandOutputRecords))...)
}
