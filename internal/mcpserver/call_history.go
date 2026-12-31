package mcpserver

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const callHistoryCapacity = 256

// StartCallHistory returns a server option and its drain function. History writes
// outlive individual requests and stop after the Hub drains its HTTP listeners.
func StartCallHistory(insert func(context.Context, store.ToolCall) error, retention time.Duration,
	metrics *ToolMetrics, log *slog.Logger) (Option, func(context.Context) error) {
	return StartDynamicCallHistory(insert, func() time.Duration { return retention }, metrics, log)
}

// StartDynamicCallHistory records tool call history using a live retention provider.
func StartDynamicCallHistory(insert func(context.Context, store.ToolCall) error, retention func() time.Duration,
	metrics *ToolMetrics, log *slog.Logger) (Option, func(context.Context) error) {
	queue := make(chan store.ToolCall, callHistoryCapacity)
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(done)
		for call := range queue {
			if ctx.Err() != nil {
				metrics.historyDropped.Add(float64(1 + len(queue)))
				return
			}
			writeCtx, stop := context.WithTimeout(ctx, 2*time.Second)
			err := insert(writeCtx, call)
			stop()
			if err != nil {
				metrics.historyWriteErrors.Inc()
				log.WarnContext(ctx, "MCP tool call history write failed", "error", store.SanitizeDBError("insert tool call", err))
			}
		}
	}()

	// A timed-out HTTP drain can leave handlers finishing concurrently with close.
	var gate sync.RWMutex
	closed := false
	record := func(call store.ToolCall) {
		call.ExpiresAt = time.Now().Add(retention())
		if gate.TryRLock() {
			defer gate.RUnlock()
			if !closed {
				select {
				case queue <- call:
					return
				default:
				}
			}
		}
		metrics.historyDropped.Inc()
	}
	drain := func(shutdown context.Context) error {
		gate.Lock()
		if !closed {
			closed = true
			close(queue)
		}
		gate.Unlock()
		defer cancel()
		select {
		case <-done:
			return nil
		case <-shutdown.Done():
			return shutdown.Err()
		}
	}
	return func(s *server) { s.recordCall = record }, drain
}
