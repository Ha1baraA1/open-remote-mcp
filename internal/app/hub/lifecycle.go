//go:build linux && !android

package hub

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

// Align with the 65-second container grace period while covering 45-second
// synchronous tool calls and trailing control-plane / database drain.
const hubShutdownBudget = 62 * time.Second

type hubLifecycle struct {
	closeOnce          sync.Once
	drainIncomplete    bool
	metrics            *hubMetrics
	events             *eventstream.Broker
	listeners          hubListeners
	approvals          *toolpolicy.HumanQueue
	stopApprovalEvents func(context.Context) error
	control            *tunnelhub.ControlPlane
	jobs               *jobs.Service
	drainHistory       func(context.Context) error
	stopCleanup        func(context.Context) error
	tracer             *telemetry.Tracer
	db                 io.Closer
	log                *slog.Logger
}

// shutdown drains the same resources on a partial startup or a serving exit.
func (h *hubLifecycle) shutdown() {
	h.closeOnce.Do(h.closeResources)
}

func (h *hubLifecycle) closeResources() {
	ctx, cancel := context.WithTimeout(context.Background(), hubShutdownBudget)
	defer cancel()
	if h.metrics != nil {
		h.metrics.ready.Store(false)
	}
	if h.events != nil {
		h.events.Close()
	}
	if h.stopApprovalEvents != nil {
		h.closeWithin(ctx, "approval notifications", time.Second, h.stopApprovalEvents)
	}
	if h.approvals != nil {
		h.approvals.Drain()
	}
	if h.jobs != nil {
		h.jobs.DrainWaits()
	}
	h.closeWithin(ctx, "HTTP listeners", 45*time.Second, h.listeners.shutdown)
	if h.drainHistory != nil {
		h.closeWithin(ctx, "tool call history", 2*time.Second, h.drainHistory)
	}
	if h.approvals != nil {
		h.approvals.Close()
	}
	if h.control != nil {
		h.closeWithin(ctx, "control plane", 5*time.Second, h.control.Close)
	}
	if h.jobs != nil {
		h.closeWithin(ctx, "job service", 5*time.Second, h.jobs.CloseContext)
	}
	if h.stopCleanup != nil {
		h.closeWithin(ctx, "database cleanup", 2*time.Second, h.stopCleanup)
	}
	h.closeWithin(ctx, "tracer", 3*time.Second, h.tracer.Shutdown)
	if h.db != nil {
		h.closeWithin(ctx, "database", hubShutdownBudget, func(ctx context.Context) error {
			return waitForClose(ctx, h.db)
		})
	}
}

func (h *hubLifecycle) closeWithin(parent context.Context, resource string, budget time.Duration, close func(context.Context) error) {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	if err := close(ctx); err != nil {
		h.drainIncomplete = true
		h.log.WarnContext(ctx, "shutdown did not finish", "resource", resource)
	}
}

// Database close does not accept a context. Start the close even
// during a failed shutdown, while keeping the process wait bounded.
func waitForClose(ctx context.Context, closer io.Closer) error {
	done := make(chan error, 1)
	go func() { done <- closer.Close() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func startWorker(parent context.Context, run func(context.Context)) func(context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(ctx)
	}()
	return func(shutdown context.Context) error {
		cancel()
		select {
		case <-done:
			return nil
		case <-shutdown.Done():
			return shutdown.Err()
		}
	}
}

func startCleanup(parent context.Context, db *store.Store, metrics *hubMetrics, log *slog.Logger) func(context.Context) error {
	return startWorker(context.WithoutCancel(parent), func(ctx context.Context) {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runCtx, stop := context.WithTimeout(ctx, 30*time.Second)
				err := db.Cleanup(runCtx)
				stop()
				if ctx.Err() == nil {
					metrics.observeCleanup(err)
					if err != nil {
						log.ErrorContext(ctx, "database cleanup failed", "error", store.SanitizeDBError("cleanup database", err))
					}
				}
			}
		}
	})
}
