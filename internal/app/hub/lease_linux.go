//go:build linux && !android

package hub

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

var errHubDrainIncomplete = errors.New("Hub shutdown incomplete; the database lock is held until the process exits")

type hubLeaseGuard struct {
	lease  *store.HubLease
	lost   context.Context
	reject context.CancelCauseFunc
	stop   context.CancelFunc
	done   chan struct{}
}

func acquireHubLease(ctx context.Context, db *store.Store, onLoss func(error)) (*hubLeaseGuard, error) {
	acquireCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lease, err := db.AcquireHubLease(acquireCtx)
	if err != nil {
		return nil, store.SanitizeDBError("acquire Hub lease", err)
	}
	// The probe and lock outlive graceful draining. Requests and jobs are
	// canceled early only when the lock is no longer valid.
	watch, stop := context.WithCancel(context.WithoutCancel(ctx))
	lost, lose := context.WithCancelCause(context.WithoutCancel(ctx))
	guard := &hubLeaseGuard{lease: lease, lost: lost, reject: lose, stop: stop, done: make(chan struct{})}
	go func() {
		defer close(guard.done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-watch.Done():
				return
			case <-ticker.C:
				probe, cancel := context.WithTimeout(watch, 2*time.Second)
				err := lease.Check(probe)
				cancel()
				if err != nil && watch.Err() == nil {
					err = store.SanitizeDBError("Hub lease lost", err)
					lose(err)
					onLoss(err)
					return
				}
			}
		}
	}()
	return guard, nil
}

func (g *hubLeaseGuard) protect(listeners hubListeners) {
	for _, listener := range listeners {
		srv := listener.server
		srv.BaseContext = func(net.Listener) context.Context { return g.lost }
		next := srv.Handler
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if g.lost.Err() != nil {
				http.Error(w, "hub_lease_lost", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (g *hubLeaseGuard) close(log *slog.Logger) {
	g.stop()
	<-g.done
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := g.lease.Close(ctx); err != nil {
		log.WarnContext(ctx, "Hub lease release failed", "error", store.SanitizeDBError("release Hub lease", err))
	}
}
