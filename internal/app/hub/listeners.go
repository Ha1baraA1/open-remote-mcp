//go:build linux && !android

package hub

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
)

type hubListener struct {
	name, address string
	server        *http.Server
	listener      net.Listener
}

type hubListeners []hubListener

func newListeners(cfg config.ListenConfig, metrics *hubMetrics, public, agent, admin, console http.Handler) hubListeners {
	// net/http clears its connection deadlines on Hijack; the tunnel then
	// owns its frame write deadlines and heartbeats.
	agent = fixedDeadlines(15*time.Second, 15*time.Second, agent)
	return hubListeners{
		{name: "public", address: cfg.Public, server: &http.Server{
			Handler: metrics.middleware("public", public), ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10,
		}},
		{name: "agent", address: cfg.Agent, server: &http.Server{
			Handler: metrics.middleware("agent", agent), ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10,
		}},
		{name: "admin", address: cfg.Admin, server: &http.Server{
			Handler: metrics.middleware("admin", admin), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		}},
		{name: "console", address: cfg.Console, server: &http.Server{
			Handler: metrics.middleware("console", console), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		}},
	}
}

func fixedDeadlines(read, write time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		now := time.Now()
		_ = controller.SetReadDeadline(now.Add(read))
		_ = controller.SetWriteDeadline(now.Add(write))
		next.ServeHTTP(w, r)
	})
}

func tracedRequests(tracer *telemetry.Tracer, operation string, next http.Handler) http.Handler {
	return tracer.ContextHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := telemetry.Start(r.Context(), operation)
		defer span.End()
		next.ServeHTTP(w, r.WithContext(ctx))
	}))
}

func (ls hubListeners) bind(listen func(network, address string) (net.Listener, error)) error {
	for i := range ls {
		l, err := listen("tcp", ls[i].address)
		if err != nil {
			for _, bound := range ls[:i] {
				_ = bound.listener.Close()
			}
			return fmt.Errorf("listen %s on %s: %w", ls[i].name, ls[i].address, err)
		}
		ls[i].listener = l
	}
	return nil
}

func (ls hubListeners) actualAddresses() []string {
	addresses := make([]string, len(ls))
	for i, l := range ls {
		addresses[i] = l.listener.Addr().String()
	}
	return addresses
}

func (ls hubListeners) serve() <-chan error {
	errs := make(chan error, len(ls))
	for _, l := range ls {
		go func() {
			errs <- fmt.Errorf("serve %s: %w", l.name, l.server.Serve(l.listener))
		}()
	}
	return errs
}

func (ls hubListeners) shutdown(ctx context.Context) error {
	done := make(chan error, len(ls))
	for _, l := range ls {
		go func() {
			err := l.server.Shutdown(ctx)
			if err != nil {
				_ = l.server.Close()
			}
			// A shutdown between bind and Serve has no registered listener.
			if l.listener != nil {
				_ = l.listener.Close()
			}
			done <- err
		}()
	}
	var shutdownErr error
	for range ls {
		select {
		case err := <-done:
			if err != nil {
				shutdownErr = err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return shutdownErr
}
