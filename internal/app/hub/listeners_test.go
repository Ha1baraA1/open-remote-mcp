//go:build linux && !android

package hub

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestListenerTimeouts(t *testing.T) {
	_, metrics := openMetricsFixture(t)
	cfg := config.ListenConfig{Public: ":8080", Agent: ":8081", Admin: ":8082", Console: ":8083"}
	handler := http.NotFoundHandler()
	listeners := newListeners(cfg, metrics, handler, handler, handler, handler)
	if len(listeners) != 4 {
		t.Fatalf("got %d listeners, want 4", len(listeners))
	}
	byName := make(map[string]hubListener, len(listeners))
	for _, listener := range listeners {
		byName[listener.name] = listener
	}
	// Check server-level budgets directly so the route-level deadlines can be
	// tested independently without waiting for real connection timeouts.
	for _, tc := range []struct {
		name, address     string
		read, write, idle time.Duration
		maxHeaderBytes    int
	}{
		{name: "public", address: cfg.Public, idle: 2 * time.Minute, maxHeaderBytes: 32 << 10},
		{name: "agent", address: cfg.Agent, idle: 2 * time.Minute, maxHeaderBytes: 32 << 10},
		{name: "admin", address: cfg.Admin, read: 15 * time.Second, write: 30 * time.Second, idle: time.Minute, maxHeaderBytes: 16 << 10},
		{name: "console", address: cfg.Console, read: 30 * time.Second, idle: 2 * time.Minute, maxHeaderBytes: 16 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, ok := byName[tc.name]
			if !ok {
				t.Fatalf("missing %s listener", tc.name)
			}
			s := listener.server
			if listener.address != tc.address {
				t.Errorf("address = %q, want %q", listener.address, tc.address)
			}
			if s.ReadHeaderTimeout != 10*time.Second {
				t.Errorf("header read timeout = %v, want 10s", s.ReadHeaderTimeout)
			}
			if s.ReadTimeout != tc.read || s.WriteTimeout != tc.write || s.IdleTimeout != tc.idle {
				t.Errorf("read/write/idle timeouts = %v/%v/%v, want %v/%v/%v", s.ReadTimeout, s.WriteTimeout, s.IdleTimeout, tc.read, tc.write, tc.idle)
			}
			if s.MaxHeaderBytes != tc.maxHeaderBytes {
				t.Errorf("max header bytes = %d, want %d", s.MaxHeaderBytes, tc.maxHeaderBytes)
			}
		})
	}
}

type listenerDeadlineRecorder struct {
	*httptest.ResponseRecorder
	read, write time.Time
}

func (w *listenerDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.read = deadline
	return nil
}

func (w *listenerDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.write = deadline
	return nil
}

func TestAgentListenerSetsDeadlinesBeforeUpgrade(t *testing.T) {
	_, metrics := openMetricsFixture(t)
	synctest.Test(t, func(t *testing.T) {
		handler := http.NotFoundHandler()
		recorder := &listenerDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		want := time.Now().Add(15 * time.Second)
		agent := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !recorder.read.Equal(want) || !recorder.write.Equal(want) {
				t.Errorf("pre-upgrade read/write deadlines = %v/%v, want %v", recorder.read, recorder.write, want)
			}
			w.WriteHeader(http.StatusNoContent)
		})
		for _, listener := range newListeners(config.ListenConfig{}, metrics, handler, agent, handler, handler) {
			if listener.name == "agent" {
				listener.server.Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, proto.ConnectPath, nil))
				if recorder.Code != http.StatusNoContent {
					t.Errorf("Agent handler response = %d, want 204", recorder.Code)
				}
				return
			}
		}
		t.Fatal("missing agent listener")
	})
}
