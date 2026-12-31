package apitest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

type delayedPublish struct{ console.ConfigService }

func (d delayedPublish) Publish(ctx context.Context, req tunnelhub.PublishRequest) (tunnelhub.PublishOutcome, error) {
	timer := time.NewTimer(120 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return tunnelhub.PublishOutcome{}, ctx.Err()
	case <-timer.C:
		return tunnelhub.PublishOutcome{Version: req.ExpectedDesired + 1, StateRevision: req.ExpectedRevision + 1, Status: "queued"}, nil
	}
}

type consoleDeadlineWriter struct {
	http.ResponseWriter
	deadline chan<- time.Duration
}

func (w consoleDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w consoleDeadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline <- time.Until(deadline)
	return http.NewResponseController(w.ResponseWriter).SetWriteDeadline(deadline)
}

func TestConsolePublishCanOutlastServerWriteTimeout(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "PC")
	events := eventstream.NewBroker(eventstream.Hooks{})
	t.Cleanup(events.Close)
	cfg := console.Config{
		Origin: origin, AuthMode: "proxy_header", Assets: fstest.MapFS{}, Events: events, PasswordLimiter: testPasswordLimiter(),
	}
	services := asConsoleServices(f.manager, f.queue)
	services.Configs = delayedPublish{ConfigService: services.Configs}
	handler, err := console.New(cfg, f.db, services, nil)
	testutil.NoError(t, err)
	deadlines := make(chan time.Duration, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w = consoleDeadlineWriter{ResponseWriter: w, deadline: deadlines}
		}
		handler.ServeHTTP(w, r)
	}))
	server.Config.WriteTimeout = 30 * time.Millisecond
	server.Start()
	t.Cleanup(server.Close)

	streamCtx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	stream := requestEventStream(t, streamCtx, server, "alice")
	defer stream.Body.Close()
	reader := readyEventStream(t, stream)

	req := newJSONRequest(http.MethodPut, "/api/devices/pc/config", map[string]any{
		"expectedVersion": 0, "stateRevision": 0, "config": map[string]any{},
	})
	req.URL.Scheme, req.URL.Host, req.Host, req.RequestURI = "http", server.Listener.Addr().String(), "", ""
	req.Header.Set("Remote-User", "alice")
	confirmReauth(req)
	client := *server.Client()
	client.Timeout = 3 * time.Second
	resp, err := client.Do(req)
	testutil.NoError(t, err)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("slow publish returned HTTP %d", resp.StatusCode)
	}
	select {
	case deadline := <-deadlines:
		if deadline < 44*time.Second || deadline > 45*time.Second {
			t.Fatalf("publish write deadline = %v, want about 45s", deadline)
		}
	default:
		t.Fatal("publish did not set a write deadline")
	}
	events.ResyncUser(f.aliceID)
	if data := readConsoleEvent(t, reader, "resync"); data != "{}" {
		t.Fatalf("event after slow publish = %q", data)
	}
}
