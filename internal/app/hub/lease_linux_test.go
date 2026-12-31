//go:build linux && !android

package hub

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestPostgresHubRejectsSecondListenerAndReleasesOnShutdown(t *testing.T) {
	cfg, _, _ := postgresHubLeaseFixture(t)
	first := startTestHub(t, t.Context(), cfg, 10*time.Second)
	requireSecondRejected := func(adminAddress string) {
		t.Helper()
		other := *cfg
		other.Listen.Admin = adminAddress
		var binds int
		err := run(t.Context(), &other, testHubAssets, slog.New(slog.DiscardHandler), nil, func(_, _ string) (net.Listener, error) {
			binds++
			return nil, errors.New("second Hub attempted to open a listener")
		})
		if err == nil || !strings.Contains(err.Error(), "another Hub") || binds != 0 {
			t.Fatalf("second Hub: startup error = %v, listener calls = %d", err, binds)
		}
	}
	requireSecondRejected(first.listen.Admin)
	requireSecondRejected("127.0.0.1:0")

	conn, err := net.DialTimeout("tcp", first.listen.Admin, time.Second)
	testutil.NoError(t, err)
	defer conn.Close()
	testutil.NoError(t, conn.SetDeadline(time.Now().Add(8*time.Second)))
	// The interim response confirms the admitted handler has started reading
	// its body. Keep it open across the shutdown admission boundary.
	if _, err := fmt.Fprintf(conn, "POST /admin/pause HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n", first.listen.Admin, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	response := bufio.NewReader(conn)
	assertHTTPStatus(t, response, http.StatusContinue)
	first.cancel()
	first.waitListenerClosed(t)
	requireSecondRejected("127.0.0.1:0")
	if _, err := fmt.Fprint(conn, "0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	assertHTTPStatus(t, response, http.StatusOK)
	first.wait(t, "")
	second := startTestHub(t, t.Context(), cfg, 10*time.Second)
	second.stop(t)
}

func TestPostgresHubStopsAfterLeaseConnectionLost(t *testing.T) {
	cfg, db, appName := postgresHubLeaseFixture(t)
	first := startTestHub(t, t.Context(), cfg, 10*time.Second)
	var terminated bool
	err := db.QueryRowContext(t.Context(), `SELECT pg_terminate_backend(l.pid, 3000)
		FROM pg_catalog.pg_locks AS l JOIN pg_catalog.pg_stat_activity AS a ON a.pid = l.pid
		WHERE l.locktype = 'advisory' AND l.mode = 'ExclusiveLock' AND l.granted
		AND a.application_name = $1`, appName).Scan(&terminated)
	testutil.Requiref(t, err == nil && terminated, "terminate Hub lease connection: terminated = %v, error = %v", terminated, err)
	first.wait(t, "Hub lease lost")
	first.waitListenerClosed(t)
	startTestHub(t, t.Context(), cfg, 10*time.Second).stop(t)
}

func assertHTTPStatus(t *testing.T, reader *bufio.Reader, want int) {
	t.Helper()
	response, err := http.ReadResponse(reader, nil)
	testutil.NoError(t, err)
	_ = response.Body.Close()
	if response.StatusCode != want {
		t.Fatalf("admin response status = %d, want %d", response.StatusCode, want)
	}
}

var testHubAssets = fstest.MapFS{"example.js": &fstest.MapFile{Data: []byte("export {};")}}

type testHub struct {
	listen  config.ListenConfig
	timeout time.Duration
	done    chan struct{}
	cancel  context.CancelFunc
	err     error
}

func startTestHub(t *testing.T, parent context.Context, cfg *config.HubConfig, timeout time.Duration) *testHub {
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	hub := &testHub{cancel: cancel, timeout: timeout, done: make(chan struct{})}
	bound := make(chan string, 4)
	go func() {
		defer close(hub.done)
		hub.err = run(ctx, cfg, testHubAssets, slog.New(slog.DiscardHandler), nil, func(_, _ string) (net.Listener, error) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				bound <- listener.Addr().String()
			}
			return listener, err
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-hub.done:
		case <-time.After(timeout):
			t.Error("test Hub did not stop")
		}
	})
	startup, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	// The bind order is defined by newListeners.
	for _, target := range []*string{&hub.listen.Public, &hub.listen.Agent, &hub.listen.Admin, &hub.listen.Console} {
		select {
		case <-hub.done:
			t.Fatalf("Hub stopped before listening: %v", hub.err)
		case *target = <-bound:
		case <-startup.Done():
			t.Fatal("waiting for Hub listeners")
		}
	}
	request, err := http.NewRequestWithContext(startup, http.MethodGet, "http://"+hub.listen.Admin+"/readyz", nil)
	testutil.NoError(t, err)
	client := &http.Client{Timeout: time.Second}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		response, err := client.Do(request)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return hub
			}
		}
		select {
		case <-hub.done:
			t.Fatalf("Hub stopped before readiness: %v", hub.err)
		case <-startup.Done():
			t.Fatal("waiting for Hub readiness")
		case <-ticker.C:
		}
	}
}

func (h *testHub) stop(t *testing.T) {
	t.Helper()
	h.cancel()
	h.wait(t, "")
}

func (h *testHub) wait(t *testing.T, want string) {
	t.Helper()
	select {
	case <-h.done:
		if want == "" && h.err != nil || want != "" && (h.err == nil || !strings.Contains(h.err.Error(), want)) {
			t.Fatalf("Hub exit error = %v, want %q", h.err, want)
		}
	case <-time.After(h.timeout):
		t.Fatal("waiting for Hub to stop")
	}
}

func (h *testHub) waitListenerClosed(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", h.listen.Admin)
		if err != nil && ctx.Err() == nil {
			return
		}
		if conn != nil {
			_ = conn.Close()
		}
		select {
		case <-ctx.Done():
			t.Fatal("waiting for Hub to stop accepting new connections")
		case <-ticker.C:
		}
	}
}

func postgresHubLeaseFixture(t *testing.T) (*config.HubConfig, *sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("TEST_JOB_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_JOB_POSTGRES_DSN to run PostgreSQL Hub tests")
	}
	parsed, err := url.Parse(dsn)
	testutil.Require(t, err == nil && parsed.Scheme != "", "TEST_JOB_POSTGRES_DSN must be a PostgreSQL URL")
	fixture := "rmcp_hub_lease_" + strings.ToLower(rand.Text()[:12])
	db, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(t.Context(), `CREATE SCHEMA `+fixture); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.ExecContext(context.Background(), `DROP SCHEMA `+fixture+` CASCADE`); err != nil {
			t.Errorf("drop Hub test schema: %v", err)
		}
	})
	query := parsed.Query()
	query.Set("search_path", fixture)
	query.Set("application_name", fixture)
	parsed.RawQuery = query.Encode()
	t.Setenv("REMOTE_MCP_DATABASE_URL", parsed.String())
	cfg := testHubConfig(t)
	testutil.NoError(t, cfg.Validate())
	return &cfg, db, fixture
}
