package apitest

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/prometheus/client_golang/prometheus"
)

func requestEventStream(t *testing.T, ctx context.Context, srv *httptest.Server, user string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events", nil)
	testutil.NoError(t, err)
	if user != "" {
		req.Header.Set("Remote-User", user)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	res, err := srv.Client().Do(req)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func readyEventStream(t *testing.T, res *http.Response) *bufio.Reader {
	t.Helper()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("event stream status = %d", res.StatusCode)
	}
	reader := bufio.NewReader(res.Body)
	readConsoleEvent(t, reader, "ready")
	return reader
}

func TestConsoleEventStreamLimitPreservesExistingStreams(t *testing.T) {
	const limit = 8
	deltas := make(chan int, 2*limit+4)
	broker := eventstream.NewBroker(eventstream.Hooks{OnStreamsDelta: func(n int) { deltas <- n }})
	f := newFixture(t, func(cfg *console.Config) { cfg.Events = broker })
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	defer broker.Close()

	awaitDelta := func(want int) {
		t.Helper()
		select {
		case got := <-deltas:
			testutil.Requiref(t, got == want, "stream gauge delta = %d, want %d", got, want)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	connect := func(user string) (io.ReadCloser, *bufio.Reader) {
		t.Helper()
		res := requestEventStream(t, ctx, srv, user)
		reader := readyEventStream(t, res)
		awaitDelta(1)
		return res.Body, reader
	}
	streams := make([]*bufio.Reader, limit)
	var oldest io.ReadCloser
	for i := range streams {
		body, reader := connect("alice")
		if i == 0 {
			oldest = body
		}
		streams[i] = reader
	}
	_, bob := connect("bob")
	probeLimit := func(user string) string {
		t.Helper()
		identify := func(r *http.Request) { r.Header.Set("Remote-User", user) }
		res := f.request(http.MethodGet, "/api/session/probe", nil, identify)
		requireStatus(t, res, http.StatusNoContent)
		return res.Header().Get("X-Console-Event-Stream-Limit")
	}
	if got := probeLimit("alice"); got != "1" {
		t.Fatalf("saturated alice probe limit header = %q, want 1", got)
	}
	if got := probeLimit("bob"); got != "" {
		t.Fatalf("unsaturated bob probe limit header = %q, want empty", got)
	}
	for range 2 {
		res := requestEventStream(t, ctx, srv, "alice")
		if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") != "30" {
			t.Fatalf("excess stream returned %d with Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
		}
		var problem console.Problem
		if err := json.NewDecoder(res.Body).Decode(&problem); err != nil || problem.Code != "event_stream_limit" || problem.RetryAfter != 30 {
			t.Fatalf("stream limit problem = %+v, error = %v", problem, err)
		}
	}
	broker.ResyncAll()
	for _, stream := range append(streams, bob) {
		readConsoleEvent(t, stream, "resync")
	}
	_ = oldest.Close()
	awaitDelta(-1)
	if got := probeLimit("alice"); got != "" {
		t.Fatalf("alice probe limit header after releasing one stream = %q, want empty", got)
	}
	connect("alice")
}

func TestConsolePassiveRequestsDoNotRefreshIdleSession(t *testing.T) {
	db, browser, _ := authFixture(t, "builtin", func(cfg *console.Config) {
		cfg.SessionIdleTimeout = 30 * time.Second
		cfg.Metrics = prometheus.NewRegistry()
	})
	setupAdmin(t, browser, "passive-session-admin")
	current := decodeJSON[scopedSession](t, browser.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	cookie := browser.cookies["__Host-rmcp_console_session"]
	testutil.Require(t, cookie != nil, "fixture did not receive a session cookie")
	payload, _, _ := strings.Cut(cookie.Value, ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	testutil.Require(t, err == nil, "fixture did not receive a valid session cookie")
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	lastSeen := func() time.Time {
		t.Helper()
		verified, err := db.ReadConsoleSession(t.Context(), hash, 0)
		testutil.NoError(t, err)
		return verified.Session.LastSeenAt
	}
	before := lastSeen()

	srv := httptest.NewServer(browser.handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	res := requestEventStream(t, ctx, srv, "", cookie)
	defer res.Body.Close()
	readyEventStream(t, res)
	if got := lastSeen(); !got.Equal(before) {
		t.Errorf("event subscription advanced last_seen_at from %v to %v", before, got)
	}

	requireStatus(t, browser.request(http.MethodGet, "/api/session/probe", nil, expectScope(current.AuthScope)), http.StatusNoContent)
	mismatch := browser.request(http.MethodGet, "/api/session/probe", nil, expectScope("held-by-another-session"))
	if p := decodeJSON[console.Problem](t, mismatch, http.StatusConflict); p.Code != "auth_scope_changed" {
		t.Fatalf("wrong scope returned %q", p.Code)
	}
	if got := lastSeen(); !got.Equal(before) {
		t.Errorf("session probe advanced last_seen_at from %v to %v", before, got)
	}
	passive := func(r *http.Request) { r.Header.Set("X-Console-Passive", "1") }
	for range 2 {
		for _, path := range []string{"/api/admin/dashboard", "/api/session", "/api/approvals", "/api/devices", "/api/admin/audit/jobs?limit=10"} {
			requireStatus(t, browser.request(http.MethodGet, path, nil, expectScope(current.AuthScope), passive), http.StatusOK)
		}
		requireStatus(t, browser.request(http.MethodGet, "/api/admin/audit/jobs?passive=1", nil, passive), http.StatusBadRequest)
	}
	if got := lastSeen(); !got.Equal(before) {
		t.Errorf("automatic requests advanced last_seen_at from %v to %v", before, got)
	}
	requireStatus(t, browser.request(http.MethodGet, "/api/devices?passive=1", nil, expectScope(current.AuthScope)), http.StatusOK)
	if got := lastSeen(); !got.After(before) {
		t.Fatalf("URL passive=1 without X-Console-Passive header failed to advance last_seen_at from %v", before)
	}
	before = lastSeen()
	requireStatus(t, browser.request(http.MethodGet, "/api/devices", nil, expectScope(current.AuthScope)), http.StatusOK)
	if got := lastSeen(); !got.After(before) {
		t.Fatalf("explicit device refresh did not advance last_seen_at from %v", before)
	}
	before = lastSeen()
	requireStatus(t, browser.request(http.MethodGet, "/api/admin/dashboard", nil, expectScope(current.AuthScope)), http.StatusOK)
	if got := lastSeen(); !got.After(before) {
		t.Fatalf("explicit Dashboard refresh did not advance last_seen_at from %v", before)
	}
	testutil.NoError(t, db.RevokeConsoleSession(t.Context(), hash))
	requireStatus(t, browser.request(http.MethodGet, "/api/session/probe", nil, expectScope(current.AuthScope)), http.StatusUnauthorized)
	requireStatus(t, browser.request(http.MethodGet, "/api/session", nil, expectScope(current.AuthScope), passive), http.StatusUnauthorized)
}

func TestProxyEventStreamMaximumAgeRequiresFreshAuthentication(t *testing.T) {
	f := newFixture(t, func(cfg *console.Config) { cfg.ProxySSEMaxAge = 750 * time.Millisecond })
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first := requestEventStream(t, ctx, srv, "alice")
	if first.StatusCode != http.StatusOK {
		t.Fatalf("initial subscription returned %d", first.StatusCode)
	}
	stream := bufio.NewReader(first.Body)
	ready := readConsoleEvent(t, stream, "ready")
	if _, err := stream.ReadByte(); err != io.EOF {
		t.Fatalf("maximum age must close the stream without revoking a valid session: %v", err)
	}
	denied := requestEventStream(t, ctx, srv, "")
	if denied.StatusCode != http.StatusForbidden {
		t.Fatalf("reconnect without upstream identity returned %d", denied.StatusCode)
	}
	reauthenticated := requestEventStream(t, ctx, srv, "alice")
	if reauthenticated.StatusCode != http.StatusOK {
		t.Fatalf("reauthenticated subscription returned %d", reauthenticated.StatusCode)
	}
	if got := readConsoleEvent(t, bufio.NewReader(reauthenticated.Body), "ready"); got != ready {
		t.Fatalf("an unchanged proxy identity received a different ready snapshot: %s then %s", ready, got)
	}
}

func TestConsoleEventStreamReadyOwnershipAndLifetime(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) { testConsoleEventStream(t, proto) })
	}
}

func testConsoleEventStream(t *testing.T, proto string) {
	t.Helper()
	broker := eventstream.NewBroker(eventstream.Hooks{})
	f := newFixture(t, func(cfg *console.Config) { cfg.Events = broker })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	for deviceID, owner := range map[string]string{"first": f.aliceID, "second": f.bobID} {
		if _, err := f.db.CreateDeviceOwned(ctx, deviceID, "", owner); err != nil {
			cancel()
			t.Fatal(err)
		}
	}
	srv := httptest.NewUnstartedServer(f.handler)
	const inheritedWriteTimeout = 150 * time.Millisecond
	srv.Config.WriteTimeout = inheritedWriteTimeout
	if proto == "HTTP/2.0" {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
	}
	defer srv.Close()
	defer cancel()
	defer broker.Close()

	open := func(user, deviceID, foreignDeviceID string) (*bufio.Reader, string) {
		t.Helper()
		identify := func(r *http.Request) { r.Header.Set("Remote-User", user) }
		session := decodeJSON[scopedSession](t, f.request(http.MethodGet, "/api/session", nil, identify), http.StatusOK)
		res := requestEventStream(t, ctx, srv, user)
		if res.StatusCode != http.StatusOK || res.Proto != proto || res.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" ||
			res.Header.Get("Cache-Control") != "no-cache, no-store, no-transform" || res.Header.Get("X-Accel-Buffering") != "no" {
			t.Fatalf("event response: status=%d, proto=%s, headers=%v", res.StatusCode, res.Proto, res.Header)
		}
		reader := bufio.NewReader(res.Body)
		data := readConsoleEvent(t, reader, "ready")
		var ready struct {
			AuthScope            string `json:"authScope"`
			PendingApprovalCount *int   `json:"pendingApprovalCount"`
			Devices              []struct {
				ID     string `json:"id"`
				Online bool   `json:"online"`
			} `json:"devices"`
			SudoUntil *time.Time `json:"sudoUntil"`
		}
		decoder := json.NewDecoder(strings.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&ready); err != nil || ready.PendingApprovalCount == nil || *ready.PendingApprovalCount != 0 {
			t.Fatalf("ready snapshot = %s, err = %v", data, err)
		}
		testutil.Require(t, session.AuthScope != "" && ready.AuthScope == session.AuthScope, "ready must use the same authenticated scope as REST")
		var ownsDevice bool
		for _, dev := range ready.Devices {
			if dev.ID == foreignDeviceID {
				t.Fatalf("ready snapshot for %s exposed device %s", user, dev.ID)
			}
			if dev.ID == deviceID {
				ownsDevice = !dev.Online
			}
		}
		testutil.Requiref(t, ownsDevice, "ready snapshot omitted offline device %s: %s", deviceID, data)
		return reader, ready.AuthScope
	}
	alice, aliceScope := open("alice", "first", "second")
	bob, bobScope := open("bob", "second", "first")
	testutil.Require(t, aliceScope != bobScope, "streams for different users share an authentication scope")

	// Both streams must still accept writes after the server-wide deadline.
	time.Sleep(2 * inheritedWriteTimeout)
	broker.PublishUser(f.aliceID, eventstream.Event{Name: "devices", Data: json.RawMessage(`{"deviceId":"first","kind":"updated"}`)})
	broker.ResyncUser(f.bobID)
	if got := readConsoleEvent(t, alice, "devices"); got != `{"deviceId":"first","kind":"updated"}` {
		t.Fatalf("device event = %s", got)
	}
	if got := readConsoleEvent(t, bob, "resync"); got != `{}` {
		t.Fatalf("resync = %s", got)
	}
	broker.SessionRevoked(f.aliceID, "")
	if got := readConsoleEvent(t, alice, "session"); got != `{"action":"revoked"}` {
		t.Fatalf("revocation = %s", got)
	}
	if _, err := alice.ReadByte(); err != io.EOF {
		t.Fatalf("revoked stream did not end: %v", err)
	}
	broker.Close()
	if _, err := bob.ReadByte(); err != io.EOF {
		t.Fatalf("stream survived broker shutdown: %v", err)
	}
}

func readConsoleEvent(t *testing.T, r *bufio.Reader, event string) string {
	t.Helper()
	line, err := r.ReadString('\n')
	testutil.Requiref(t, line == "event: "+event+"\n" && err == nil, "event line = %q, err = %v, want event %s", line, err, event)
	line, err = r.ReadString('\n')
	data, ok := strings.CutPrefix(line, "data: ")
	testutil.Requiref(t, ok && err == nil, "data line = %q, err = %v", line, err)
	line, err = r.ReadString('\n')
	testutil.Requiref(t, line == "\n" && err == nil, "frame terminator = %q, err = %v", line, err)
	return strings.TrimSuffix(data, "\n")
}
