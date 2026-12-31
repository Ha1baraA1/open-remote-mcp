package console

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type streamRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	frames    chan string
	flushErr  error
}

func (w *streamRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func (w *streamRecorder) FlushError() error {
	if w.flushErr != nil {
		return w.flushErr
	}
	w.frames <- w.Body.String()
	w.Body.Reset()
	return nil
}

func TestConsoleAutomaticJobReadsExpireWhileStreaming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := storetest.Open(t)
		user, err := db.BootstrapAdmin(t.Context(), store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "test-hash"})
		testutil.NoError(t, err)
		s := &Server{db: db, sessionKey: make([]byte, 32), sessionIdle: 3 * time.Minute, sessionTTL: time.Hour}
		w := httptest.NewRecorder()
		testutil.NoError(t, s.issueSession(w, httptest.NewRequest(http.MethodPost, "/", nil), user.ID, "password", user.SessionEpoch))
		cookie := w.Result().Cookies()[0]
		for tick := 1; tick <= 12; tick++ {
			time.Sleep(15 * time.Second)
			for _, path := range []string{eventStreamPath, "/api/session", "/api/jobs?limit=100", "/api/jobs/job_test?since_seq=1"} {
				r := httptest.NewRequest(http.MethodGet, path, nil)
				r.AddCookie(cookie)
				if path != eventStreamPath {
					r.Header.Set("X-Console-Passive", "1")
				}
				_, err := s.authenticateSession(r)
				if tick < 12 && err != nil || tick == 12 && !errors.Is(err, store.ErrInvalid) {
					t.Fatalf("read %s after %d seconds: %v", path, 15*tick, err)
				}
			}
		}
	})
}

func TestEventStreamRecheckDoesNotRenewIdleSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	dsn := storetest.PostgresDSN(t)
	db, err := store.Open(ctx, dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	testutil.NoError(t, db.SetConsoleSessionIdleTimeout(3*time.Minute))
	user, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "test-hash"})
	testutil.NoError(t, err)
	const hash = "event-session"
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, hash, user.ID, "password", user.SessionEpoch, time.Hour))
	// Move last_seen_at across the touch and idle boundaries without sleeping.
	raw, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	setLastSeen := func(ns int64) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, `UPDATE console_sessions SET last_seen_at = $1 WHERE session_hash = $2`, ns, hash); err != nil {
			t.Fatal(err)
		}
	}
	lastSeen := time.Now().Add(-2 * time.Minute).UnixNano()
	setLastSeen(lastSeen)

	s := &Server{db: db, events: eventstream.NewBroker(eventstream.Hooks{})}
	sub, err := s.events.Subscribe(ctx, user.ID, hash, 1)
	testutil.NoError(t, err)
	heartbeat, recheck := make(chan time.Time), make(chan time.Time)
	writer := &streamRecorder{ResponseRecorder: httptest.NewRecorder(), frames: make(chan string, 2)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer sub.Close()
		s.eventLoop(writer, http.NewResponseController(writer), sub, store.Actor{UserID: user.ID, SessionHash: hash, SessionEpoch: user.SessionEpoch}, heartbeat, recheck)
	}()
	defer func() {
		cancel()
		<-done
	}()
	sendTick := func(ticks chan<- time.Time) {
		t.Helper()
		select {
		case ticks <- time.Now():
		case <-done:
			t.Fatal("server closed event stream before the tick")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	assertFrame := func(want string) {
		t.Helper()
		select {
		case got := <-writer.frames:
			testutil.Requiref(t, got == want, "frame = %q, want %q", got, want)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	started := time.Now()
	sendTick(recheck)
	sendTick(heartbeat)
	assertFrame(": keepalive\n\n")
	var persisted int64
	testutil.NoError(t, raw.QueryRowContext(ctx, `SELECT last_seen_at FROM console_sessions WHERE session_hash = $1`, hash).Scan(&persisted))
	testutil.Requiref(t, persisted == lastSeen, "event recheck touched last_seen_at: %d -> %d", lastSeen, persisted)
	setLastSeen(time.Now().Add(-4 * time.Minute).UnixNano())
	sendTick(recheck)
	assertFrame("event: session\ndata: {\"action\":\"revoked\"}\n\n")
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("expired stream stayed open")
	}
	if len(writer.deadlines) != 4 {
		t.Fatalf("deadline transitions = %v", writer.deadlines)
	}
	for i := 0; i < len(writer.deadlines); i += 2 {
		if writer.deadlines[i].Before(started.Add(10*time.Second)) || writer.deadlines[i].After(time.Now().Add(10*time.Second)) || !writer.deadlines[i+1].IsZero() {
			t.Fatalf("frame write deadlines = %v", writer.deadlines[i:i+2])
		}
	}
}

func TestEventStreamWriteClearsDeadlineOnFlushFailure(t *testing.T) {
	w := &streamRecorder{ResponseRecorder: httptest.NewRecorder(), flushErr: io.ErrClosedPipe}
	err := writeEventFrame(t.Context(), w, http.NewResponseController(w), ": keepalive\n\n")
	if !errors.Is(err, io.ErrClosedPipe) || len(w.deadlines) != 2 || w.deadlines[0].IsZero() || !w.deadlines[1].IsZero() {
		t.Fatalf("flush failure = %v, deadlines = %v", err, w.deadlines)
	}
}

func TestEventStreamShutdownDuringSuccessfulFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		w := &streamRecorder{ResponseRecorder: httptest.NewRecorder(), frames: make(chan string)}
		done := make(chan error, 1)
		go func() { done <- writeEventFrame(ctx, w, http.NewResponseController(w), "data: {}\n\n") }()
		synctest.Wait() // Flush is delivering the final frame when shutdown starts.
		cancel()
		synctest.Wait()
		<-w.frames
		testutil.NoError(t, <-done)
		if len(w.deadlines) != 2 || !w.deadlines[1].IsZero() {
			t.Fatalf("shutdown interrupted a successful flush: %v", w.deadlines)
		}
	})
}

type blockedStreamRecorder struct {
	*httptest.ResponseRecorder
	started chan struct{}
	aborted chan struct{}
}

func (w *blockedStreamRecorder) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() && deadline.Before(time.Now()) {
		close(w.aborted)
	}
	return nil
}

func (w *blockedStreamRecorder) FlushError() error {
	close(w.started)
	<-w.aborted
	return io.ErrClosedPipe
}

func TestEventStreamBrokerCloseInterruptsWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	s := &Server{events: eventstream.NewBroker(eventstream.Hooks{})}
	sub, err := s.events.Subscribe(ctx, "alice", "", 1)
	testutil.NoError(t, err)
	w := &blockedStreamRecorder{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), aborted: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer sub.Close()
		s.eventLoop(w, http.NewResponseController(w), sub, store.Actor{}, nil, nil)
	}()
	defer func() {
		cancel()
		<-done
	}()
	s.events.ResyncUser("alice")
	select {
	case <-w.started:
	case <-timer.C:
		t.Fatal("writer did not reach a blocked flush")
	}
	s.events.Close()
	select {
	case <-done:
	case <-timer.C:
		t.Fatal("broker shutdown did not interrupt the blocked write")
	}
}
