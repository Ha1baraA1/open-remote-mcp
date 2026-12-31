package console

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const (
	eventStreamPath        = "/api/events"
	sessionProbePath       = "/api/session/probe"
	eventStreamLimitHeader = "X-Console-Event-Stream-Limit"
	eventRetryAfterSeconds = 30
	eventKeepaliveInterval = 25 * time.Second
	eventRecheckInterval   = 60 * time.Second
	eventWriteTimeout      = 10 * time.Second
	eventFlushGrace        = 100 * time.Millisecond
)

func (s *Server) serveSessionProbe(w http.ResponseWriter, r *http.Request) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	if s.events.AtStreamLimit(info.userID) {
		w.Header().Set(eventStreamLimitHeader, "1")
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) serveEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, r, http.StatusMethodNotAllowed, codeMethodNotAllowed)
		return
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Time{}); err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	requestCtx := r.Context()
	if s.authMode == config.ConsoleAuthModeProxyHeader {
		var stop context.CancelFunc
		requestCtx, stop = context.WithTimeout(requestCtx, s.cfg.ProxySSEMaxAge)
		defer stop()
	}
	sub, err := s.events.Subscribe(requestCtx, info.userID, info.sessionHash, info.userSessionEpoch)
	if errors.Is(err, eventstream.ErrStreamLimit) {
		writeProblem(w, r, Problem{Status: http.StatusTooManyRequests, Code: "event_stream_limit", RetryAfter: eventRetryAfterSeconds})
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	defer sub.Close()

	actor := store.Actor{UserID: info.userID, SessionHash: info.sessionHash, ProxyUsername: info.proxyUsername, SessionEpoch: info.userSessionEpoch}
	streamCtx := sub.Context()
	ctx, cancel := context.WithTimeout(streamCtx, 2*time.Second)
	// An already-authenticated request can reach the broker after its epoch
	// was revoked and miss the local notification.
	if err := s.db.CheckActor(ctx, actor); err != nil {
		cancel()
		switch {
		case errors.Is(err, store.ErrInvalid) && s.authMode == config.ConsoleAuthModeProxyHeader:
			writeConsoleForbidden(w, r)
		case errors.Is(err, store.ErrInvalid):
			writeError(w, r, http.StatusUnauthorized, "unauthenticated")
		default:
			writeSessionUnavailable(w, r)
		}
		return
	}
	// Subscribe before inspecting the summary, so concurrent changes either
	// appear in the snapshot or arrive as an invalidation after the ready frame.
	summary, err := s.sessionSummary(ctx, info)
	cancel()
	if streamCtx.Err() != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	ready, err := eventstream.Ready(struct {
		AuthScope string `json:"authScope"`
		sessionSummary
	}{AuthScope: s.authScope(info), sessionSummary: summary})
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	header := w.Header()
	header.Set("Content-Type", "text/event-stream; charset=utf-8")
	header.Set("Cache-Control", "no-cache, no-store, no-transform")
	header.Set("X-Accel-Buffering", "no")
	if err := writeStreamEvent(streamCtx, w, rc, ready); err != nil {
		return
	}

	heartbeat := time.NewTicker(eventKeepaliveInterval)
	defer heartbeat.Stop()
	recheck := time.NewTicker(eventRecheckInterval)
	defer recheck.Stop()
	s.eventLoop(w, rc, sub, actor, heartbeat.C, recheck.C)
}

func (s *Server) eventLoop(w http.ResponseWriter, rc *http.ResponseController, sub *eventstream.Subscription, actor store.Actor, heartbeat, recheck <-chan time.Time) {
	streamCtx := sub.Context()
	for streamCtx.Err() == nil {
		select {
		case <-streamCtx.Done():
			return
		case <-sub.Notify():
			ev, ok := sub.Next()
			if ok && (writeStreamEvent(streamCtx, w, rc, ev) != nil || ev.Terminal) {
				return
			}
		case <-heartbeat:
			if writeEventFrame(streamCtx, w, rc, ": keepalive\n\n") != nil {
				return
			}
		case <-recheck:
			ctx, cancel := context.WithTimeout(streamCtx, 5*time.Second)
			err := s.db.CheckActor(ctx, actor)
			cancel()
			if err != nil {
				if errors.Is(err, store.ErrInvalid) || errors.Is(err, store.ErrForbidden) {
					_ = writeStreamEvent(streamCtx, w, rc, eventstream.Revoked())
				}
				return
			}
		}
	}
}

func writeStreamEvent(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, event eventstream.Frame) error {
	return writeEventFrame(ctx, w, rc, "event: "+event.Name+"\ndata: "+event.Data+"\n\n")
}

func writeEventFrame(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, frame string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := rc.SetWriteDeadline(time.Now().Add(eventWriteTimeout)); err != nil {
		return err
	}
	// The client can receive a frame before Flush returns. Give that flush
	// time to finish: expiring its deadline would reset an HTTP/2 stream.
	finished, joined := make(chan struct{}), make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		select {
		case <-finished:
		case <-time.After(eventFlushGrace):
			_ = rc.SetWriteDeadline(time.Now().Add(-time.Nanosecond))
		}
		close(joined)
	})
	defer func() {
		if !stop() {
			close(finished)
			<-joined
		}
		_ = rc.SetWriteDeadline(time.Time{})
	}()
	if _, err := io.WriteString(w, frame); err != nil {
		return err
	}
	return rc.Flush()
}
