package console

import (
	"log/slog"
	"sync"
	"time"
)

const debugLogWindow = 15 * time.Minute

type temporaryDebugLog struct {
	mu    sync.Mutex
	timer *time.Timer
	until *time.Time
}

type debugLogView struct {
	DebugEnabled bool       `json:"debugEnabled"`
	DebugUntil   *time.Time `json:"debugUntil,omitempty"`
}

func (s *Server) debugLogSnapshot() debugLogView {
	state := &s.temporaryDebug
	state.mu.Lock()
	defer state.mu.Unlock()
	return debugLogView{
		DebugEnabled: s.cfg.DebugLogs != nil && s.cfg.DebugLogs.Level() <= slog.LevelDebug,
		DebugUntil:   state.until,
	}
}

func (s *Server) setDebugLogLevel(level slog.Level) debugLogView {
	state := &s.temporaryDebug
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.timer != nil {
		state.timer.Stop()
		state.timer = nil
	}
	state.until = nil
	s.cfg.DebugLogs.Set(level)
	if level != slog.LevelDebug {
		return debugLogView{}
	}

	until := time.Now().UTC().Add(debugLogWindow)
	var timer *time.Timer
	timer = time.AfterFunc(debugLogWindow, func() {
		state.mu.Lock()
		// Stop may race a callback already waiting for the lock.
		if state.timer != timer {
			state.mu.Unlock()
			return
		}
		state.timer, state.until = nil, nil
		s.cfg.DebugLogs.Set(slog.LevelInfo)
		state.mu.Unlock()
		s.events.ResyncAll()
	})
	state.timer = timer
	state.until = &until
	return debugLogView{DebugEnabled: true, DebugUntil: &until}
}
