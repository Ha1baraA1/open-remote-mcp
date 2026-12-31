package console

import (
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
)

func TestMaintenanceDebugDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := &slog.LevelVar{}
		events := eventstream.NewBroker(eventstream.Hooks{})
		// Keep the subscription inside the fake clock bubble.
		sub, err := events.Subscribe(t.Context(), "admin", "session", 1)
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		s := &Server{cfg: Config{DebugLogs: logs}, events: events}

		first := s.setDebugLogLevel(slog.LevelDebug)
		if first.DebugUntil == nil || !first.DebugUntil.Equal(time.Now().Add(debugLogWindow)) {
			t.Fatalf("initial debug deadline = %v", first.DebugUntil)
		}
		time.Sleep(debugLogWindow - time.Second)
		renewed := s.setDebugLogLevel(slog.LevelDebug)
		if renewed.DebugUntil == nil || !renewed.DebugUntil.Equal(time.Now().Add(debugLogWindow)) {
			t.Fatalf("renewed debug deadline = %v", renewed.DebugUntil)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := s.debugLogSnapshot(); !got.DebugEnabled || got.DebugUntil == nil ||
			!got.DebugUntil.Equal(*renewed.DebugUntil) || logs.Level() != slog.LevelDebug {
			t.Fatalf("old timer cleared the new debug deadline: %+v", got)
		}
		if _, ok := sub.Next(); ok {
			t.Fatal("superseded debug timer published a resync")
		}

		time.Sleep(time.Until(*renewed.DebugUntil))
		synctest.Wait()
		if got := s.debugLogSnapshot(); got.DebugEnabled || got.DebugUntil != nil || logs.Level() != slog.LevelInfo {
			t.Fatalf("expired debug remained active: %+v", got)
		}
		if ev, ok := sub.Next(); !ok || ev.Name != "resync" {
			t.Fatalf("debug expiry event = %+v, %v", ev, ok)
		}

		s.setDebugLogLevel(slog.LevelDebug)
		s.setDebugLogLevel(slog.LevelInfo)
		time.Sleep(debugLogWindow)
		synctest.Wait()
		if got := s.debugLogSnapshot(); got.DebugEnabled || got.DebugUntil != nil {
			t.Fatalf("manual reset did not clear debug deadline: %+v", got)
		}
		if _, ok := sub.Next(); ok {
			t.Fatal("canceled debug timer published a resync")
		}
	})
}
