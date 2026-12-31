//go:build linux

package terminal

import (
	"context"
	"testing"
)

func TestActiveSessionsCounterCapturesRunningCommands(t *testing.T) {
	term := newTestTerminal(t, Config{ExtraEnv: map[string]string{"PATH": t.TempDir()}})
	term.running.Store(2)
	count := term.ActiveSessionsCounter()
	term.running.Store(3)
	if got := count(context.Background()); got != 2 {
		t.Fatalf("captured count = %d, want 2", got)
	}
	if got := term.ActiveSessionsCounter()(context.Background()); got != 3 {
		t.Fatalf("current count = %d, want 3", got)
	}
}
