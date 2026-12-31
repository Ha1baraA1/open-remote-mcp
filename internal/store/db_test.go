package store

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func openTestStore(t *testing.T, dsn string) *Store {
	t.Helper()
	db, err := Open(t.Context(), dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	return db
}

type testExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func mustExec(t *testing.T, db testExecer, statement string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), statement, args...); err != nil {
		t.Fatal(err)
	}
}

func requireOneWinner(t *testing.T, attempts int, rejected error, run func(int) error) int {
	t.Helper()
	start := make(chan struct{})
	results := make([]error, attempts)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			<-start
			results[i] = run(i)
		})
	}
	close(start)
	wg.Wait()
	winner := -1
	for i, err := range results {
		if err == nil && winner == -1 {
			winner = i
		} else if !errors.Is(err, rejected) {
			t.Fatalf("expected one success and remaining errors matching %v, got %v", rejected, results)
		}
	}
	testutil.Requiref(t, winner != -1, "no operation succeeded: %v", results)
	return winner
}
