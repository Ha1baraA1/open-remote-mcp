package search

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRGSearchesAndProbesShareProcessBudget(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "notes.txt"), "needle\n")
	rg := filepath.Join(t.TempDir(), "rg")
	shim := `#!/bin/sh
if [ "$1" = "--version" ]; then
	printf 'ripgrep 14.1.1\n'
	exit
fi
for arg do
	if [ "$arg" = "probe" ]; then
		printf '<stdin>\0001:probe\n'
		exit
	fi
done
printf '%s\0001:needle\n' "$arg"
`
	if err := os.WriteFile(rg, []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	hot := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineRG})
	hot.rgState.Store(&rgProbeState{path: rg})
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var startedCount atomic.Int32
	hot.rgCheck = func(ctx context.Context, path string, _ bool) (string, func(), error) {
		if startedCount.Add(1) <= 2 {
			started <- struct{}{}
		}
		select {
		case <-ctx.Done():
			return "", nil, ctx.Err()
		case <-release:
			return path, nil, nil
		}
	}

	workers, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	var group sync.WaitGroup
	defer func() { cancel(); group.Wait() }()
	workerErrors := make(chan error, 2)
	for range 2 {
		group.Go(func() {
			_, err := hot.Content(workers, ".", "needle", "", 0, 100, maxOutputBytes, false)
			workerErrors <- err
		})
	}
	for range 2 {
		select {
		case <-started:
		case <-workers.Done():
			t.Fatal("the first two searches did not reach process startup")
		}
	}
	checkDeadline := func(name string, e *Engine) {
		t.Helper()
		ctx, cancel := context.WithTimeout(workers, 125*time.Millisecond)
		defer cancel()
		if _, err := e.Content(ctx, ".", "needle", "", 0, 100, maxOutputBytes, false); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s with both process slots occupied returned %v", name, err)
		}
	}
	checkDeadline("search", hot)
	if n := startedCount.Load(); n != 2 {
		t.Errorf("%d searches reached process startup while two slots were occupied", n)
	}

	cold := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineRG})
	withMockLocateRG(cold, func([]string) (string, error) { return rg, nil })
	checkDeadline("probe", cold)
	close(release)
	for range 2 {
		if err := <-workerErrors; err != nil {
			t.Fatal(err)
		}
	}
	result, err := cold.Content(workers, ".", "needle", "", 0, 100, maxOutputBytes, false)
	if err != nil || result.Engine != SearchEngineRG || len(result.Matches) != 1 || result.Matches[0].Path != filepath.Join(workspace, "notes.txt") {
		t.Fatalf("search after releasing the process slots = %+v, %v", result, err)
	}
}
