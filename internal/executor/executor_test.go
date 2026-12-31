//go:build linux || windows || darwin

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestInstallDoesNotWaitForCallsInFlight(t *testing.T) {
	workspace := t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "a.txt"), []byte("data\n"), 0600))
	e := testExecutor(t, Config{Workspace: workspace})
	inFlight := e.acquire()
	prepared, err := e.Prepare(Config{Workspace: workspace, DenyNames: []string{"a.txt"}, ReadonlyPaths: []string{workspace}}, false)
	testutil.NoError(t, err)
	done := make(chan struct{})
	go func() { prepared.Install(); close(done) }()
	testutil.Receive(t, done, 2*time.Second, "installing a policy waited for a call in flight")
	if result := e.Execute(t.Context(), device.ExecRequest{Name: "read_file", Args: json.RawMessage(`{"path":"a.txt"}`)}); !result.IsError {
		t.Fatalf("new calls ignored the installed policy: %+v", result)
	}
	_, f, _, err := inFlight.openRead("a.txt", false)
	testutil.Requiref(t, err == nil, "the call in flight lost its policy: %v", err)
	f.Close()
	e.release(inFlight)
	if _, _, _, err := inFlight.openRead("a.txt", false); err == nil {
		t.Fatal("the retired policy stayed open after its last call")
	}
	if result := e.Execute(t.Context(), device.ExecRequest{Name: "write_file", Args: json.RawMessage(`{"path":"b.txt","content":"x","if_absent":true}`)}); !result.IsError {
		t.Fatalf("a read-only workspace accepted a write: %+v", result)
	}
}

func TestInstallAfterCloseReleasesPreparedPolicy(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	prepared, err := e.Prepare(Config{Workspace: workspace}, false)
	testutil.NoError(t, err)
	root, err := prepared.snap.policy.Resolve(".")
	testutil.NoError(t, err)
	testutil.NoError(t, e.Close())
	if err := prepared.Install(); !errors.Is(err, ErrExecutorClosed) {
		t.Fatalf("install after close: %v", err)
	}
	if f, _, err := prepared.snap.policy.OpenDir(root); err == nil {
		f.Close()
		t.Fatal("rejected prepared policy retained its root handle")
	}
	if _, err := e.Prepare(Config{Workspace: workspace}, false); !errors.Is(err, ErrExecutorClosed) {
		t.Fatalf("prepare after close: %v", err)
	}
	if st := e.acquire(); st != nil {
		e.release(st)
		t.Fatal("install reopened a closed executor")
	}
}

func TestInstallAndCloseRace(t *testing.T) {
	workspace := t.TempDir()
	for i := 0; i < 50; i++ {
		e, err := New(Config{Workspace: workspace}, nil)
		testutil.NoError(t, err)
		prepared, err := e.Prepare(Config{Workspace: workspace}, false)
		testutil.NoError(t, err)
		old := e.current
		oldRoot, err := old.policy.Resolve(".")
		testutil.NoError(t, err)
		newRoot, err := prepared.snap.policy.Resolve(".")
		testutil.NoError(t, err)
		start := make(chan struct{})
		installed := make(chan error, 1)
		closed := make(chan error, 1)
		go func() { <-start; installed <- prepared.Install() }()
		go func() { <-start; closed <- e.Close() }()
		close(start)
		if err := <-installed; err != nil && !errors.Is(err, ErrExecutorClosed) {
			t.Fatalf("install during close: %v", err)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if st := e.acquire(); st != nil {
			e.release(st)
			t.Fatal("executor reopened during close")
		}
		if f, _, err := old.policy.OpenDir(oldRoot); err == nil {
			f.Close()
			t.Fatal("old policy retained its root handle")
		}
		if f, _, err := prepared.snap.policy.OpenDir(newRoot); err == nil {
			f.Close()
			t.Fatal("prepared policy retained its root handle")
		}
	}
}

func TestPreparedPolicyCanOnlyBeConsumedOnce(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	discarded, err := e.Prepare(Config{Workspace: workspace}, false)
	testutil.NoError(t, err)
	discarded.Discard()
	if err := discarded.Install(); !errors.Is(err, errPreparedUsed) {
		t.Fatalf("install after discard: %v", err)
	}
	installed, err := e.Prepare(Config{Workspace: workspace}, false)
	testutil.NoError(t, err)
	testutil.NoError(t, installed.Install())
	installed.Discard()
	if result := e.Execute(t.Context(), device.ExecRequest{Name: "get_file_info", Args: json.RawMessage(`{"path":"."}`)}); result.IsError {
		t.Fatalf("discard closed an installed policy: %+v", result)
	}
	if err := installed.Install(); !errors.Is(err, errPreparedUsed) {
		t.Fatalf("reinstall: %v", err)
	}
}

func TestUpdateSearchConfigReportsCloseDuringPreparation(t *testing.T) {
	e := testExecutor(t, Config{Workspace: t.TempDir()})
	err := e.UpdateSearchConfig(config.SearchConfig{}, e.Close)
	testutil.Requiref(t, errors.Is(err, ErrExecutorClosed), "update after close: %v", err)
}

type terminalProbe struct{ request device.ExecRequest }

func (t *terminalProbe) Execute(_ context.Context, req device.ExecRequest) device.Result {
	t.request = req
	if req.Sink != nil {
		req.Sink("stdout", "progress")
	}
	return device.Result{Value: "terminal"}
}

func TestExecuteDelegatesTerminalRequest(t *testing.T) {
	probe := &terminalProbe{}
	e, err := New(Config{Workspace: t.TempDir()}, probe)
	testutil.NoError(t, err)
	defer e.Close()
	for _, name := range []string{"run_command", "session_list"} {
		var progress string
		req := device.ExecRequest{Name: name, Args: json.RawMessage(`{}`), Timeout: 2 * time.Minute, Sink: func(stream, chunk string) {
			progress = stream + ":" + chunk
		}}
		result := e.Execute(t.Context(), req)
		if result.Value != "terminal" || probe.request.Name != name || probe.request.Timeout != req.Timeout ||
			string(probe.request.Args) != string(req.Args) || progress != "stdout:progress" {
			t.Fatalf("terminal request was changed: result=%+v request=%+v progress=%q", result, probe.request, progress)
		}
	}
	probe.request = device.ExecRequest{}
	result := e.Execute(t.Context(), device.ExecRequest{Name: "get_file_info", Args: json.RawMessage(`{"path":"."}`), Timeout: 2 * time.Minute})
	testutil.Requiref(t, !result.IsError && probe.request.Name == "", "file operation was not handled by the filesystem snapshot: %+v", result)
}

func assertFileContextFailure(t *testing.T, result device.Result, status string, err error) {
	t.Helper()
	fields, _ := result.Value.(map[string]any)
	if !result.IsError || result.Meta == nil || result.Meta.Status != status ||
		fields["status"] != status || fields["error"] != err.Error() {
		t.Fatalf("file result %+v, want %s with %v", result, status, err)
	}
}

func TestFileCancellationStatus(t *testing.T) {
	e := testExecutor(t, Config{Workspace: t.TempDir()})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assertFileContextFailure(t, e.Execute(ctx, device.ExecRequest{Name: "read_file"}), "cancelled", context.Canceled)
	err := &os.PathError{Op: "read", Path: "example", Err: context.DeadlineExceeded}
	assertFileContextFailure(t, fileFailure(err), "timeout", err)
	if got := fileFailure(errors.New(context.DeadlineExceeded.Error())); got.Meta != nil {
		t.Fatalf("unrelated error classified from its text: %+v", got)
	}
}

func TestFileRequestUsesEffectiveDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		request, parent, want time.Duration
	}{
		{name: "synchronous", want: 15 * time.Second},
		{name: "asynchronous", request: 35 * time.Second, want: 35 * time.Second},
		{name: "parent expires first", request: 35 * time.Second, parent: 3 * time.Second, want: 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := testExecutor(t, Config{Workspace: t.TempDir()})
			path, err := e.current.policy.Resolve("busy.txt")
			testutil.NoError(t, err)
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				unlock, err := mutations.lock(ctx, path.Abs())
				testutil.NoError(t, err)
				defer unlock()
				if tc.parent > 0 {
					parent, cancel := context.WithTimeout(ctx, tc.parent)
					defer cancel()
					ctx = parent
				}
				start := time.Now()
				result := e.Execute(ctx, device.ExecRequest{
					Name: "write_file", Args: json.RawMessage(`{"path":"busy.txt","content":"body","if_absent":true}`), Timeout: tc.request,
				})
				assertFileContextFailure(t, result, "timeout", context.DeadlineExceeded)
				if elapsed := time.Since(start); elapsed != tc.want {
					t.Fatalf("call waited %s, want %s", elapsed, tc.want)
				}
			})
		})
	}
}

func TestSearchUpdateDoesNotRestoreReplacedPolicy(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "a.txt"), "data")
	e := testExecutor(t, Config{Workspace: workspace})
	replacement, err := e.Prepare(Config{Workspace: workspace, DenyNames: []string{"a.txt"}}, false)
	testutil.NoError(t, err)
	if err := e.UpdateSearchConfig(config.SearchConfig{Engine: config.SearchEngineNative}, replacement.Install); !errors.Is(err, errSnapshotChanged) {
		t.Fatalf("stale search update: %v", err)
	}
	result := e.Execute(t.Context(), device.ExecRequest{Name: "read_file", Args: json.RawMessage(`{"path":"a.txt"}`)})
	testutil.Requiref(t, result.IsError, "stale update restored a denied file: %+v", result)
}

func TestPathLockerReleasesEarlierPathOnCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		locker := newPathLocker()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		unlockB, err := locker.lock(ctx, "/tmp/b")
		testutil.NoError(t, err)
		defer unlockB()

		done := make(chan error, 1)
		go func() {
			unlock, err := locker.lock(ctx, "/tmp/b", "/tmp/a", "/tmp/a")
			if err == nil {
				unlock()
			}
			done <- err
		}()
		synctest.Wait()
		probe, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if _, err := locker.lock(probe, "/tmp/a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("first path was not held in sorted order: %v", err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled path acquisition: %v", err)
		}
		unlockA, err := locker.lock(t.Context(), "/tmp/a", "/tmp/a")
		testutil.NoError(t, err)
		unlockA()
	})
}

func TestMoveDirectoryWaitsForInFlightEdits(t *testing.T) {
	workspace := t.TempDir()
	file := filepath.Join(workspace, "src", "note")
	testWrite(t, file, "before")
	editor := testExecutor(t, Config{Workspace: workspace})
	mover := testExecutor(t, Config{Workspace: workspace})
	edit := device.ExecRequest{Name: "edit_file", Args: testArgs(t, map[string]any{
		"path": "src/note", "if_revision": readFileRevision(t, editor, "src/note"), "old_text": "before", "new_text": "after",
	})}
	move := device.ExecRequest{Name: "move_file", Args: json.RawMessage(`{"source":"src","destination":"dst"}`)}

	synctest.Test(t, func(t *testing.T) {
		// Hold the file lock so the edit waits with a shared permit.
		release, err := mutations.lock(t.Context(), file)
		testutil.NoError(t, err)
		edited := make(chan device.Result, 1)
		go func() { edited <- editor.Execute(t.Context(), edit) }()
		synctest.Wait()
		moved := make(chan device.Result, 1)
		go func() { moved <- mover.Execute(t.Context(), move) }()
		synctest.Wait()
		select {
		case result := <-moved:
			release()
			t.Fatalf("move finished before edit: %+v", result)
		default:
		}
		release()
		for _, result := range []device.Result{<-edited, <-moved} {
			testutil.Requiref(t, !result.IsError, "mutation failed: %+v", result)
		}
	})
	got, err := os.ReadFile(filepath.Join(workspace, "dst", "note"))
	testutil.Requiref(t, err == nil && string(got) == "after", "moved content = %q, %v", got, err)
}

func TestDirectoryMoveGateCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		locker := newPathLocker()
		release, err := locker.lock(t.Context(), "file")
		testutil.NoError(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := locker.lockDirectory(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting directory move: %v", err)
		}
		release()
		unlock, err := locker.lockDirectory(t.Context())
		testutil.NoError(t, err)
		defer unlock()
		ctx, cancel = context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := locker.lock(ctx, "other"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("file write during directory move: %v", err)
		}
	})
}
