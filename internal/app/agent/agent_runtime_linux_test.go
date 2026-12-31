package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func noIsolatedPaths() []string { return nil }

func testAgentLogger(t *testing.T) *diagnostics.AgentLogger {
	t.Helper()
	logs := diagnostics.NewAgentLogger(io.Discard)
	t.Cleanup(logs.Close)
	return logs
}

func agentTestLogDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "logs")
	testutil.NoError(t, os.Mkdir(dir, 0700))
	return dir
}

func TestAgentRuntimeOverridesAreAtomicAndRestorable(t *testing.T) {
	root := t.TempDir()
	files := testFileExecutor(t, executor.Config{Workspace: root})
	logs := testAgentLogger(t)
	permit := func(path string) bool { return !files.InsideAllowedRoots(path) }
	hooks, logDir := agentRuntimeHooks(logs, nil, permit, noIsolatedPaths)
	// A symlink to a file root cannot turn a private log into an accessible file.
	logDirectory := agentTestLogDir(t)
	alias := filepath.Join(logDirectory, "alias")
	testutil.NoError(t, os.Symlink(root, alias))
	settings := proto.RuntimeSet{Debug: true, LogOutput: "file", LogDirectory: alias}
	if _, _, err := hooks.Apply(t.Context(), settings); !errors.Is(err, proto.ErrAgentRuntimeLogDestination) {
		t.Fatalf("log inside file root: %v", err)
	}
	if current, _ := hooks.Current(); current.Debug || current.LogOutput != "stdout" || logDir() != "" {
		t.Fatalf("partially applied settings: %+v", current)
	}
	settings.LogDirectory = logDirectory
	applied, _, err := hooks.Apply(t.Context(), settings)
	testutil.NoError(t, err)
	if !applied.Debug || logDir() != logDirectory {
		t.Fatalf("unexpected settings: %+v (log directory %q)", applied, logDir())
	}
	logInfo, err := os.Stat(applied.LogFile)
	testutil.NoError(t, err)
	if logInfo.Mode().Perm()&0077 != 0 {
		t.Fatalf("log file has permissions %o", logInfo.Mode().Perm())
	}
	if _, _, err := hooks.Apply(t.Context(), proto.RuntimeSet{LogOutput: "stdout"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := hooks.Apply(t.Context(), proto.RuntimeSet{Reset: true}); err != nil {
		t.Fatal(err)
	}
	testutil.Require(t, !logs.Logger().Enabled(t.Context(), slog.LevelDebug) && logDir() == "", "reset left DEBUG enabled")
}

func TestAgentRuntimeDoesNotApplyAfterConnectionEndsDuringOpen(t *testing.T) {
	dir := agentTestLogDir(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logs := testAgentLogger(t)
	var opened *os.File
	hooks, _ := agentRuntimeHooks(logs, func(path string) (*os.File, error) {
		file, err := diagnostics.OpenAgentLogFile(path, nil)
		opened = file
		cancel()
		return file, err
	}, nil, noIsolatedPaths)
	settings := proto.RuntimeSet{Debug: true, LogOutput: "file", LogDirectory: dir}
	if _, _, err := hooks.Apply(ctx, settings); !errors.Is(err, proto.ErrAgentRuntimeUnavailable) {
		t.Fatalf("cancelled settings update: %v", err)
	}
	testutil.Require(t, opened != nil, "no log file was opened")
	if _, err := opened.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("cancelled settings update left the file open: %v", err)
	}
	if current, _ := hooks.Current(); current.Debug || current.LogOutput != "stdout" || current.LogFile != "" {
		t.Fatalf("cancelled settings update became effective: %+v", current)
	}
}

func TestAgentRuntimePinsResolvedLogDirectory(t *testing.T) {
	workspace, actual, aliasParent := t.TempDir(), agentTestLogDir(t), t.TempDir()
	alias := filepath.Join(aliasParent, "logs")
	testutil.NoError(t, os.Symlink(actual, alias))
	files := testFileExecutor(t, executor.Config{Workspace: workspace})
	logs := testAgentLogger(t)
	permit := func(path string) bool { return !files.InsideAllowedRoots(path) }
	hooks, logDir := agentRuntimeHooks(logs, nil, permit, noIsolatedPaths)
	settings := proto.RuntimeSet{LogOutput: "file", LogDirectory: alias}
	applied, _, err := hooks.Apply(t.Context(), settings)
	testutil.NoError(t, err)
	if applied.LogDirectory != actual || logDir() != actual {
		t.Fatalf("log directory was not pinned: applied=%q isolated=%q", applied.LogDirectory, logDir())
	}
	testutil.NoError(t, os.Remove(alias))
	testutil.NoError(t, os.Symlink(workspace, alias))
	if current, _ := hooks.Current(); logDir() != actual || current.LogDirectory != actual {
		t.Fatal("changing the alias changed the active log isolation path")
	}
	if _, _, err := hooks.Apply(t.Context(), settings); !errors.Is(err, proto.ErrAgentRuntimeLogDestination) {
		t.Fatalf("reconfigured log into an allowed root: %v", err)
	}
}

func TestAgentRuntimeOmitsUnpermittedDefaultLogDirectory(t *testing.T) {
	hooks, _ := agentRuntimeHooks(testAgentLogger(t), func(string) (*os.File, error) {
		return nil, errors.New("unexpected open")
	}, func(string) bool { return false }, noIsolatedPaths)
	if current, _ := hooks.Current(); current.DefaultLogDirectory != "" {
		t.Fatalf("advertised unpermitted default log directory %q", current.DefaultLogDirectory)
	}
}

func TestAgentRuntimeLinuxDefaultLogDirectory(t *testing.T) {
	t.Run("prefers XDG_STATE_HOME", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_STATE_HOME", xdg)
		t.Setenv("HOME", t.TempDir())
		logs := testAgentLogger(t)
		permitted := true
		hooks, _ := agentRuntimeHooks(logs, nil, func(string) bool { return permitted }, noIsolatedPaths)
		want := filepath.Join(xdg, "ha1bara-remote-mcp", "logs")
		if current, _ := hooks.Current(); current.DefaultLogDirectory != want {
			t.Fatalf("DefaultLogDirectory = %q, want %q", current.DefaultLogDirectory, want)
		}
		permitted = false
		if current, _ := hooks.Current(); current.DefaultLogDirectory != "" {
			t.Fatalf("reconnect advertised a default directory now covered by file roots: %q", current.DefaultLogDirectory)
		}
		if _, _, err := hooks.Apply(t.Context(), proto.RuntimeSet{LogOutput: "file"}); !errors.Is(err, proto.ErrAgentRuntimeLogDestination) {
			t.Fatalf("opened an unpermitted default log directory: %v", err)
		}
		permitted = true
		if _, _, err := hooks.Apply(t.Context(), proto.RuntimeSet{LogOutput: "file"}); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(want)
		testutil.NoError(t, err)
		if info.Mode().Perm()&0077 != 0 {
			t.Fatalf("default log dir permissions = %o, want owner-only", info.Mode().Perm())
		}
	})

	t.Run("uses HOME/.local/state when XDG_STATE_HOME is empty", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("XDG_STATE_HOME", "")
		t.Setenv("HOME", home)
		hooks, _ := agentRuntimeHooks(testAgentLogger(t), nil, nil, noIsolatedPaths)
		want := filepath.Join(home, ".local", "state", "ha1bara-remote-mcp", "logs")
		if current, _ := hooks.Current(); current.DefaultLogDirectory != want {
			t.Fatalf("DefaultLogDirectory = %q, want %q", current.DefaultLogDirectory, want)
		}
	})

	t.Run("falls back to executable directory when state dir is unpermitted", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_STATE_HOME", xdg)
		stateDir := filepath.Join(xdg, "ha1bara-remote-mcp", "logs")
		hooks, _ := agentRuntimeHooks(testAgentLogger(t), nil, func(path string) bool { return path != stateDir }, noIsolatedPaths)
		exe, err := os.Executable()
		testutil.NoError(t, err)
		resolvedExe, err := filepath.EvalSymlinks(exe)
		testutil.NoError(t, err)
		want := filepath.Dir(resolvedExe)
		if current, _ := hooks.Current(); current.DefaultLogDirectory != want {
			t.Fatalf("DefaultLogDirectory = %q, want fallback %q", current.DefaultLogDirectory, want)
		}
	})
}

func TestAgentRuntimeReportsFailedFileLoggingAndRecovers(t *testing.T) {
	logs := testAgentLogger(t)
	dir := agentTestLogDir(t)
	degrade := true
	hooks, logDirectory := agentRuntimeHooks(logs, func(path string) (*os.File, error) {
		file, err := diagnostics.OpenAgentLogFile(path, nil)
		if err != nil || !degrade {
			return file, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
		return os.Open(file.Name())
	}, nil, noIsolatedPaths)

	settings := proto.RuntimeSet{Debug: true, LogOutput: "file", LogDirectory: dir}
	if _, _, err := hooks.Apply(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	logs.Logger().Debug("file write triggers fallback")
	state, _ := hooks.Current()
	if state.LogOutput != "stdout" || !state.Debug || state.LogFile != "" || logDirectory() != dir {
		t.Fatalf("inconsistent fallback state or isolation: %+v (%q)", state, logDirectory())
	}
	active, changes := hooks.LogFallback()
	select {
	case <-changes:
	default:
		t.Fatal("write failure did not wake the Agent runtime hook")
	}
	testutil.Require(t, active && !logs.Logger().Enabled(t.Context(), slog.LevelDebug), "runtime did not report the INFO-only fallback")
	degrade = false
	restored, _, err := hooks.Apply(t.Context(), settings)
	active, _ = hooks.LogFallback()
	if err != nil || restored.LogOutput != "file" || active || !logs.Logger().Enabled(t.Context(), slog.LevelDebug) {
		t.Fatalf("file logging did not recover: %+v, %v", restored, err)
	}
}

func TestAgentRuntimeCurrentReflectsActiveLogFile(t *testing.T) {
	dir := agentTestLogDir(t)
	logs := testAgentLogger(t)

	hooks, _ := agentRuntimeHooks(logs, nil, nil, noIsolatedPaths)

	settings := proto.RuntimeSet{Debug: true, LogOutput: "file", LogDirectory: dir}
	applied, _, err := hooks.Apply(t.Context(), settings)
	testutil.NoError(t, err)
	initialFile := applied.LogFile
	testutil.Require(t, initialFile != "", "expected initial LogFile")

	replacement, err := diagnostics.OpenAgentLogFile(dir, nil)
	testutil.NoError(t, err)
	if err := logs.Configure(t.Context(), true, replacement); err != nil {
		_ = replacement.Close()
		t.Fatal(err)
	}
	if current, _ := hooks.Current(); current.LogFile != replacement.Name() || current.LogFile == initialFile {
		t.Fatalf("Current().LogFile = %q, want replacement file %q", current.LogFile, replacement.Name())
	}

	// Toggling debug in the same directory preserves the active file.
	settings.Debug = false
	reapplied, _, err := hooks.Apply(t.Context(), settings)
	testutil.NoError(t, err)
	if reapplied.LogFile != replacement.Name() {
		t.Fatalf("reapplied LogFile = %q, want preserved log file %q", reapplied.LogFile, replacement.Name())
	}
}
