//go:build linux

package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func awaitManaged[T any](t *testing.T, ch <-chan T, message string) (result T) {
	t.Helper()
	select {
	case result = <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal(message)
	}
	return result
}

func (s *managedState) applyAsync(ctx context.Context, p proto.ConfigPublish) <-chan proto.ConfigAck {
	result := make(chan proto.ConfigAck, 1)
	go func() {
		defer close(result)
		result <- s.apply(ctx, p)
	}()
	return result
}

type blockedShellRuntime struct {
	*fakeRuntime
	entered chan struct{}
	release chan struct{}
}

func (r *blockedShellRuntime) shells() []device.Shell {
	close(r.entered)
	<-r.release
	return r.fakeRuntime.shells()
}

func TestManagedShellDiscoveryDoesNotBlockPublication(t *testing.T) {
	f := newManagedFixture(t)
	rt := &blockedShellRuntime{fakeRuntime: f.rt, entered: make(chan struct{}), release: make(chan struct{})}
	s := newManagedState(f.opts, loadManaged(f.opts, rt.isolatedPaths()), rt)
	release := sync.OnceFunc(func() { close(rt.release) })
	defer release()
	report := make(chan proto.AgentConfigReport, 1)
	go func() { report <- s.current() }()
	awaitManaged(t, rt.entered, "shell discovery did not start")
	done := s.applyAsync(t.Context(), f.publish(f.opts.startup, 1, 0))
	if ack := awaitManaged(t, done, "shell discovery blocked configuration publication"); ack.Result != proto.ConfigOK {
		t.Fatalf("publication while shell discovery was blocked: %+v", ack)
	}
	release()
	got := awaitManaged(t, report, "configuration report did not finish")
	if got.State.ConfigVersion != 1 || got.State.ManagedState != proto.ManagedOK || !got.Valid() {
		t.Fatalf("report did not snapshot the installed state: %+v", got)
	}
}

func TestHostReusesTerminalForFileAndSearchChanges(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("RMCP_REUSE_TEST", "before")
	workspace, other := filepath.Join(base, "workspace"), filepath.Join(base, "other")
	for _, dir := range []string{workspace, other} {
		testutil.NoError(t, os.Mkdir(dir, 0700))
	}
	probes := filepath.Join(base, "probes")
	shell := filepath.Join(base, "shell")
	quoted := "'" + strings.ReplaceAll(probes, "'", `'\''`) + "'"
	script := "#!/bin/sh\nif [ \"$1\" = -lic ]; then echo probe >> " + quoted + "; fi\nexec /bin/sh \"$@\"\n"
	testutil.NoError(t, os.WriteFile(shell, []byte(script), 0700))
	cfg := config.ManagedConfig{Workspace: workspace, Terminal: config.TerminalConfig{Shell: shell}}.Normalize()
	h := &host{}
	closeHost, err := startHost(t.Context(), h, cfg, false, nil)
	testutil.NoError(t, err)
	defer closeHost()
	assertProbes := func(want int) {
		t.Helper()
		data, err := os.ReadFile(probes)
		testutil.Requiref(t, err == nil && len(strings.Fields(string(data))) == want, "login probes = %q (%v), want %d", data, err, want)
	}
	apply := func(change func(*config.ManagedConfig)) {
		t.Helper()
		next := cfg.Clone()
		change(&next)
		prepared, err := h.prepare(t.Context(), next, cfg, true)
		testutil.NoError(t, err)
		prepared.Install()
		cfg = next
	}
	assertProbes(1)
	t.Setenv("RMCP_REUSE_TEST", "after")
	apply(func(next *config.ManagedConfig) { next.Files.DenyNames = []string{"private"} })
	apply(func(next *config.ManagedConfig) { next.Search.Engine = config.SearchEngineNative })
	assertProbes(1)
	if !strings.Contains(strings.Join(h.term.Environment(), "\n"), "RMCP_REUSE_TEST=before") {
		t.Fatal("an unrelated change rebuilt the terminal environment")
	}
	apply(func(next *config.ManagedConfig) { next.Terminal.Env["MARK"] = "changed" })
	assertProbes(2)
	apply(func(next *config.ManagedConfig) { next.Workspace = other })
	assertProbes(3)
	apply(func(next *config.ManagedConfig) { next.Terminal.LoginEnv = new(false) })
	assertProbes(3)
	apply(func(next *config.ManagedConfig) { next.Terminal.Shell = "/bin/sh" })
	if h.term.Shell() != "/bin/sh" || h.term.Workspace() != other {
		t.Fatalf("terminal changes were not installed: shell=%q workspace=%q", h.term.Shell(), h.term.Workspace())
	}
}

type pausedStorage struct {
	*memStorage
	entered chan struct{}
	resume  chan struct{}
}

func (m *pausedStorage) Write(ctx context.Context, expected, raw []byte) error {
	close(m.entered)
	select {
	case <-m.resume:
	case <-ctx.Done():
		return ctx.Err()
	}
	return m.memStorage.Write(ctx, expected, raw)
}

func TestManagedPendingPolicyAllowsSafeRuntimeChanges(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "install", true: "rollback"}[fail], func(t *testing.T) {
			f := newManagedFixture(t)
			workspaceParent := f.workspace
			f.workspace = filepath.Join(workspaceParent, "project")
			oldRoot := filepath.Join(f.dir, "old-root")
			for _, path := range []string{f.workspace, oldRoot} {
				testutil.NoError(t, os.Mkdir(path, 0700))
			}
			f.opts.startup.Workspace = f.workspace
			f.opts.startup.Files.AllowedRoots = []string{oldRoot}
			f.opts.startup.Terminal.LoginEnv = new(false)
			f.opts.startup = f.opts.startup.Normalize()
			store := &pausedStorage{memStorage: f.store, entered: make(chan struct{}), resume: make(chan struct{})}
			if fail {
				store.writeErr = io.ErrClosedPipe
			}
			f.opts.storage = store
			h := &host{opts: f.opts}
			closeHost, err := startHost(t.Context(), h, f.opts.startup, false, f.opts.log)
			testutil.NoError(t, err)
			defer closeHost()
			s := newManagedState(f.opts, managedBoot{effective: f.opts.startup, mode: proto.ManagedAbsent, hash: f.opts.startup.Hash()}, h)
			hooks, logDir := agentRuntimeHooks(testAgentLogger(t), nil, h.permitLogDir, h.isolatedPaths)
			h.logDir = logDir
			s.guardRuntime(hooks)
			cfg := f.opts.startup.Clone()
			cfg.Files.AllowedRoots = []string{oldRoot, f.other}
			result := s.applyAsync(t.Context(), f.publish(cfg, 1, 0))
			resume := sync.OnceFunc(func() { close(store.resume) })
			defer func() {
				resume()
				<-result
			}()
			awaitManaged(t, store.entered, "configuration did not reach storage")
			readDone := make(chan bool, 1)
			go func() { readDone <- s.current().State.ConfigVersion == 0 && s.facts().Workspace == f.workspace }()
			testutil.Require(t, awaitManaged(t, readDone, "state reads blocked on storage"), "read exposed an uninstalled configuration")
			conflicting := proto.RuntimeSet{LogOutput: "file", LogDirectory: f.other}
			runtimeDone := make(chan error, 1)
			go func() { _, _, err := hooks.Apply(t.Context(), conflicting); runtimeDone <- err }()
			err = awaitManaged(t, runtimeDone, "log change blocked on storage")
			testutil.Requiref(t, errors.Is(err, proto.ErrAgentRuntimeLogDestination), "pending root allowed as log directory: %v", err)
			for _, dir := range []string{f.dir, workspaceParent, oldRoot} {
				requested := proto.RuntimeSet{LogOutput: "file", LogDirectory: dir}
				if _, _, err := hooks.Apply(t.Context(), requested); !errors.Is(err, proto.ErrAgentRuntimeLogDestination) {
					t.Fatalf("conflicting log directory %q was accepted: %v", dir, err)
				}
			}
			safeDir := filepath.Join(f.dir, "logs")
			testutil.NoError(t, os.Mkdir(safeDir, 0700))
			safe := proto.RuntimeSet{LogOutput: "file", LogDirectory: safeDir}
			if _, paths, err := hooks.Apply(t.Context(), safe); err != nil || !slices.Contains(paths, safeDir) {
				t.Fatalf("safe log change was rejected: %v", err)
			}
			resume()
			ack := <-result
			if fail {
				testutil.Requiref(t, ack.Result == proto.ConfigUnavailable && s.current().State.ConfigVersion == 0, "failed storage installed policy: %+v", ack)
				if _, _, err := hooks.Apply(t.Context(), conflicting); err != nil {
					t.Fatalf("failed policy kept its reservation: %v", err)
				}
			} else if ack.Result != proto.ConfigOK || s.current().State.ConfigVersion != 1 {
				t.Fatalf("publication failed: %+v", ack)
			}
		})
	}
}
