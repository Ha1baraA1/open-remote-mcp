//go:build linux

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	tunnelagent "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type memStorage struct {
	raw      []byte
	writeErr error
}

func (m *memStorage) Read() ([]byte, error) { return bytes.Clone(m.raw), nil }
func (m *memStorage) Close() error          { return nil }
func (m *memStorage) Write(_ context.Context, expected, raw []byte) error {
	if m.writeErr != nil && !errors.Is(m.writeErr, agentconfig.ErrUnconfirmed) {
		return m.writeErr
	}
	if (expected == nil) != (m.raw == nil) || !bytes.Equal(expected, m.raw) {
		return agentconfig.ErrConflict
	}
	m.raw = bytes.Clone(raw)
	return m.writeErr
}

type fakeRuntime struct {
	installed  []config.ManagedConfig
	installs   atomic.Int32
	prepErr    error
	prepareFn  func()
	sessions   int
	count      func(context.Context) int
	isolatedMu sync.RWMutex
	isolated   []string
}

type fakePrepared struct {
	r   *fakeRuntime
	cfg config.ManagedConfig
}

func (p fakePrepared) Install() {
	p.r.installed = append(p.r.installed, p.cfg)
	p.r.installs.Add(1)
}
func (p fakePrepared) Discard()       {}
func (p fakePrepared) Reserve() error { return nil }
func (p fakePrepared) Release()       {}

func (r *fakeRuntime) prepare(_ context.Context, cfg, _ config.ManagedConfig, _ bool) (preparedRuntime, error) {
	if r.prepareFn != nil {
		r.prepareFn()
	}
	if r.prepErr != nil {
		return nil, r.prepErr
	}
	return fakePrepared{r, cfg}, nil
}
func (r *fakeRuntime) shells() []device.Shell {
	return []device.Shell{{Path: "/bin/sh", Family: "posix", Source: "fallback", Supported: true, Auto: true}}
}
func (r *fakeRuntime) activeSessionsCounter() func(context.Context) int {
	if r.count != nil {
		return r.count
	}
	sessions := r.sessions
	return func(context.Context) int { return sessions }
}
func (r *fakeRuntime) isolatedPaths() []string {
	r.isolatedMu.RLock()
	defer r.isolatedMu.RUnlock()
	return slices.Clone(r.isolated)
}
func (r *fakeRuntime) addIsolated(path string) {
	r.isolatedMu.Lock()
	defer r.isolatedMu.Unlock()
	r.isolated = append(r.isolated, path)
}
func (r *fakeRuntime) currentShell() string    { return "/bin/sh" }
func (r *fakeRuntime) reportedRoots() []string { return nil }

type managedFixture struct {
	dir, workspace, other string
	opts                  managedOptions
	store                 *memStorage
	rt                    *fakeRuntime
}

func newManagedFixture(t *testing.T) *managedFixture {
	t.Helper()
	dir := t.TempDir()
	f := &managedFixture{dir: dir, workspace: filepath.Join(dir, "ws"), other: filepath.Join(dir, "other"), store: &memStorage{}, rt: &fakeRuntime{}}
	for _, d := range []string{f.workspace, f.other} {
		testutil.NoError(t, os.Mkdir(d, 0700))
	}
	f.rt.isolated = []string{filepath.Join(dir, "agent.json")}
	f.opts = managedOptions{
		deviceID: "pc", tokenEnv: "AGENT_TOKEN", startup: config.ManagedConfig{Workspace: f.workspace}.Normalize(),
		statePath: filepath.Join(dir, ".remote-mcp-state-x", "config.json"), storage: f.store,
		log: slog.New(slog.DiscardHandler),
	}
	return f
}

func (f *managedFixture) boot() *managedState {
	return newManagedState(f.opts, loadManaged(f.opts, f.rt.isolatedPaths()), f.rt)
}

func (f *managedFixture) publish(cfg config.ManagedConfig, version, base int64) proto.ConfigPublish {
	cfg = cfg.Normalize()
	p := proto.ConfigPublish{ConfigVersion: version, BaseVersion: base, ConfigSchema: config.ManagedSchema, ContentHash: cfg.Hash(), Content: cfg}
	if base == 0 {
		p.BaseHash = f.opts.startup.Hash()
	}
	return p
}

func (f *managedFixture) publishFrom(s *managedState, cfg config.ManagedConfig, version int64) proto.ConfigPublish {
	state := s.current().State
	p := f.publish(cfg, version, state.ConfigVersion)
	p.BaseHash = state.ContentHash
	return p
}

func TestFirstManagedPublicationRequiresCurrentStartupHash(t *testing.T) {
	f := newManagedFixture(t)
	next := f.opts.startup.Clone()
	next.Search.Engine = config.SearchEngineNative
	stale := f.publish(next, 1, 0)
	f.opts.startup.Files.DenyNames = []string{"local-only"}
	s := f.boot()
	for _, hash := range []string{stale.BaseHash, ""} {
		stale.BaseHash = hash
		if ack := s.apply(t.Context(), stale); ack.Result != proto.ConfigConflict || f.store.raw != nil || f.rt.installs.Load() != 0 {
			t.Fatalf("applied stale or missing baseline: %+v", ack)
		}
	}
	if after := f.boot().current().State; after.ManagedState != proto.ManagedAbsent || !slices.Equal(after.Effective.Files.DenyNames, []string{"local-only"}) {
		t.Fatalf("startup rule lost on restart: %+v", after)
	}
	next.Files.DenyNames = []string{"local-only"}
	if ack := s.apply(t.Context(), f.publish(next, 2, 0)); ack.Result != proto.ConfigOK || !f.boot().boot.effective.Equal(next) {
		t.Fatalf("reviewed configuration did not survive restart: %+v", ack)
	}
}

func TestManagedStartupShellCanOnlyBeRetainedWhileUsable(t *testing.T) {
	f := newManagedFixture(t)
	path := filepath.Join(f.dir, "login-shell")
	testutil.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\nexec /bin/sh \"$@\"\n"), 0700))
	f.opts.startup.Terminal.Shell = path
	f.opts.startup.Terminal.LoginEnv = new(false)
	s := f.boot()
	report := s.current()
	if !report.Valid() || !slices.ContainsFunc(report.Capabilities.Shells, func(shell device.Shell) bool {
		return shell.Path == path && shell.Source == proto.StartupShellSource && shell.Supported
	}) {
		t.Fatalf("startup shell missing: %+v", report.Capabilities)
	}
	next := f.opts.startup.Clone()
	next.Files.DenyNames = []string{"cache"}
	if ack := s.apply(t.Context(), f.publish(next, 1, 0)); ack.Result != proto.ConfigOK {
		t.Fatalf("retaining local shell: %+v", ack)
	}
	boot := loadManaged(f.opts, nil)
	h := &host{opts: f.opts}
	if boot.effective.Terminal.Shell != path || boot.mode != proto.ManagedOK || h.checkHost(boot.effective, true) != nil {
		t.Fatalf("managed restart lost the wrapper: %+v", boot)
	}
	testutil.NoError(t, os.Chmod(path, 0600))
	if ack := s.apply(t.Context(), f.publishFrom(s, next, 2)); ack.Result != proto.ConfigRejected || len(ack.Errors) == 0 || ack.Errors[0].Code != config.CodeShellMissing {
		t.Fatalf("retained unavailable shell: %+v", ack)
	}
	testutil.NoError(t, os.Chmod(path, 0700))
	auto := next.Clone()
	auto.Terminal.Shell = ""
	if ack := s.apply(t.Context(), f.publishFrom(s, auto, 2)); ack.Result != proto.ConfigOK {
		t.Fatalf("switching to automatic selection: %+v", ack)
	}
	if ack := s.apply(t.Context(), f.publishFrom(s, next, 3)); ack.Result != proto.ConfigRejected {
		t.Fatalf("selected a shell outside discovery: %+v", ack)
	}
}

func TestManagedLifecycle(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	report := s.current()
	if report.State.ManagedState != proto.ManagedAbsent || report.State.ConfigVersion != 0 || report.State.ContentHash != f.opts.startup.Hash() ||
		!report.Capabilities.SupportsField("terminal.shell") || report.LocalRestrictions != nil {
		t.Fatalf("unmanaged report: %+v", report)
	}
	testutil.Require(t, report.Valid(), "registration report is invalid")
	cfg := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{AllowedRoots: []string{f.workspace, f.other}, DenyNames: []string{".env"}}}
	f.rt.sessions = 2
	ack := s.apply(t.Context(), f.publish(cfg, 1, 0))
	if ack.Result != proto.ConfigOK || ack.State.ConfigVersion != 1 || ack.StaleSessions != 2 || ack.State.ManagedState != proto.ManagedOK || ack.AppliedPaths == nil {
		t.Fatalf("first publication: %+v", ack)
	}
	if record, err := decodeRecord(f.store.raw, f.opts.deviceID); err != nil || record.AppliedAt.IsZero() {
		t.Fatalf("publication did not persist applied_at: %v", err)
	}
	testutil.Requiref(t, len(f.rt.installed) == 1 && ack.Valid(), "not installed or invalid ack: %+v", ack)
	// An equal configuration reports no stale sessions.
	if ack := s.apply(t.Context(), f.publishFrom(s, cfg, 2)); ack.Result != proto.ConfigOK || ack.StaleSessions != 0 {
		t.Fatalf("unchanged publication: %+v", ack)
	}
	// Restart loads the saved version; omitted fields never fall back to startup values.
	restarted := f.boot()
	state := restarted.current().State
	if state.ManagedState != proto.ManagedOK || state.ConfigVersion != 2 || state.StartupConfig != nil || len(state.Effective.Files.AllowedRoots) != 2 {
		t.Fatalf("restart: %+v", state)
	}
	// Changing the startup configuration is reported but does not change the effective value.
	f.opts.startup.Files.DenyNames = []string{"changed"}
	f.opts.startup = f.opts.startup.Normalize()
	drifted := f.boot()
	if drift := drifted.current().State; drift.StartupConfig == nil || !slices.Equal(drift.StartupConfig.Files.DenyNames, []string{"changed"}) ||
		drift.ConfigVersion != 2 || !slices.Equal(drift.Effective.Files.DenyNames, []string{".env"}) {
		t.Fatalf("drift: %+v", drift)
	}
	if ack := drifted.apply(t.Context(), f.publishFrom(drifted, cfg, 3)); ack.Result != proto.ConfigOK || ack.State.StartupConfig == nil {
		t.Fatalf("publication lost startup drift: %+v", ack)
	}
	if state := drifted.current().State; state.StartupConfig == nil || f.boot().current().State.StartupConfig == nil {
		t.Fatalf("publication or restart lost startup drift: %+v", state)
	}
}

func TestManagedPublicationRejectsNonIncreasingVersions(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	cfg := f.opts.startup.Clone()
	for _, version := range []int64{-1, 0} {
		if ack := s.apply(t.Context(), f.publish(cfg, version, 0)); ack.Result != proto.ConfigRejected {
			t.Fatalf("version %d with base 0: %+v", version, ack)
		}
	}
	testutil.Require(t, f.store.raw == nil && f.rt.installs.Load() == 0, "invalid initial version modified the managed configuration")
	first := f.publish(cfg, 2, 0)
	if ack := s.apply(t.Context(), first); ack.Result != proto.ConfigOK {
		t.Fatalf("initial publication: %+v", ack)
	}
	persisted := bytes.Clone(f.store.raw)
	if ack := s.apply(t.Context(), first); ack.Result != proto.ConfigConflict {
		t.Fatalf("replaying the original base must conflict: %+v", ack)
	}
	for _, version := range []int64{1, 2} {
		if ack := s.apply(t.Context(), f.publishFrom(s, cfg, version)); ack.Result != proto.ConfigRejected {
			t.Fatalf("version %d with base 2: %+v", version, ack)
		}
	}
	changed := cfg.Clone()
	changed.Files.DenyNames = []string{"private"}
	if ack := s.apply(t.Context(), f.publishFrom(s, changed, 2)); ack.Result != proto.ConfigRejected {
		t.Fatalf("same version with different content: %+v", ack)
	}
	if !bytes.Equal(f.store.raw, persisted) || f.rt.installs.Load() != 1 || s.current().State.ConfigVersion != 2 {
		t.Fatal("rejected version modified the managed configuration")
	}
	if ack := s.apply(t.Context(), f.publishFrom(s, cfg, 3)); ack.Result != proto.ConfigOK {
		t.Fatalf("increasing version with identical content: %+v", ack)
	}
}

func TestManagedIncompatibleSnapshotCanBeReplaced(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(map[bool]string{false: "invalid record", true: "installation fallback"}[fallback], func(t *testing.T) {
			f := newManagedFixture(t)
			cfg := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{DenyNames: []string{"private"}}}
			if fallback {
				if ack := f.boot().apply(t.Context(), f.publish(cfg, 1, 0)); ack.Result != proto.ConfigOK {
					t.Fatal(ack)
				}
			} else {
				f.store.raw = []byte("invalid managed record")
			}
			boot := loadManaged(f.opts, f.rt.isolatedPaths())
			if fallback {
				boot = boot.fallback(f.opts, errors.New("installation failed"))
			}
			testutil.Requiref(t, boot.mode == proto.ManagedIncompatible && bytes.Equal(boot.persisted, f.store.raw), "incompatible boot lost its snapshot: %+v", boot)
			s := newManagedState(f.opts, boot, f.rt)
			if ack := s.apply(t.Context(), f.publish(cfg, 2, 0)); ack.Result != proto.ConfigOK {
				t.Fatalf("first explicit replacement failed: %+v", ack)
			}
		})
	}
}

func TestManagedRuntimeLogChangesAreSerialized(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	entered, resume := make(chan struct{}), make(chan struct{})
	hooks := &tunnelagent.AgentRuntimeHooks{
		Current: func() (proto.RuntimeBoot, []string) { return proto.RuntimeBoot{}, f.rt.isolatedPaths() },
		Apply: func(context.Context, proto.RuntimeSet) (proto.RuntimeState, []string, error) {
			close(entered)
			<-resume
			f.rt.addIsolated(f.other)
			return proto.RuntimeState{LogOutput: "file", LogDirectory: f.other}, f.rt.isolatedPaths(), nil
		},
	}
	s.guardRuntime(hooks)
	runtimeDone := make(chan error, 1)
	go func() { _, _, err := hooks.Apply(t.Context(), proto.RuntimeSet{Reset: true}); runtimeDone <- err }()
	<-entered
	cfg := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{AllowedRoots: []string{f.workspace, f.other}}}
	result := s.applyAsync(t.Context(), f.publish(cfg, 1, 0))
	select {
	case ack := <-result:
		close(resume)
		<-runtimeDone
		t.Fatalf("configuration crossed an in-flight log change: %+v", ack)
	case <-time.After(50 * time.Millisecond):
	}
	close(resume)
	if err := <-runtimeDone; err != nil {
		t.Fatal(err)
	}
	if ack := <-result; ack.Result != proto.ConfigRejected || len(f.rt.installed) != 0 {
		t.Fatalf("new file root exposed the log directory: %+v", ack)
	}
	if _, paths := hooks.Current(); !slices.Contains(paths, f.other) {
		t.Fatal("active log directory missing from the runtime registration")
	}
}

func TestManagedLogChangesDuringPreparationAreRechecked(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	entered, resume := make(chan struct{}), make(chan struct{})
	f.rt.prepareFn = func() { close(entered); <-resume }
	cfg := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{AllowedRoots: []string{f.workspace, f.other}}}
	result := s.applyAsync(t.Context(), f.publish(cfg, 1, 0))
	<-entered
	hooks := &tunnelagent.AgentRuntimeHooks{Apply: func(context.Context, proto.RuntimeSet) (proto.RuntimeState, []string, error) {
		f.rt.addIsolated(f.other)
		return proto.RuntimeState{LogOutput: "file", LogDirectory: f.other}, []string{f.other}, nil
	}}
	s.guardRuntime(hooks)
	runtimeDone := make(chan error, 1)
	go func() { _, _, err := hooks.Apply(t.Context(), proto.RuntimeSet{Reset: true}); runtimeDone <- err }()
	select {
	case err := <-runtimeDone:
		testutil.NoError(t, err)
	case <-time.After(time.Second):
		close(resume)
		<-result
		t.Fatal("log destination change blocked on preparation")
	}
	close(resume)
	if ack := <-result; ack.Result != proto.ConfigRejected || len(f.rt.installed) != 0 {
		t.Fatalf("configuration crossed a conflicting log change: %+v", ack)
	}
}

func TestManagedConcurrentPublicationsRemainSerialized(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	entered, resume := make(chan struct{}), make(chan struct{})
	f.rt.prepareFn = func() { close(entered); <-resume }
	cfg1 := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{DenyNames: []string{"one"}}}
	cfg2 := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{DenyNames: []string{"two"}}}
	first := s.applyAsync(t.Context(), f.publish(cfg1, 1, 0))
	<-entered
	second := s.applyAsync(t.Context(), f.publish(cfg2, 2, 0))
	readDone := make(chan proto.AgentConfigReport, 1)
	go func() { readDone <- s.current() }()
	select {
	case state := <-readDone:
		if state.State.ConfigVersion != 0 {
			t.Fatalf("preparation exposed version %d", state.State.ConfigVersion)
		}
	case <-time.After(time.Second):
		close(resume)
		<-first
		<-second
		t.Fatal("state read blocked on preparation")
	}
	close(resume)
	if ack := <-first; ack.Result != proto.ConfigOK {
		t.Fatalf("first publication: %+v", ack)
	}
	if ack := <-second; ack.Result != proto.ConfigConflict || ack.State.ConfigVersion != 1 {
		t.Fatalf("stale concurrent publication: %+v", ack)
	}
}

func TestManagedInstallDoesNotWaitForSessionCleanup(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	started, cleanup := make(chan int, 1), make(chan struct{})
	f.rt.count = func(ctx context.Context) int {
		started <- int(f.rt.installs.Load())
		<-ctx.Done()
		<-cleanup
		return 2
	}
	defer close(cleanup)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	cfg := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{DenyNames: []string{"private"}}}
	result := s.applyAsync(ctx, f.publish(cfg, 1, 0))
	if installs := awaitManaged(t, started, "session count did not start"); installs != 0 {
		t.Fatalf("count started after installation: %d installs", installs)
	}
	ack := awaitManaged(t, result, "session cleanup blocked the acknowledgement")
	testutil.Requiref(t, ack.Result == proto.ConfigOK && ack.State.ConfigVersion == 1, "publication did not complete: %+v", ack)
}

func TestManagedCountTimeoutDoesNotAccumulateTasks(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	var calls atomic.Int32
	started, cleanup, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	f.rt.count = func(ctx context.Context) int {
		calls.Add(1)
		close(started)
		<-ctx.Done()
		<-cleanup
		close(done)
		return 1
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	cfg := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{DenyNames: []string{"one"}}}
	first := s.applyAsync(ctx, f.publish(cfg, 1, 0))
	awaitManaged(t, started, "session count did not start")
	if ack := <-first; ack.Result != proto.ConfigOK {
		t.Fatalf("first publication: %+v", ack)
	}
	cfg.Files.DenyNames = []string{"two"}
	if ack := s.apply(t.Context(), f.publishFrom(s, cfg, 2)); ack.Result != proto.ConfigOK {
		t.Fatalf("second publication: %+v", ack)
	}
	close(cleanup)
	<-done
	if got := calls.Load(); got != 1 {
		t.Fatalf("spawned %d session counts while cleanup was pending", got)
	}
}

func TestManagedFieldErrorsFitAcknowledgementLimits(t *testing.T) {
	cfg := config.ManagedConfig{Workspace: "/tmp", Terminal: config.TerminalConfig{Env: map[string]string{
		strings.Repeat("界", proto.MaxConfigErrorFieldBytes): "value",
	}}}
	for i := 0; i < proto.MaxConfigAckErrors+5; i++ {
		cfg.Files.DenyPaths = append(cfg.Files.DenyPaths, "relative")
	}
	errs := fieldErrors(cfg.Validate())
	if len(errs) != proto.MaxConfigAckErrors {
		t.Fatalf("field error count = %d", len(errs))
	}
	long := fieldErrors(config.ValidationError{{
		Field: strings.Repeat("界", 100), Code: strings.Repeat("a", 100), Message: strings.Repeat("界", 2000),
	}})[0]
	if len(long.Field) > proto.MaxConfigErrorFieldBytes || len(long.Code) > proto.MaxConfigErrorCodeBytes || len(long.Message) > proto.MaxConfigErrorMessageBytes ||
		!utf8.ValidString(long.Field) || !utf8.ValidString(long.Message) {
		t.Fatalf("unbounded or invalid UTF-8 error: %+v", long)
	}
	ack := newManagedFixture(t).boot().ack(proto.ConfigRejected, append(errs[:len(errs)-1], long), "")
	testutil.Require(t, ack.Valid(), "bounded validation errors produced an invalid acknowledgement")
}

func TestManagedRejections(t *testing.T) {
	f := newManagedFixture(t)
	f.opts.restrictions = &config.LocalRestrictions{RootBoundaries: []string{f.workspace}, Shells: []string{"/bin/sh"}}
	s := f.boot()
	ok := config.ManagedConfig{Workspace: f.workspace}
	for name, tc := range map[string]struct {
		p    proto.ConfigPublish
		want string
	}{
		"stale base":     {f.publish(ok, 5, 3), proto.ConfigConflict},
		"unknown schema": {func() proto.ConfigPublish { p := f.publish(ok, 1, 0); p.ConfigSchema = 99; return p }(), proto.ConfigSchema},
		"hash mismatch": {func() proto.ConfigPublish {
			p := f.publish(ok, 1, 0)
			p.ContentHash = f.publish(config.ManagedConfig{Workspace: f.other}, 1, 0).ContentHash
			return p
		}(), proto.ConfigRejected},
		"outside boundary": {f.publish(config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{AllowedRoots: []string{f.other}}}, 1, 0), proto.ConfigRejected},
		"isolated path":    {f.publish(config.ManagedConfig{Workspace: f.dir}, 1, 0), proto.ConfigRejected},
		"token reference":  {f.publish(config.ManagedConfig{Workspace: f.workspace, Terminal: config.TerminalConfig{Env: map[string]string{"X": "${env:AGENT_TOKEN}"}}}, 1, 0), proto.ConfigRejected},
		"token override":   {f.publish(config.ManagedConfig{Workspace: f.workspace, Terminal: config.TerminalConfig{Env: map[string]string{"AGENT_TOKEN": "x"}}}, 1, 0), proto.ConfigRejected},
		"missing shell":    {f.publish(config.ManagedConfig{Workspace: f.workspace, Terminal: config.TerminalConfig{Shell: "/nonexistent/shell"}}, 1, 0), proto.ConfigRejected},
	} {
		ack := s.apply(t.Context(), tc.p)
		if ack.Result != tc.want || ack.State.ConfigVersion != 0 {
			t.Errorf("%s: %+v", name, ack)
		}
		if tc.want == proto.ConfigRejected && len(ack.Errors) == 0 && name != "hash mismatch" {
			t.Errorf("%s: no field errors", name)
		}
	}
	testutil.Require(t, len(f.rt.installed) == 0 && f.store.raw == nil, "a rejected publication changed the Agent")
	f.rt.prepErr = errors.New("cannot open root")
	if ack := s.apply(t.Context(), f.publish(ok, 1, 0)); ack.Result != proto.ConfigRejected || f.store.raw != nil {
		t.Fatalf("prepare failure: %+v", ack)
	}
}

func TestManagedStorageOutcomes(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	cfg := config.ManagedConfig{Workspace: f.workspace}
	for err, want := range map[error]string{agentconfig.ErrBusy: proto.ConfigBusy, io.ErrClosedPipe: proto.ConfigUnavailable} {
		f.store.writeErr = err
		if ack := s.apply(t.Context(), f.publish(cfg, 1, 0)); ack.Result != want || len(f.rt.installed) != 0 {
			t.Fatalf("%v: %+v", err, ack)
		}
	}
	f.store.writeErr = agentconfig.ErrUnconfirmed
	ack := s.apply(t.Context(), f.publish(cfg, 1, 0))
	if ack.Result != proto.ConfigUnconfirmed || len(f.rt.installed) != 1 || ack.State.ConfigVersion != 1 {
		t.Fatalf("unconfirmed durability still installs the version: %+v", ack)
	}
	if report := s.current(); !report.PersistenceUnconfirmed || report.State.ConfigVersion != 1 || report.State.ContentHash != ack.State.ContentHash {
		t.Fatalf("current process report lost the uncertainty of the installed record: %+v", report)
	}
	if report := f.boot().current(); report.PersistenceUnconfirmed || report.State.ConfigVersion != 1 || report.State.ContentHash != ack.State.ContentHash {
		t.Fatalf("fresh readback did not confirm the installed record: %+v", report)
	}
	// A record changed by another process is a conflict that a later publication can replace.
	f.store.writeErr = nil
	f.store.raw = []byte(`{"external":true}`)
	if ack := s.apply(t.Context(), f.publishFrom(s, config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{DenyNames: []string{"a"}}}, 2)); ack.Result != proto.ConfigConflict {
		t.Fatalf("external change: %+v", ack)
	}
	if ack := s.apply(t.Context(), f.publishFrom(s, config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{DenyNames: []string{"a"}}}, 2)); ack.Result != proto.ConfigOK {
		t.Fatalf("retry after conflict: %+v", ack)
	}
	if report := s.current(); report.PersistenceUnconfirmed || report.State.ConfigVersion != 2 {
		t.Fatalf("confirmed publication did not clear the uncertainty: %+v", report)
	}
}

func TestManagedDegradedModes(t *testing.T) {
	f := newManagedFixture(t)
	s := f.boot()
	cfg := config.ManagedConfig{Workspace: f.workspace, Files: config.FilesConfig{DenyNames: []string{"x"}}}
	if ack := s.apply(t.Context(), f.publish(cfg, 3, 0)); ack.Result != proto.ConfigOK {
		t.Fatal(ack)
	}
	saved := bytes.Clone(f.store.raw)
	check := func(name, mode, degraded string) {
		t.Helper()
		got := f.boot().current().State
		if got.ManagedState != mode || got.ConfigVersion != 0 || got.ContentHash != f.opts.startup.Hash() || !got.Valid() {
			t.Errorf("%s: %+v", name, got)
		}
		if degraded != "" && (got.Degraded == nil || got.Degraded.Code != degraded) {
			t.Errorf("%s: degraded reason %+v, want %q", name, got.Degraded, degraded)
		}
	}
	f.store.raw = []byte("not json")
	check("corrupt", proto.ManagedIncompatible, "undecodable")
	f.store.raw = bytes.Replace(saved, []byte(`"config_schema":1`), []byte(`"config_schema":2`), 1)
	check("unknown schema", proto.ManagedIncompatible, "unsupported_schema")
	f.store.raw = bytes.Replace(saved, []byte(`"x"`), []byte(`"y"`), 1)
	check("tampered content", proto.ManagedIncompatible, "hash_mismatch")
	f.store.raw = saved
	f.opts.restrictions = &config.LocalRestrictions{RootBoundaries: []string{f.other}}
	check("violates new local restrictions", proto.ManagedIncompatible, "restriction_violation")
	f.opts.restrictions = nil
	f.opts.ignore = true
	check("ignored", proto.ManagedIgnored, "")
	if ack := f.boot().apply(t.Context(), f.publish(cfg, 4, 0)); ack.Result != proto.ConfigIgnored {
		t.Fatalf("publication while ignoring the state: %+v", ack)
	}
	f.opts.ignore = false
	testutil.Require(t, f.boot().current().State.ManagedState == proto.ManagedOK, "the saved state was lost by ignoring it")
	// A reset leaves a marker until the next successful publication.
	f.store.raw = nil
	testutil.NoError(t, os.MkdirAll(filepath.Dir(f.opts.statePath), 0700))
	testutil.NoError(t, os.WriteFile(agentconfig.ResetMarkerPath(f.opts.statePath), nil, 0600))
	s = f.boot()
	check("reset", proto.ManagedReset, "")
	if ack := s.apply(t.Context(), f.publish(cfg, 6, 0)); ack.Result != proto.ConfigOK || agentconfig.ResetMarked(f.opts.statePath) {
		t.Fatalf("recovery after reset: %+v", ack)
	}
}

func TestManagedShellFallback(t *testing.T) {
	f := newManagedFixture(t)
	cfg := config.ManagedConfig{Workspace: f.workspace, Terminal: config.TerminalConfig{Shell: "/nonexistent/shell"}}.Normalize()
	raw, _ := json.Marshal(managedRecord{Version: 1, DeviceID: "pc", ConfigSchema: 1, ConfigVersion: 4,
		ContentHash: cfg.Hash(), StartupHash: f.opts.startup.Hash(), AppliedAt: time.Now(), Config: cfg})
	f.store.raw = raw
	state := f.boot().current().State
	want := proto.FieldFallback{Field: "terminal.shell", Reason: config.CodeShellMissing, Configured: "/nonexistent/shell", Effective: f.rt.currentShell()}
	if state.ManagedState != proto.ManagedOK || state.ConfigVersion != 4 || !slices.Equal(state.Fallbacks, []proto.FieldFallback{want}) ||
		state.Effective.Terminal.Shell != "" || !state.Valid() {
		t.Fatalf("a missing shell must fall back to auto-detection without degrading: %+v", state)
	}
}
