//go:build linux

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestExecutorConfigProtectsActiveLogDirectory(t *testing.T) {
	workspace := t.TempDir()
	logDir := filepath.Join(workspace, "logs")
	testutil.NoError(t, os.Mkdir(logDir, 0700))
	secret := filepath.Join(logDir, "data.txt")
	ordinary := filepath.Join(workspace, "notes.txt")
	for _, path := range []string{secret, ordinary} {
		testutil.NoError(t, os.WriteFile(path, []byte("data"), 0600))
	}
	h := &host{logDir: func() string { return logDir }}
	files := testFileExecutor(t, h.executorConfig(config.ManagedConfig{Workspace: workspace}, nil))
	checkFileAccess(t, files, secret, true)
	checkFileAccess(t, files, ordinary, false)
}

func TestPreparedHostRechecksPinnedIsolation(t *testing.T) {
	base := t.TempDir()
	workspace, control := filepath.Join(base, "workspace"), filepath.Join(base, "control")
	root := filepath.Join(control, "child")
	for _, dir := range []string{workspace, root} {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
	}
	files := testFileExecutor(t, executor.Config{Workspace: workspace})
	pinned, err := files.Prepare(executor.Config{Workspace: workspace, AllowedRoots: []string{root}}, false)
	testutil.NoError(t, err)
	defer pinned.Discard()
	h := &host{files: files, isolated: []string{control}}
	var verr config.ValidationError
	if err := (preparedHost{host: h, files: pinned}).Reserve(); !errors.As(err, &verr) || verr[0].Code != config.CodeIsolatedPath {
		t.Fatalf("prepared root inside control accepted: %v", err)
	}
}

func TestManagedCapabilityWorkspaceIsolation(t *testing.T) {
	f := newManagedFixture(t)
	protected := filepath.Join(f.other, "tool")
	testutil.NoError(t, os.WriteFile(protected, []byte("tool"), 0700))
	cfg := config.ManagedConfig{Workspace: f.other, Files: config.FilesConfig{AllowedRoots: []string{f.workspace}}}
	if ack := f.boot().apply(t.Context(), f.publish(cfg, 1, 0)); ack.Result != proto.ConfigOK {
		t.Fatalf("publishing before capability installation: %+v", ack)
	}
	f.opts.capabilityPaths = []string{protected}
	f.rt.addIsolated(protected)
	state := f.boot()
	if got := state.current().State; got.ManagedState != proto.ManagedIncompatible || got.Effective.Workspace != f.workspace {
		t.Fatalf("restored saved workspace containing a capability: %+v", got)
	}
	if ack := state.apply(t.Context(), f.publish(cfg, 2, 0)); ack.Result != proto.ConfigRejected || len(ack.Errors) != 1 || ack.Errors[0].Code != config.CodeIsolatedPath {
		t.Fatalf("republished workspace containing a capability: %+v", ack)
	}
	files := testFileExecutor(t, executor.Config{Workspace: f.workspace})
	pinned, err := files.Prepare(executor.Config{Workspace: f.other, AllowedRoots: []string{f.workspace}}, false)
	testutil.NoError(t, err)
	defer pinned.Discard()
	h := &host{files: files, opts: f.opts, isolated: f.rt.isolatedPaths()}
	var verr config.ValidationError
	if err := (preparedHost{host: h, files: pinned}).Reserve(); !errors.As(err, &verr) || verr[0].Code != config.CodeIsolatedPath || verr[0].Field != "workspace" {
		t.Fatalf("reserved pinned workspace containing a capability: %v", err)
	}
}

func TestHostRejectsEscapedCapabilityPathsBeforeRegistration(t *testing.T) {
	f := newManagedFixture(t)
	cfg := &config.AgentConfig{
		DeviceID: f.opts.deviceID, TokenEnv: f.opts.tokenEnv, HubWSURL: "wss://hub.example.test/agent/connect",
		ManagedConfig: f.opts.startup, Path: filepath.Join(f.dir, "agent.json"),
	}
	dir := filepath.Join(f.other, strings.Repeat(strings.Repeat("&", 250)+"/", 3))
	testutil.NoError(t, os.MkdirAll(dir, 0700))
	arg := "check"
	for i := range limits.MaxCapabilitiesPerDevice {
		capability := config.CapabilityConfig{
			Name: fmt.Sprintf("helper_%02d", i), Summary: "Run helper", Executable: "/bin/echo",
			Argv: []config.CapabilityArgSpec{{Lit: &arg}},
		}
		for j := range limits.MaxCapabilityProtectedPaths {
			path := filepath.Join(dir, fmt.Sprintf("file-%02d-%02d", i, j))
			testutil.NoError(t, os.WriteFile(path, []byte("data"), 0600))
			capability.ProtectedPaths = append(capability.ProtectedPaths, path)
		}
		cfg.Capabilities = append(cfg.Capabilities, capability)
	}
	testutil.NoError(t, cfg.Validate())
	_, err := newAgentHostWithRunLock(cfg, f.opts.statePath, filepath.Join(f.dir, "lock"), nil, f.opts.log)
	if !errors.Is(err, proto.ErrFrameTooLarge) {
		t.Fatalf("startup accepted an oversized isolated path report: %v", err)
	}
}

func TestManagedHostRejectsOversizedResolvedRootsBeforeSaving(t *testing.T) {
	f := newManagedFixture(t)
	f.opts.startup.Terminal.LoginEnv = new(false)
	h := &host{opts: f.opts}
	closeHost, err := startHost(t.Context(), h, f.opts.startup, false, f.opts.log)
	testutil.NoError(t, err)
	defer closeHost()
	s := newManagedState(f.opts, loadManaged(f.opts, nil), h)
	h.report = proto.Register{Facts: s.facts(), Config: s.current()}
	// Leave space for the short configured root aliases but not their targets.
	long := strings.Repeat(strings.Repeat("&", 240)+"/", 16)
	for i := range 83 {
		h.report.IsolatedPaths = append(h.report.IsolatedPaths, fmt.Sprintf("/control/%s%d", long, i))
	}
	testutil.NoError(t, h.report.CheckReportBudget())
	cfg := f.opts.startup.Clone()
	for i := range 3 {
		target := filepath.Join(f.other, long, fmt.Sprintf("root-%d", i))
		testutil.NoError(t, os.MkdirAll(target, 0700))
		alias := filepath.Join(f.dir, fmt.Sprintf("alias-%d", i))
		testutil.NoError(t, os.Symlink(target, alias))
		cfg.Files.AllowedRoots = append(cfg.Files.AllowedRoots, alias)
	}
	ack := s.apply(t.Context(), f.publish(cfg, 1, 0))
	if ack.Result != proto.ConfigRejected || len(ack.Errors) != 1 || !strings.Contains(ack.Errors[0].Message, proto.ErrFrameTooLarge.Error()) {
		t.Fatalf("oversized roots accepted or rejected for the wrong reason: %+v", ack)
	}
	if f.store.raw != nil || len(h.reportedRoots()) != 0 {
		t.Fatal("oversized replacement was persisted or installed")
	}
}
