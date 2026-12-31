package tunneltest_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

func publication(base, version int64, baseHash string, cfg config.ManagedConfig) proto.ConfigPublish {
	cfg = cfg.Normalize()
	return proto.ConfigPublish{
		BaseVersion: base, BaseHash: baseHash, ConfigVersion: version, ConfigSchema: config.ManagedSchema, ContentHash: cfg.Hash(), Content: cfg,
	}
}

func TestManagedConfigReportAndAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name            string
		workspace, root string
		shell           string
	}{
		{"POSIX", "/home/test", "/srv/files", "/bin/bash"},
		{"Windows", `C:\Users\test`, `D:\Files`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := tunneltest.NewManaged(tc.workspace)
			m.SetLocal(&config.LocalRestrictions{RootBoundaries: []string{tc.workspace}})
			m.SetIsolated(tc.root)
			report := m.Current()
			if !report.Valid() || !slices.Equal(report.LocalRestrictions.RootBoundaries, []string{tc.workspace}) ||
				!slices.Equal(m.IsolatedPaths(), []string{tc.root}) {
				t.Fatalf("unexpected startup report: %+v", report)
			}

			p := publication(0, 3, report.State.ContentHash, config.ManagedConfig{Workspace: tc.workspace, Files: config.FilesConfig{AllowedRoots: []string{tc.root}}})
			ack := m.Apply(t.Context(), p)
			if _, err := proto.Encode(proto.KindConfigAck, "request", ack); err != nil {
				t.Fatalf("encode applied acknowledgement: %v", err)
			}
			if ack.Result != proto.ConfigOK || ack.State.ConfigVersion != p.ConfigVersion || ack.State.ContentHash != p.ContentHash ||
				ack.AppliedPaths.Workspace != tc.workspace || ack.AppliedPaths.Shell != tc.shell ||
				!slices.Equal(ack.AppliedPaths.AllowedRoots, []string{tc.root}) || ack.State.StartupConfig != nil {
				t.Fatalf("unexpected applied acknowledgement: %+v", ack)
			}

			ack = m.Apply(t.Context(), p)
			if !ack.Valid() || ack.Result != proto.ConfigConflict || ack.State.ConfigVersion != p.ConfigVersion ||
				ack.AppliedPaths != nil || len(m.AppliedPublications()) != 1 {
				t.Fatalf("stale publication changed the applied state: %+v", ack)
			}
		})
	}
}

func TestManagedReportsRedactedStartupDrift(t *testing.T) {
	startup := config.ManagedConfig{
		Workspace: "/home/startup",
		Terminal:  config.TerminalConfig{Env: map[string]string{"SETTING": "startup-value"}},
	}
	m := tunneltest.NewManaged(startup.Workspace)
	m.SetStartup(startup)
	m.SetState(proto.ManagedOK, 3, config.ManagedConfig{Workspace: "/home/managed"})
	testutil.Require(t, m.Current().State.StartupConfig == nil, "reported drift with the original startup configuration")
	startup.Terminal.Env["SETTING"] = "changed-value"
	m.SetStartup(startup)
	p := publication(3, 4, m.Current().State.ContentHash, config.ManagedConfig{Workspace: "/home/next"})
	ack := m.Apply(t.Context(), p)
	if !ack.Valid() || ack.State.StartupConfig == nil || !ack.State.StartupConfig.Equal(startup.Report()) ||
		!ack.State.Effective.Equal(p.Content.Report()) {
		t.Fatalf("unexpected startup snapshot after publication: %+v", ack.State)
	}
	frame, err := proto.Encode(proto.KindConfigAck, "request", ack)
	testutil.Requiref(t, err == nil && !strings.Contains(string(frame), "changed-value"), "startup snapshot is not redacted: %s (%v)", frame, err)
}

func TestManagedCancellationAtPersistenceBoundary(t *testing.T) {
	for _, tc := range []struct {
		name    string
		commit  bool
		result  string
		version int64
	}{
		{"before", false, proto.ConfigUnavailable, 0},
		{"after", true, proto.ConfigOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := tunneltest.NewManaged("/home/test")
			m.Started = make(chan struct{}, 1)
			release := make(chan struct{})
			m.Release = release
			m.CommitOnCancel = tc.commit
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan proto.ConfigAck, 1)
			p := publication(0, 1, m.Current().State.ContentHash, config.ManagedConfig{Workspace: "/home/next"})
			go func() { done <- m.Apply(ctx, p) }()
			select {
			case <-m.Started:
			case <-time.After(5 * time.Second):
				close(release)
				t.Fatal("publication did not reach the persistence boundary")
			}
			cancel()
			close(release)
			select {
			case ack := <-done:
				if !ack.Valid() || ack.Result != tc.result || ack.State.ConfigVersion != tc.version || m.Version() != tc.version {
					t.Fatalf("unexpected acknowledgement after cancellation: %+v", ack)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("publication did not finish")
			}
		})
	}
}
