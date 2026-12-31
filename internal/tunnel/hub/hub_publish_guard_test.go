package hub

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestPlanConfigAtVersionChecksBeforeAndAfterResolution(t *testing.T) {
	f := newConfigFixture(t, nil)
	snap := f.snapshot(t)
	ref := store.DeviceRef{ID: "pc", Generation: snap.Generation}
	content := config.ManagedConfig{Workspace: "/home/pc"}.Normalize()
	called := false
	resolve := func(func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
		called = true
		return content, nil, nil
	}
	for _, expected := range [][2]int64{{snap.DesiredVersion + 1, snap.StateRevision}, {snap.DesiredVersion, snap.StateRevision - 1}} {
		_, err := f.cp.config.PlanConfigAtVersion(f.ctx, ref, f.actor.UserID, expected[0], expected[1], resolve)
		if !errors.Is(err, store.ErrConfigStale) || called {
			t.Fatalf("stale preview ran its resolver: expected=%v called=%t err=%v", expected, called, err)
		}
	}

	_, err := f.cp.config.PlanConfigAtVersion(f.ctx, ref, f.actor.UserID, snap.DesiredVersion, snap.StateRevision,
		func(func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
			called = true
			// A different Hub can commit after the first snapshot.
			_, err := f.db.PublishConfigVersion(f.ctx, ref, snap.DesiredVersion, snap.StateRevision, store.NewConfigVersion{
				Schema: config.ManagedSchema, Content: content, Source: store.ConfigSourcePublished,
			}, f.actor)
			return content, nil, err
		})
	testutil.Requiref(t, called && errors.Is(err, store.ErrConfigStale), "preview accepted a version changed by another Hub: called=%t err=%v", called, err)
	if current := f.snapshot(t); current.DesiredVersion != 1 || current.Status != ConfigStatusQueued {
		t.Fatalf("concurrent publication did not remain intact: %+v", current)
	}
}

func TestRollbackUsesStoredContentAndSecretOrigins(t *testing.T) {
	f := newConfigFixture(t, nil)
	source := config.ManagedConfig{
		Workspace: "/home/pc",
		Terminal: config.TerminalConfig{Env: map[string]string{
			"TOKEN": "original-fixture-secret", "HOME_REF": "${env:HOME}",
		}},
	}.Normalize()
	if outcome := f.publish(t, 0, source); outcome.Version != 1 || outcome.Status != ConfigStatusApplied {
		t.Fatalf("first publication: %+v", outcome)
	}
	keep := f.publishRequest(t, 1, source)
	keep.EnvOrigins = map[string]int64{"TOKEN": 1}
	kept, err := f.cp.config.Publish(f.ctx, keep)
	testutil.Requiref(t, err == nil && kept.Version == 2 && kept.Status == ConfigStatusApplied, "publication preserving origin: %+v (%v)", kept, err)
	changed := source.Clone()
	changed.Terminal.Env["TOKEN"] = "replacement-fixture-secret"
	latest := f.publish(t, 2, changed)
	testutil.Requiref(t, latest.Version == 3 && latest.Status == ConfigStatusApplied, "new secret: %+v", latest)

	req := RollbackRequest{DeviceID: "pc", ExpectedGeneration: keep.ExpectedGeneration, Actor: f.actor, ExpectedDesired: 3, ExpectedRevision: latest.StateRevision, ConfirmEscalation: true}
	for _, invalid := range []int64{0, -1, 99} {
		req.SourceVersion = invalid
		if _, err := f.cp.config.Rollback(f.ctx, req); !errors.Is(err, store.ErrInvalid) && !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("rollback accepted source version %d: %v", invalid, err)
		}
		if snap := f.snapshot(t); snap.DesiredVersion != 3 || snap.AppliedVersion != 3 {
			t.Fatalf("invalid rollback changed device state: %+v", snap)
		}
	}

	req.SourceVersion = 2
	rolled, err := f.cp.config.Rollback(f.ctx, req)
	testutil.Requiref(t, err == nil && rolled.Version == 4 && rolled.Status == ConfigStatusApplied, "rollback: %+v (%v)", rolled, err)
	stored, err := f.cp.config.ConfigVersionOwned(f.ctx, "pc", f.actor.UserID, rolled.Version)
	testutil.NoError(t, err)
	if stored.Content.Hash() != source.Hash() || f.managed.Config().Hash() != source.Hash() ||
		stored.Source != store.ConfigSourceRollback || stored.SourceVersion != 2 ||
		!maps.Equal(stored.EnvOrigins, map[string]int64{"TOKEN": 1}) {
		t.Fatalf("rollback did not preserve the stored source and provenance: version=%d source=%s origin=%v", stored.Version, stored.Source, stored.EnvOrigins)
	}
}

func TestPublishConfigRejectsRevisionChangedByIndependentRuntimeWrite(t *testing.T) {
	f := newConfigFixture(t, nil)
	content := config.ManagedConfig{Workspace: "/home/pc"}
	req := f.publishRequest(t, 0, content)
	req.Resolve = func(func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
		// Another process does not share this Hub's device gate.
		return content, nil, f.db.RecordRuntime(f.ctx, "pc", []string{"/new/control"})
	}
	_, err := f.cp.config.Publish(f.ctx, req)
	snap := f.snapshot(t)
	if !errors.Is(err, store.ErrConfigStale) || snap.StateRevision <= req.ExpectedRevision ||
		snap.DesiredVersion != 0 || !slices.Equal(snap.IsolatedPaths, []string{"/new/control"}) {
		t.Fatalf("publication accepted a changed revision: %+v, %v", snap, err)
	}
	history, err := f.cp.config.ConfigHistoryOwned(f.ctx, "pc", f.actor.UserID)
	if err != nil || len(history.Versions) != 0 || len(f.managed.AppliedPublications()) != 0 {
		t.Fatalf("stale publication created a version: %v, %v", history.Versions, err)
	}
}

func TestPublishConfigRechecksActorRevokedDuringResolution(t *testing.T) {
	f := newConfigFixture(t, nil)
	content := config.ManagedConfig{Workspace: "/home/pc"}
	req := f.publishRequest(t, 0, content)
	resolved := false
	req.Resolve = func(func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
		resolved = true
		return content, nil, f.db.RevokeConsoleSession(f.ctx, f.actor.SessionHash)
	}
	_, err := f.cp.config.Publish(f.ctx, req)
	testutil.Requiref(t, resolved && errors.Is(err, store.ErrInvalid), "publish did not fence the revoked Actor: resolved=%t err=%v", resolved, err)
	if snap := f.snapshot(t); snap.DesiredVersion != 0 || len(f.managed.AppliedPublications()) != 0 {
		t.Fatalf("revoked Actor changed configuration: %+v", snap)
	}
}

func TestAgentAheadAfterOfflinePublicationCanRepublish(t *testing.T) {
	f := newConfigFixture(t, nil)
	f.stop()
	f.awaitReport(t, func(s ConfigSnapshot) bool { return !s.Online })
	queuedContent := config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{"queued"}}}
	queued := f.publish(t, 0, queuedContent)
	testutil.Requiref(t, queued.Version == 1 && queued.Status == ConfigStatusQueued, "offline publication: %+v", queued)
	const agentVersion = 100
	aheadContent := config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{"agent"}}}
	f.managed.SetState(proto.ManagedOK, agentVersion, aheadContent)
	f.start()
	snap := f.awaitReport(t, func(s ConfigSnapshot) bool {
		return s.Online && s.ReportedVersion == agentVersion && s.Status == ConfigStatusDiverged
	})
	if snap.DesiredVersion != queued.Version || snap.Attempt != nil || f.managed.Version() != agentVersion {
		t.Fatalf("older queued version was sent to an ahead Agent: %+v", snap)
	}
	republished := f.publish(t, queued.Version, queuedContent)
	if republished.Version <= agentVersion || republished.Status != ConfigStatusApplied || f.managed.Version() != republished.Version {
		t.Fatalf("publication did not advance beyond the Agent: %+v", republished)
	}
	applied := f.managed.AppliedPublications()
	if len(applied) != 1 || applied[0].ConfigVersion != republished.Version || applied[0].BaseVersion != agentVersion {
		t.Fatalf("unexpected publications after reconnection: %+v", applied)
	}
}
