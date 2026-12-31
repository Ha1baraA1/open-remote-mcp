package hub

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/coder/websocket"
)

func hasCode(err error, code string) bool {
	var validation config.ValidationError
	if !errors.As(err, &validation) {
		return false
	}
	for _, field := range validation {
		if field.Code == code {
			return true
		}
	}
	return false
}

type configFixture struct {
	cp      *hubFixture
	db      *store.Store
	server  string
	actor   store.Actor
	token   string
	managed *tunneltest.Managed
	ctx     context.Context
	stop    func()
	start   func()
}

func newConfigFixture(t *testing.T, mutate func(*tunneltest.Managed)) *configFixture {
	t.Helper()
	cp := testControlPlane(t, "pc")
	f := &configFixture{
		cp: cp, db: cp.db, server: cp.serve().URL, actor: cp.actor, token: cp.tokens["pc"],
		managed: tunneltest.NewManaged("/home/pc"), ctx: t.Context(),
	}
	if mutate != nil {
		mutate(f.managed)
	}
	f.start = func() {
		hooks := testUpdateHooks("pc")
		hooks.Config = &agent.AgentConfigHooks{Current: f.managed.Current, Apply: f.managed.Apply}
		currentRuntime := hooks.Runtime.Current
		hooks.Runtime.Current = func() (proto.RuntimeBoot, []string) {
			boot, _ := currentRuntime()
			return boot, f.managed.IsolatedPaths()
		}
		facts := testRegistration("pc").Facts
		facts.Workspace = f.managed.Config().Workspace
		executor := testExecutor(func(context.Context, string, json.RawMessage) device.Result { return device.Result{Value: "ok"} })
		f.stop = startTestAgent(t, f.ctx, f.server, "pc", f.token, facts, executor, jobTestLogger(), hooks)
	}
	f.start()
	f.awaitReport(t, func(s ConfigSnapshot) bool { return s.Online && s.Capabilities != nil })
	return f
}

func (f *configFixture) snapshot(t *testing.T) ConfigSnapshot {
	t.Helper()
	snap, err := f.cp.config.ConfigSnapshotOwned(f.ctx, "pc", f.actor.UserID)
	testutil.NoError(t, err)
	return snap
}

func (f *configFixture) awaitReport(t *testing.T, ready func(ConfigSnapshot) bool) ConfigSnapshot {
	t.Helper()
	var snap ConfigSnapshot
	await(t, func() bool {
		var err error
		snap, err = f.cp.config.ConfigSnapshotOwned(f.ctx, "pc", f.actor.UserID)
		return err == nil && ready(snap)
	})
	return snap
}

func (f *configFixture) publishRequest(t *testing.T, expected int64, content config.ManagedConfig) PublishRequest {
	t.Helper()
	snap := f.snapshot(t)
	return PublishRequest{
		DeviceID: "pc", ExpectedGeneration: snap.Generation, Actor: f.actor, ExpectedDesired: expected, ExpectedRevision: snap.StateRevision,
		Content: content, ConfirmEscalation: true,
	}
}

func (f *configFixture) publish(t *testing.T, expected int64, content config.ManagedConfig) PublishOutcome {
	t.Helper()
	outcome, err := f.cp.config.Publish(f.ctx, f.publishRequest(t, expected, content))
	testutil.Requiref(t, err == nil, "publish version after %d: %v", expected, err)
	return outcome
}

type configPublicationResult struct {
	outcome PublishOutcome
	err     error
}

func publishConfigAsync(ctx context.Context, cp *hubFixture, req PublishRequest) <-chan configPublicationResult {
	done := make(chan configPublicationResult, 1)
	go func() {
		outcome, err := cp.config.Publish(ctx, req)
		done <- configPublicationResult{outcome: outcome, err: err}
	}()
	return done
}

func waitConfigPublication(t *testing.T, done <-chan configPublicationResult) configPublicationResult {
	t.Helper()
	return testutil.Receive(t, done, 5*time.Second, "configuration publication did not return")
}

func TestPublishConfigDeliversPersistsAndRollsBack(t *testing.T) {
	f := newConfigFixture(t, nil)
	baseline := f.snapshot(t)
	if baseline.Status != ConfigStatusUnmanaged || baseline.Reported == nil || baseline.Reported.Workspace != "/home/pc" ||
		baseline.ManagedState != proto.ManagedAbsent {
		t.Fatalf("baseline snapshot: %+v", baseline)
	}
	a := config.ManagedConfig{
		Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{".env"}},
		Terminal: config.TerminalConfig{Env: map[string]string{"TOKEN": "fixture-secret"}},
	}
	first := f.publish(t, 0, a)
	snap := f.snapshot(t)
	if first.Version != 1 || first.Result != proto.ConfigOK || first.Status != ConfigStatusApplied ||
		f.managed.Version() != 1 || snap.DesiredVersion != 1 || snap.AppliedVersion != 1 || snap.ReportedVersion != 1 ||
		first.StateRevision != snap.StateRevision || first.StateRevision <= baseline.StateRevision {
		t.Fatalf("first publication: %+v, snapshot: %+v", first, snap)
	}
	if env := snap.Reported.Terminal.Env["TOKEN"]; env.Hash == "" || env.Ref != "" {
		t.Fatalf("stored report did not hash the secret: %+v", env)
	}
	if _, err := f.cp.config.Publish(f.ctx, f.publishRequest(t, 0, a)); !errors.Is(err, store.ErrConfigStale) {
		t.Fatalf("stale editor was accepted: %v", err)
	}
	b := config.ManagedConfig{Workspace: "/work/pc", Files: config.FilesConfig{DenyNames: []string{".git"}}}
	second := f.publish(t, 1, b)
	testutil.Requiref(t, second.Version == 2 && second.Status == ConfigStatusApplied, "second publication: %+v", second)
	row, err := f.db.DeviceOwned(f.ctx, "pc", f.actor.UserID)
	if err != nil || row.Workspace != b.Workspace || f.snapshot(t).AppliedVersion != second.Version {
		t.Fatalf("acknowledged config and host paths did not advance together: %+v, %v", row, err)
	}
	rolled, err := f.cp.config.Rollback(f.ctx, RollbackRequest{
		DeviceID: "pc", ExpectedGeneration: snap.Generation, Actor: f.actor, ExpectedDesired: 2, ExpectedRevision: second.StateRevision,
		SourceVersion: 1, ConfirmEscalation: true,
	})
	if err != nil || rolled.Version != 3 || rolled.Status != ConfigStatusApplied || f.managed.Version() != 3 {
		t.Fatalf("rollback: %+v, %v", rolled, err)
	}
	testutil.Require(t, f.managed.Config().Hash() == a.Normalize().Hash(), "rollback did not reproduce the old content")
	history, err := f.cp.config.ConfigHistoryOwned(f.ctx, "pc", f.actor.UserID)
	if err != nil || len(history.Versions) != 3 || history.Versions[0].Source != store.ConfigSourceRollback || history.Versions[0].SourceVersion != 1 {
		t.Fatalf("history: %+v, %v", history.Versions, err)
	}
}

func TestPublishConfigChecksAgentCapabilitiesAndRestrictions(t *testing.T) {
	f := newConfigFixture(t, func(m *tunneltest.Managed) {
		m.Fields = config.ManagedFields()[:len(config.ManagedFields())-1]
		m.SetLocal(&config.LocalRestrictions{RootBoundaries: []string{"/home/pc"}, Shells: []string{"/bin/bash"}})
		m.SetIsolated("/home/pc/.config/agent.json")
	})
	for _, tc := range []struct {
		name    string
		content config.ManagedConfig
		check   func(error) bool
	}{
		{"field the Agent lacks",
			config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Env: map[string]string{"A": "1"}}},
			func(err error) bool {
				var unsupported *UnsupportedFieldsError
				return errors.As(err, &unsupported) && len(unsupported.Fields) == 1 && unsupported.Fields[0] == "terminal.env"
			}},
		{"outside root boundaries",
			config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{AllowedRoots: []string{"/home/pc", "/srv"}}},
			func(err error) bool { return hasCode(err, config.CodeOutsideBoundary) }},
		{"shell the Agent never listed",
			config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Shell: "/bin/zsh"}},
			func(err error) bool { return hasCode(err, config.CodeShellMissing) }},
		{"shell the Agent cannot run",
			config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Shell: "/usr/bin/fish"}},
			func(err error) bool { return hasCode(err, config.CodeShellMissing) }},
		{"control path inside the roots", config.ManagedConfig{Workspace: "/home/pc"},
			func(err error) bool { return hasCode(err, config.CodeIsolatedPath) }},
		{"another platform's paths", config.ManagedConfig{Workspace: "C:\\Users\\pc"},
			func(err error) bool { return hasCode(err, config.CodePlatform) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.cp.config.Publish(f.ctx, f.publishRequest(t, 0, tc.content))
			testutil.Requiref(t, tc.check(err), "publication validation: %v", err)
		})
	}
	history, err := f.cp.config.ConfigHistoryOwned(f.ctx, "pc", f.actor.UserID)
	if err != nil || len(history.Versions) != 0 || f.managed.Version() != 0 || f.snapshot(t).DesiredVersion != 0 {
		t.Fatalf("refused publications affected versions: %+v, %v", history.Versions, err)
	}
}

func TestPublishConfigEscalationIsJudgedByTheHub(t *testing.T) {
	f := newConfigFixture(t, nil)
	widened := config.ManagedConfig{
		Workspace: "/home/pc", Files: config.FilesConfig{AllowedRoots: []string{"/home/pc", "/etc"}},
		Terminal: config.TerminalConfig{Shell: "/bin/bash"},
	}
	req := f.publishRequest(t, 0, widened)
	req.ConfirmEscalation = false
	outcome, err := f.cp.config.Publish(f.ctx, req)
	if !errors.Is(err, ErrConfigEscalation) || len(outcome.Plan.Escalations) != 2 {
		t.Fatalf("escalations %+v, error %v", outcome.Plan.Escalations, err)
	}
	testutil.Require(t, f.snapshot(t).DesiredVersion == 0 && f.managed.Version() == 0, "unconfirmed escalation reached the Agent")
	req.Content = config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{".env"}}}
	if outcome, err := f.cp.config.Publish(f.ctx, req); err != nil || outcome.Status != ConfigStatusApplied || len(outcome.Plan.Escalations) != 0 {
		t.Fatalf("narrowing change requires no escalation confirmation: %+v, %v", outcome, err)
	}
}

func TestPublishConfigOutcomesWhenAgentRefuses(t *testing.T) {
	t.Run("rejected on the baseline", func(t *testing.T) {
		f := newConfigFixture(t, func(m *tunneltest.Managed) { m.Result = proto.ConfigRejected })
		outcome := f.publish(t, 0, config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{"a"}}})
		snap := f.snapshot(t)
		if outcome.Version != 1 || outcome.Status != ConfigStatusRejected || snap.AppliedVersion != 0 ||
			snap.Attempt == nil || snap.Attempt.Error == nil || snap.Attempt.Error.Result != proto.ConfigRejected || f.managed.Version() != 0 {
			t.Fatalf("rejection outcome: %+v, snapshot: %+v", outcome, snap)
		}
	})
	t.Run("conflict reports a diverged version", func(t *testing.T) {
		f := newConfigFixture(t, nil)
		f.managed.SetState(proto.ManagedOK, 9, config.ManagedConfig{Workspace: "/home/pc"})
		outcome := f.publish(t, 0, config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{"b"}}})
		snap := f.snapshot(t)
		if outcome.Result != proto.ConfigConflict || snap.Status != ConfigStatusDiverged || snap.ReportedVersion != 9 ||
			snap.Attempt == nil || snap.Attempt.State != "conflict" || snap.AppliedVersion != 0 {
			t.Fatalf("conflict outcome: %+v, snapshot: %+v", outcome, snap)
		}
	})
}

func TestPublishConfigRejectsOverlapBeforeCreatingVersion(t *testing.T) {
	f := newConfigFixture(t, func(m *tunneltest.Managed) {
		m.Started, m.Release = make(chan struct{}, 1), make(chan struct{})
	})
	release := sync.OnceFunc(func() { close(f.managed.Release) })
	defer release()
	first := publishConfigAsync(f.ctx, f.cp, f.publishRequest(t, 0, config.ManagedConfig{Workspace: "/home/pc"}))
	testutil.Receive(t, f.managed.Started, 5*time.Second, "first publication did not reach the Agent")
	second := config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{"private"}}}
	_, err := f.cp.config.Publish(f.ctx, f.publishRequest(t, 1, second))
	testutil.Requiref(t, errors.Is(err, proto.ErrConfigBusy) || errors.Is(err, ErrExchangeBusy), "overlapping publication returned %v", err)
	if snap := f.snapshot(t); snap.DesiredVersion != 1 || snap.Status != ConfigStatusPublishing {
		t.Fatalf("overlap changed desired state: %+v", snap)
	}
	release()
	if result := waitConfigPublication(t, first); result.err != nil || result.outcome.Status != ConfigStatusApplied {
		t.Fatalf("first publication: %+v", result)
	}
	if outcome := f.publish(t, 1, second); outcome.Version != 2 || outcome.Status != ConfigStatusApplied {
		t.Fatalf("next publication: %+v", outcome)
	}
}

func TestConfigAcknowledgementDoesNotBlockToolResults(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var log syncBuffer
	cp := testControlPlaneWithOptions(t, Options{
		Logger:    slog.New(slog.NewTextHandler(&log, nil)),
		Redaction: config.RedactionConfig{ExtraPatterns: []string{"fixture-credential"}},
	}, "pc")
	db, actor := cp.db, cp.actor
	conn := cp.connect(t, "pc")
	before, err := cp.config.ConfigSnapshotOwned(ctx, "pc", actor.UserID)
	testutil.NoError(t, err)
	publication := publishConfigAsync(ctx, cp, PublishRequest{
		DeviceID: "pc", ExpectedGeneration: before.Generation, Actor: actor, ExpectedRevision: before.StateRevision,
		Content: config.ManagedConfig{Workspace: "/home/pc"}, ConfirmEscalation: true,
	})
	set, _ := readTestFrame(t, conn)
	if set.Type != proto.KindConfigSet {
		t.Fatalf("publication frame %q", set.Type)
	}
	info := cp.identity
	resolved := device.NewResolver(cp.catalog).Resolve(ctx, info, "pc", device.ResolveOptions{})
	testutil.Requiref(t, resolved.Failure == nil, "resolve device: %+v", resolved)
	result := make(chan device.Result, 1)
	go func() {
		result <- cp.catalog.Call(device.WithCallInfo(ctx, info), resolved.Target, "run_command", json.RawMessage("{}")).Result
	}()
	call, _ := readTestFrame(t, conn)
	if call.Type != proto.KindToolCall {
		t.Fatalf("expected a tool call, got %q", call.Type)
	}

	release, err := cp.config.gates.Lock(ctx, "pc")
	testutil.NoError(t, err)
	unlock := sync.OnceFunc(release)
	defer unlock()
	ack := proto.ConfigAck{Result: proto.ConfigRejected, State: testConfigReport("pc").State, Message: "unable to use fixture-credential"}
	writeTestFrame(t, conn, proto.KindConfigAck, set.ID, ack)
	writeTestFrame(t, conn, proto.KindToolResult, call.ID, proto.ToolResult{Result: device.Result{Value: "ok"}})
	reply := receiveBefore(t, ctx, result, "tool result was blocked behind config acknowledgement persistence")
	testutil.Requiref(t, !reply.IsError && jsonValue(t, reply)["result"] == "ok", "tool call: %+v", reply)
	unlock()
	got := waitConfigPublication(t, publication)
	if got.err != nil || got.outcome.Status != ConfigStatusRejected || got.outcome.Message != "unable to use [redacted]" {
		t.Fatalf("publication outcome: %+v", got)
	}
	st, err := db.ConfigState(ctx, "pc")
	if err != nil || st.AttemptError == nil || strings.Contains(st.AttemptError.Message, "fixture-credential") ||
		!strings.Contains(st.AttemptError.Message, "[redacted]") || strings.Contains(log.String(), "fixture-credential") {
		t.Fatalf("configuration failure was not redacted: %+v, %v", st.AttemptError, err)
	}
}

func TestFirstOfflinePublishChecksTheStartupBaseline(t *testing.T) {
	for _, drift := range []bool{false, true} {
		t.Run(map[bool]string{false: "unchanged", true: "local rule added"}[drift], func(t *testing.T) {
			f := newConfigFixture(t, nil)
			f.stop()
			before := f.awaitReport(t, func(s ConfigSnapshot) bool { return !s.Online })
			if !before.CanRead || !before.CanEdit || !before.CanQueue || before.RequiresOnline {
				t.Fatalf("offline snapshot: %+v", before.ConfigAccess)
			}
			next := f.managed.Config()
			next.Search.Engine = config.SearchEngineNative
			queued := f.publish(t, 0, next)
			testutil.Requiref(t, queued.Status == ConfigStatusQueued && len(queued.Plan.Escalations) == 0, "first publication: %+v", queued)
			if drift {
				local := f.managed.Config()
				local.Files.DenyNames = []string{"local-only"}
				f.managed.SetStartup(local)
			}
			f.start()
			after := f.awaitReport(t, func(s ConfigSnapshot) bool {
				return s.Online && (s.Status == ConfigStatusApplied || s.Status == ConfigStatusDiverged)
			})
			wantBase := before.ReportedHash
			if drift {
				wantBase = after.ReportedHash
				if after.Status != ConfigStatusDiverged || !after.RequiresOnline || after.CanQueue ||
					after.AppliedVersion != 0 || len(f.managed.AppliedPublications()) != 0 {
					t.Fatalf("changed startup was not protected: %+v", after)
				}
				req := f.publishRequest(t, queued.Version, next)
				req.ConfirmEscalation = false
				if _, err := f.cp.config.Publish(f.ctx, req); !errors.Is(err, ErrConfigEscalation) {
					t.Fatalf("dropping the new rule did not require confirmation: %v", err)
				}
				next.Files.DenyNames = []string{"local-only"}
				if out := f.publish(t, queued.Version, next); out.Status != ConfigStatusApplied {
					t.Fatalf("fresh publication: %+v", out)
				}
			}
			applied := f.managed.AppliedPublications()
			testutil.Requiref(t, len(applied) == 1 && applied[0].BaseHash == wantBase && f.managed.Config().Equal(next), "unexpected delivery: %+v", applied)
		})
	}
}

func TestPublishConfigWhileOfflineIsQueuedAndDeliveredOnReconnect(t *testing.T) {
	f := newConfigFixture(t, nil)
	f.publish(t, 0, config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{"a"}}})
	f.stop()
	f.awaitReport(t, func(s ConfigSnapshot) bool { return !s.Online })
	queued := f.publish(t, 1, config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{"b"}}})
	testutil.Requiref(t, queued.Version == 2 && queued.Status == ConfigStatusQueued && f.managed.Version() == 1, "offline publication: %+v", queued)
	if snap := f.snapshot(t); snap.Online || snap.Status != ConfigStatusQueued || snap.Reported == nil {
		t.Fatalf("offline snapshot lost its last report: %+v", snap)
	}
	f.start()
	snap := f.awaitReport(t, func(s ConfigSnapshot) bool { return s.Status == ConfigStatusApplied && s.AppliedVersion == 2 })
	testutil.Requiref(t, f.managed.Version() == 2 && snap.ReportedVersion == 2, "queued version was not delivered after reconnect: %+v", snap)
}

func TestPublishConfigLostAcknowledgementIsReconciledAfterReconnect(t *testing.T) {
	f := newConfigFixture(t, func(m *tunneltest.Managed) {
		m.Started, m.Release, m.CommitOnCancel = make(chan struct{}, 1), make(chan struct{}), true
	})
	release := sync.OnceFunc(func() { close(f.managed.Release) })
	defer release()
	done := publishConfigAsync(f.ctx, f.cp, f.publishRequest(t, 0, config.ManagedConfig{
		Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{"a"}},
	}))
	testutil.Receive(t, f.managed.Started, 5*time.Second, "publication did not reach the Agent")
	session := f.cp.registry.session("pc")
	epoch := session.Epoch
	session.route.Close()
	session.CancelWithReason("manager_closed", nil)
	if result := waitConfigPublication(t, done); result.err != nil || result.outcome.Status != ConfigStatusUnconfirmed {
		t.Fatalf("lost acknowledgement: %+v", result)
	}
	release()
	snap := f.awaitReport(t, func(s ConfigSnapshot) bool {
		live := f.cp.registry.Live("pc")
		return live.Online && live.Epoch != epoch && s.Status == ConfigStatusApplied
	})
	if snap.AppliedVersion != 1 || snap.ReportedVersion != 1 || len(f.managed.AppliedPublications()) != 1 {
		t.Fatalf("the reconnecting Agent's report did not resolve the lost acknowledgement: %+v", snap)
	}
}

func TestConfigSnapshotsAndMutationsAreOwnerScoped(t *testing.T) {
	f := newConfigFixture(t, nil)
	other, err := f.db.CreateUser(f.ctx, store.User{Username: "other", DisplayName: "Other"})
	testutil.NoError(t, err)
	actor := createHubTestActor(t, f.db, other)
	if _, err := f.cp.config.ConfigSnapshotOwned(f.ctx, "pc", other.ID); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("another user read a device's configuration: %v", err)
	}
	if _, err := f.cp.config.ConfigHistoryOwned(f.ctx, "pc", other.ID); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("another user read a device's versions: %v", err)
	}
	req := f.publishRequest(t, 0, config.ManagedConfig{Workspace: "/home/pc"})
	req.Actor = actor
	if _, err := f.cp.config.Publish(f.ctx, req); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("another user published to a device: %v", err)
	}
	if _, err := f.cp.config.Adopt(f.ctx, AdoptRequest{
		DeviceID: "pc", ExpectedGeneration: req.ExpectedGeneration, Actor: actor, ExpectedRevision: req.ExpectedRevision,
	}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("another user adopted a device's configuration: %v", err)
	}
	testutil.Require(t, f.managed.Version() == 0, "unauthorized content reached the Agent")
}

func TestAdoptConfigRequiresSecretsAndAlignsVersions(t *testing.T) {
	f := newConfigFixture(t, func(m *tunneltest.Managed) {
		m.SetState(proto.ManagedAbsent, 0, config.ManagedConfig{
			Workspace: "/home/pc", Terminal: config.TerminalConfig{Env: map[string]string{"TOKEN": "fixture-secret", "HOME_REF": "${env:HOME}"}},
		})
	})
	snap := f.snapshot(t)
	req := AdoptRequest{DeviceID: "pc", ExpectedGeneration: snap.Generation, Actor: f.actor, ExpectedRevision: snap.StateRevision, ConfirmEscalation: true}
	var needed *SecretsRequiredError
	if _, err := f.cp.config.Adopt(f.ctx, req); !errors.As(err, &needed) || len(needed.Names) != 1 || needed.Names[0] != "TOKEN" {
		t.Fatalf("adopting without the hashed value: %v", err)
	}
	req.Secrets = map[string]string{"TOKEN": "fixture-secret"}
	req.ConfirmEscalation = false
	if _, err := f.cp.config.Adopt(f.ctx, req); !errors.Is(err, ErrConfigEscalation) {
		t.Fatalf("adopting a submitted secret requires confirmation: %v", err)
	}
	req.ConfirmEscalation = true
	outcome, err := f.cp.config.Adopt(f.ctx, req)
	if err != nil || outcome.Version != 1 || outcome.Status != ConfigStatusApplied || f.managed.Version() != 1 {
		t.Fatalf("adoption: %+v, %v", outcome, err)
	}
	history, err := f.cp.config.ConfigHistoryOwned(f.ctx, "pc", f.actor.UserID)
	if err != nil || len(history.Versions) != 1 || history.Versions[0].Source != store.ConfigSourceAdopted {
		t.Fatalf("adopted history: %+v, %v", history.Versions, err)
	}
}

func TestAgentRegistrationRequiresValidConfigReport(t *testing.T) {
	cp := testControlPlane(t, "pc")
	server := cp.serve()
	cp.connect(t, "pc")
	live := cp.registry.Live("pc")
	testutil.Require(t, live.Online, "valid registration did not come online")
	for _, tc := range []struct {
		name   string
		change func(*proto.AgentConfigReport)
	}{
		{"empty report", func(r *proto.AgentConfigReport) { *r = proto.AgentConfigReport{} }},
		{"unknown managed state", func(r *proto.AgentConfigReport) { r.State.ManagedState = "weird" }},
		{"managed without a version", func(r *proto.AgentConfigReport) { r.State.ManagedState = proto.ManagedOK }},
		{"unconfirmed persistence without a managed version", func(r *proto.AgentConfigReport) { r.PersistenceUnconfirmed = true }},
		{"invalid hash", func(r *proto.AgentConfigReport) { r.State.ContentHash = "xyz" }},
		{"relative effective workspace", func(r *proto.AgentConfigReport) { r.State.Effective.Workspace = "relative" }},
		{"report for a different platform", func(r *proto.AgentConfigReport) {
			*r = tunneltest.NewManaged("C:\\Users\\pc").Current()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn := dialTestAgent(t, server.URL, "pc", cp.tokens["pc"])
			reg := testRegistration("pc")
			tc.change(&reg.Config)
			payload, err := json.Marshal(reg)
			testutil.NoError(t, err)
			raw, err := json.Marshal(proto.Envelope{Type: proto.KindRegister, Payload: payload})
			testutil.NoError(t, err)
			testutil.NoError(t, conn.Write(ctx, websocket.MessageText, raw))
			if _, _, err := conn.Read(ctx); err == nil || ctx.Err() != nil {
				t.Fatalf("invalid report was not promptly rejected: %v with context %v", err, ctx.Err())
			}
			current := cp.registry.Live("pc")
			testutil.Require(t, current.Online && current.Epoch == live.Epoch, "invalid registration replaced the current connection")
		})
	}
}

func TestAgentRunRequiresConfigHooks(t *testing.T) {
	managed := tunneltest.NewManaged("/home/pc")
	for _, tc := range []struct {
		name  string
		hooks *AgentConfigHooks
	}{
		{"missing hooks", nil},
		{"missing current", &AgentConfigHooks{Apply: managed.Apply}},
		{"missing apply", &AgentConfigHooks{Current: managed.Current}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hooks := testUpdateHooks("pc")
			hooks.Config = tc.hooks
			executor := testExecutor(func(context.Context, string, json.RawMessage) device.Result { return device.Result{} })
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := agent.Run(ctx, "ws://127.0.0.1:1"+proto.ConnectPath, "pc", "token", testRegistration("pc").Facts, executor, nil, hooks)
			testutil.Requiref(t, err != nil && err.Error() == "invalid agent configuration hooks", "Run accepted missing configuration hooks: %v", err)
		})
	}
}
