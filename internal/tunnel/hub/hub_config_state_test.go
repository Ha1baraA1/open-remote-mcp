package hub

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

func TestReportDerivedPublicationHoldsDeviceGate(t *testing.T) {
	f := newConfigFixture(t, nil)
	f.stop()
	before := f.awaitReport(t, func(s ConfigSnapshot) bool { return !s.Online })
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	resolved, continuePublication := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(continuePublication) })
	defer release()

	content, missing := before.Reported.Managed(nil)
	testutil.Requiref(t, len(missing) == 0, "unexpected missing values: %v", missing)
	req := f.publishRequest(t, 0, content)
	req.Resolve = func(func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
		close(resolved)
		select {
		case <-continuePublication:
			return content, nil, nil
		case <-ctx.Done():
			return config.ManagedConfig{}, nil, ctx.Err()
		}
	}
	done := publishConfigAsync(ctx, f.cp, req)
	select {
	case <-resolved:
	case result := <-done:
		t.Fatalf("publication did not resolve its content: %v", result.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	reg := testRegistration("pc")
	reg.Facts.Workspace = "/home/new-report"
	reg.Config = tunneltest.NewManaged(reg.Facts.Workspace).Current()
	conn := dialTestAgent(t, f.server, "pc", f.token)
	writeTestFrame(t, conn, proto.KindRegister, "", reg)

	lockCtx, cancelLock := context.WithTimeout(ctx, 50*time.Millisecond)
	unlock, err := f.cp.config.gates.Lock(lockCtx, "pc")
	cancelLock()
	if err == nil {
		unlock()
		t.Fatal("publication released the device gate while resolving content")
	}
	testutil.Requiref(t, errors.Is(err, context.DeadlineExceeded), "waiting for the device gate: %v", err)

	release()
	result := waitConfigPublication(t, done)
	if result.err != nil || result.outcome.Version != 1 || result.outcome.Status != ConfigStatusQueued {
		t.Fatalf("publication based on the earlier report: %+v", result)
	}
	env, _ := readTestFrame(t, conn)
	if env.Type != proto.KindRegisterAck {
		t.Fatalf("reconnect received %q", env.Type)
	}
	version, err := f.cp.config.ConfigVersionOwned(ctx, "pc", f.actor.UserID, 1)
	if err != nil || version.Content.Workspace != "/home/pc" {
		t.Fatalf("stored publication workspace: %q, %v", version.Content.Workspace, err)
	}
	reported := f.awaitReport(t, func(s ConfigSnapshot) bool {
		return s.Online && s.Reported != nil && s.Reported.Workspace == "/home/new-report"
	})
	testutil.Requiref(t, reported.DesiredVersion == version.Version, "later report changed the published version: %+v", reported)
}

func TestDivergedConfigurationConvergesOnlyWhenAgentReportsDesiredHash(t *testing.T) {
	f := newConfigFixture(t, nil)
	f.stop()
	f.awaitReport(t, func(s ConfigSnapshot) bool { return !s.Online })

	desired := config.ManagedConfig{Workspace: "/home/pc", Files: config.FilesConfig{DenyNames: []string{".env"}}}
	outcome := f.publish(t, 0, desired)
	testutil.Requiref(t, outcome.Version == 1 && outcome.Status == ConfigStatusQueued, "queued publication: %+v", outcome)
	for _, tc := range []struct {
		mode    string
		version int64
		content config.ManagedConfig
	}{
		{proto.ManagedReset, 0, config.ManagedConfig{Workspace: "/home/pc"}},
		{proto.ManagedOK, 1, config.ManagedConfig{Workspace: "/home/other"}},
	} {
		f.managed.SetState(tc.mode, tc.version, tc.content)
		f.start()
		snap := f.awaitReport(t, func(s ConfigSnapshot) bool { return s.Online && s.Status == ConfigStatusDiverged })
		testutil.Requiref(t, snap.AppliedVersion == 0 && snap.DesiredVersion == 1 && snap.ManagedState == tc.mode, "unexpected divergent state: %+v", snap)
		f.stop()
		f.awaitReport(t, func(s ConfigSnapshot) bool { return !s.Online })
	}

	f.managed.SetState(proto.ManagedOK, 1, desired)
	f.start()
	snap := f.awaitReport(t, func(s ConfigSnapshot) bool { return s.Online && s.Status == ConfigStatusApplied })
	if snap.AppliedVersion != 1 || snap.DesiredVersion != 1 || snap.ReportedVersion != 1 ||
		snap.ReportedHash != desired.Normalize().Hash() || len(f.managed.AppliedPublications()) != 0 {
		t.Fatalf("registration did not settle the already effective desired configuration: %+v", snap)
	}
}

func TestQueuedConfigurationRejectionPublishesStateChange(t *testing.T) {
	type event struct {
		owner, device, status string
		revision              int64
	}
	notifications := make(chan event, 8)
	outcomes := make(chan string, 8)
	ctx := t.Context()
	cp := newTestControlPlane(t, Options{
		Logger: jobTestLogger(),
		OnConfigEvent: func(owner, device, status string, revision int64) {
			notifications <- event{owner, device, status, revision}
		},
		Metrics: MetricsHooks{OnReconcile: func(kind, outcome string) {
			if kind == "config" {
				outcomes <- outcome
			}
		}},
	}, "pc")
	actor := cp.actor
	waitEvent := func(want event) {
		t.Helper()
		deadline := time.NewTimer(3 * time.Second)
		defer deadline.Stop()
		for {
			select {
			case update := <-notifications:
				if update == want {
					return
				}
			case <-deadline.C:
				t.Fatalf("no event for configuration status %s at revision %d", want.status, want.revision)
			}
		}
	}
	first := cp.connect(t, "pc")
	_ = first.CloseNow()
	await(t, func() bool { return !cp.LiveSnapshot()["pc"].Online })
	before, err := cp.ConfigService().ConfigSnapshotOwned(ctx, "pc", actor.UserID)
	testutil.NoError(t, err)
	queued, err := cp.ConfigService().Publish(ctx, PublishRequest{
		DeviceID: "pc", ExpectedGeneration: before.Generation, Actor: actor, ExpectedRevision: before.StateRevision, ConfirmEscalation: true,
		Content: config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Env: map[string]string{"MODE": "test"}}},
	})
	testutil.Requiref(t, err == nil && queued.Status == ConfigStatusQueued, "offline publication: %+v, %v", queued, err)
	reg := testRegistration("pc")
	reg.Config.Capabilities.ManagedFields = slices.DeleteFunc(reg.Config.Capabilities.ManagedFields, func(f config.ManagedField) bool {
		return f.Name == "terminal.env"
	})
	cp.register(t, reg)
	registered, err := cp.ConfigService().ConfigSnapshotOwned(ctx, "pc", actor.UserID)
	if err != nil || registered.Status != ConfigStatusQueued || registered.StateRevision <= queued.StateRevision {
		t.Fatalf("registration before reconciliation: %+v, %v", registered, err)
	}
	waitEvent(event{actor.UserID, "pc", ConfigStatusQueued, registered.StateRevision})
	cp.Start()
	var rejected ConfigSnapshot
	await(t, func() bool {
		rejected, err = cp.ConfigService().ConfigSnapshotOwned(ctx, "pc", actor.UserID)
		return err == nil && rejected.Status == ConfigStatusRejected
	})
	if rejected.Attempt == nil || rejected.Attempt.Error == nil || rejected.Attempt.Error.Result != "unsupported_fields" ||
		rejected.DesiredVersion != queued.Version || rejected.StateRevision <= queued.StateRevision {
		t.Fatalf("background capability check did not settle the attempt: %+v", rejected)
	}
	waitEvent(event{actor.UserID, "pc", ConfigStatusRejected, rejected.StateRevision})
	if outcome := testutil.Receive(t, outcomes, 3*time.Second, "settled reconciliation outcome was not reported"); outcome != "settled" {
		t.Errorf("reconciliation outcome = %q, want settled", outcome)
	}
}

func TestDivergedAuditRequiresCommittedRegistration(t *testing.T) {
	ctx := t.Context()
	dsn := storetest.PostgresDSN(t)
	db := openConfigTestDatabase(t, dsn)
	rawDB, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })
	if _, err := rawDB.ExecContext(ctx, `CREATE FUNCTION reject_config_state() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'fixture write failed'; END $$;
		CREATE TRIGGER reject_config_state BEFORE INSERT ON device_config_state FOR EACH ROW EXECUTE FUNCTION reject_config_state()`); err != nil {
		t.Fatal(err)
	}
	var log syncBuffer
	cp := testControlPlaneWithOptions(t, Options{DB: db, Logger: slog.New(slog.NewJSONHandler(&log, nil))}, "pc")
	server := cp.serve()
	reg := testRegistration("pc")
	managed := tunneltest.NewManaged(reg.Facts.Workspace)
	managed.SetState(proto.ManagedReset, 0, managed.Config())
	reg.Config = managed.Current()

	conn := dialTestAgent(t, server.URL, "pc", cp.tokens["pc"])
	writeTestFrame(t, conn, proto.KindRegister, "", reg)
	refusedCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, _, err := conn.Read(refusedCtx); err == nil || refusedCtx.Err() != nil {
		t.Fatalf("failed registration was not promptly closed: %v (context %v)", err, refusedCtx.Err())
	}
	state, err := db.ConfigState(ctx, "pc")
	if err != nil || state.StateRevision != 0 || cp.registry.Live("pc").Online ||
		strings.Contains(log.String(), "device.config.diverged") {
		t.Fatalf("failed report changed the visible state: %+v, %v", state, err)
	}

	if _, err := rawDB.ExecContext(ctx, "DROP TRIGGER reject_config_state ON device_config_state"); err != nil {
		t.Fatal(err)
	}
	cp.register(t, reg)
	await(t, func() bool { return strings.Count(log.String(), "device.config.diverged") == 1 })
	snap, err := cp.config.ConfigSnapshotOwned(ctx, "pc", cp.actor.UserID)
	if err != nil || !snap.Online || snap.Status != ConfigStatusDiverged || snap.StateRevision <= state.StateRevision {
		t.Fatalf("committed registration: %+v, %v", snap, err)
	}
}
