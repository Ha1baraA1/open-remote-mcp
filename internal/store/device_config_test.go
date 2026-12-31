package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func storePublishActor(t *testing.T, db *Store, owner string) Actor {
	t.Helper()
	user, err := db.UserByID(t.Context(), owner)
	testutil.NoError(t, err)
	actor := Actor{UserID: owner, SessionHash: rand.Text(), SessionEpoch: user.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(t.Context(), actor.SessionHash, owner, "password", actor.SessionEpoch, time.Hour))
	return actor
}

func newStoreConfigDevice(t *testing.T, db *Store, id string) (string, string, Actor) {
	t.Helper()
	owner := resourceTestOwner(t, db)
	raw, err := db.CreateDeviceOwned(t.Context(), id, "Configuration test", owner)
	testutil.NoError(t, err)
	return owner, deviceTokenHash(raw), storePublishActor(t, db, owner)
}

func storeRegister(id string) proto.Register {
	settings := config.ManagedConfig{Workspace: "/workspace", Terminal: config.TerminalConfig{Shell: "/bin/sh"}}
	return proto.Register{
		RegisterHead: proto.RegisterHead{Proto: proto.Version, DeviceID: id, Agent: agentrelease.Agent{
			Version: "v1.0.0", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant, CanUpdate: true,
		}},
		HostEnv: proto.HostEnv{Hostname: "test-host", OSUser: "test-user", InstanceID: "11111111-2222-4333-8444-555555555555"},
		Facts:   proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: settings.Workspace, Shell: settings.Terminal.Shell}},
		Config: proto.AgentConfigReport{
			Capabilities: proto.AgentCapabilities{ConfigSchema: config.ManagedSchema, ManagedFields: config.ManagedFields()},
			State:        proto.AgentConfigState{ManagedState: proto.ManagedAbsent, ContentHash: settings.Hash(), Effective: settings.Report()},
		},
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
	}
}

func storeReportForVersion(v ConfigVersion) proto.AgentConfigState {
	return proto.AgentConfigState{
		ManagedState: proto.ManagedOK, ConfigVersion: v.Version, ContentHash: v.Hash, Effective: v.Content.Report(),
	}
}

func storeAckForVersion(v ConfigVersion) proto.ConfigAck {
	return proto.ConfigAck{Result: proto.ConfigOK, State: storeReportForVersion(v), AppliedPaths: &proto.ResolvedPaths{
		Workspace: v.Content.Workspace, Shell: v.Content.Terminal.Shell, AllowedRoots: v.Content.Files.AllowedRoots,
	}}
}

func newVersion(n int) NewConfigVersion {
	return NewConfigVersion{Schema: config.ManagedSchema, Source: ConfigSourcePublished, Content: config.ManagedConfig{
		Workspace: fmt.Sprintf("/workspace/%d", n), Terminal: config.TerminalConfig{Shell: "/bin/sh"},
	}}
}

func mustReadConfigState(t *testing.T, db *Store, id string) ConfigState {
	t.Helper()
	st, err := db.ConfigState(t.Context(), id)
	testutil.NoError(t, err)
	return st
}

func testDeviceRef(t *testing.T, db *Store, id string) DeviceRef {
	t.Helper()
	d, err := db.Device(t.Context(), id)
	testutil.NoError(t, err)
	return DeviceRef{ID: id, Generation: d.Generation}
}

func mustPublishConfig(t *testing.T, db *Store, id string, nv NewConfigVersion, actor Actor) ConfigVersion {
	t.Helper()
	st := mustReadConfigState(t, db, id)
	version, err := db.PublishConfigVersion(t.Context(), testDeviceRef(t, db, id), st.DesiredVersion, st.StateRevision, nv, actor)
	testutil.NoError(t, err)
	return version
}

func TestConfigVersionsAreSequentialAndGuardedByDesiredVersion(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner, _, actor := newStoreConfigDevice(t, db, "pc")
		if got := mustReadConfigState(t, db, "pc"); !reflect.DeepEqual(got, ConfigState{DeviceID: "pc"}) {
			t.Fatalf("initial config state: %+v", got)
		}
		first := mustPublishConfig(t, db, "pc", newVersion(1), actor)
		if first.Version != 1 || first.CreatedBy != owner || first.Hash != first.Content.Hash() || first.CreatedAt.IsZero() {
			t.Fatalf("first publication: %+v", first)
		}
		if _, err := db.PublishConfigVersion(ctx, testDeviceRef(t, db, "pc"), 0, 1, newVersion(2), actor); !errors.Is(err, ErrConfigStale) {
			t.Fatalf("publish with stale desired version: %v", err)
		}
		testutil.NoError(t, db.MarkAttemptSent(ctx, "pc", 1))
		if _, err := db.PublishConfigVersion(ctx, testDeviceRef(t, db, "pc"), 1, 1, newVersion(2), actor); !errors.Is(err, ErrConfigStale) {
			t.Fatalf("publish with stale state revision: %v", err)
		}
		nv := newVersion(2)
		nv.Content, nv.Source, nv.SourceVersion = first.Content, ConfigSourceRollback, first.Version
		second := mustPublishConfig(t, db, "pc", nv, actor)
		testutil.Requiref(t, second.Version == 2 && second.SourceVersion == 1 && len(second.ChangeSummary) == 0, "same-content rollback: %+v", second)
		st := mustReadConfigState(t, db, "pc")
		if st.DesiredVersion != 2 || st.StateRevision != 3 || st.AttemptVersion != 0 || st.AttemptState != "" || st.AttemptAt != nil {
			t.Fatalf("publication did not clear attempt: %+v", st)
		}
		if _, err := db.ConfigVersion(ctx, "pc", 3); !errors.Is(err, ErrInvalid) {
			t.Fatalf("stale publication left an orphan version: %v", err)
		}
	})
}

func TestConfigPublicationRequiresRecentActorAndOwner(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		_, _, actor := newStoreConfigDevice(t, db, "pc")
		other, err := db.CreateUser(ctx, User{Username: "other-config-user", DisplayName: "Other user"})
		testutil.NoError(t, err)
		if _, err := db.PublishConfigVersion(ctx, testDeviceRef(t, db, "pc"), 0, 0, newVersion(1), storePublishActor(t, db, other.ID)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("publication by another device owner: %v", err)
		}
		mustExec(t, db.db, `UPDATE console_sessions SET reauthenticated_at = $1 WHERE session_hash = $2`,
			time.Now().Add(-11*time.Minute).UnixNano(), actor.SessionHash)
		if _, err := db.PublishConfigVersion(ctx, testDeviceRef(t, db, "pc"), 0, 0, newVersion(1), actor); !errors.Is(err, ErrReauthRequired) {
			t.Fatalf("publication with expired reauthentication: %v", err)
		}
		if list, err := db.ConfigVersions(ctx, "pc"); err != nil || len(list) != 0 {
			t.Fatalf("unauthorized publication changed history: %v, %v", list, err)
		}
	})
}

func TestConfigVersionAllocationUsesFreshReportAndBounds(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner, token, actor := newStoreConfigDevice(t, db, "pc")
		report := storeRegister("pc")
		report.Config.State.ManagedState, report.Config.State.ConfigVersion = proto.ManagedOK, 9
		testutil.NoError(t, db.RecordReport(ctx, owner, token, report))
		if _, err := db.PublishConfigVersion(ctx, testDeviceRef(t, db, "pc"), 0, 0, newVersion(1), actor); !errors.Is(err, ErrConfigStale) {
			t.Fatalf("publication did not fence newer report: %v", err)
		}
		if v := mustPublishConfig(t, db, "pc", newVersion(1), actor); v.Version != 10 {
			t.Fatalf("requested version from Agent ahead of Hub: %d", v.Version)
		}
		report.Config.State.ConfigVersion = math.MaxInt64
		testutil.NoError(t, db.RecordReport(ctx, owner, token, report))
		st := mustReadConfigState(t, db, "pc")
		if _, err := db.PublishConfigVersion(ctx, testDeviceRef(t, db, "pc"), st.DesiredVersion, st.StateRevision, newVersion(2), actor); !errors.Is(err, ErrConfigVersionExhausted) {
			t.Fatalf("publication overflow: %v", err)
		}
		if got := mustReadConfigState(t, db, "pc"); !reflect.DeepEqual(got, st) {
			t.Fatalf("failed publication changed state: %+v", got)
		}
	})
}

func TestConfigVersionsRaceHasOneWinner(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		owner, _, actor := newStoreConfigDevice(t, db, "pc")
		otherActor := storePublishActor(t, db, owner)
		ref := testDeviceRef(t, db, "pc")
		actors := []Actor{actor, otherActor}
		requireOneWinner(t, len(actors), ErrConfigStale, func(i int) error {
			_, err := db.PublishConfigVersion(t.Context(), ref, 0, 0, newVersion(1), actors[i])
			return err
		})
		if list, err := db.ConfigVersions(t.Context(), "pc"); err != nil || len(list) != 1 || list[0].Version != 1 {
			t.Fatalf("publication race history: %+v (%v)", list, err)
		}
	})
}

func TestConfigVersionRetentionKeepsDesiredAndApplied(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner, token, actor := newStoreConfigDevice(t, db, "pc")
		first := mustPublishConfig(t, db, "pc", newVersion(1), actor)
		testutil.NoError(t, db.MarkAttemptSent(ctx, "pc", first.Version))
		report := storeRegister("pc")
		report.Config.State = storeReportForVersion(first)
		testutil.NoError(t, db.RecordReport(ctx, owner, token, report))
		if st := mustReadConfigState(t, db, "pc"); st.AppliedVersion != first.Version || st.AttemptState != "" {
			t.Fatalf("registration did not confirm desired version and clear sent attempt: %+v", st)
		}
		for i := 2; i <= MaxConfigVersions+3; i++ {
			mustPublishConfig(t, db, "pc", newVersion(i), actor)
		}
		list, err := db.ConfigVersions(ctx, "pc")
		if err != nil || len(list) != MaxConfigVersions+1 || list[0].Version != MaxConfigVersions+3 || list[len(list)-1].Version != first.Version {
			t.Fatalf("retained count or versions: len=%d, err=%v", len(list), err)
		}
		if _, err := db.ConfigVersion(ctx, "pc", 2); !errors.Is(err, ErrInvalid) {
			t.Fatalf("outdated version was not pruned: %v", err)
		}
		testutil.NoError(t, db.DeleteDeviceOwned(ctx, "pc", owner))
		if got := mustReadConfigState(t, db, "pc"); got.DesiredVersion != 0 || got.StateRevision != 0 {
			t.Fatalf("device deletion retained config state: %+v", got)
		}
		if list, err := db.ConfigVersions(ctx, "pc"); err != nil || len(list) != 0 {
			t.Fatalf("device deletion retained history: %+v (%v)", list, err)
		}
	})
}

func TestConfigAckFromSupersededVersionKeepsPendingAttempt(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner, token, actor := newStoreConfigDevice(t, db, "pc")
		report := storeRegister("pc")
		report.IsolatedPaths = []string{"/isolated"}
		testutil.NoError(t, db.RecordReport(ctx, owner, token, report))
		first := mustPublishConfig(t, db, "pc", newVersion(1), actor)
		second := mustPublishConfig(t, db, "pc", newVersion(2), actor)
		testutil.NoError(t, db.MarkAttemptSent(ctx, "pc", second.Version))
		before := mustReadConfigState(t, db, "pc")
		testutil.NoError(t, db.RecordAck(ctx, "pc", owner, token, first.Version, storeAckForVersion(first)))
		st := mustReadConfigState(t, db, "pc")
		if st.DesiredVersion != second.Version || st.AppliedVersion != first.Version || st.ReportedVersion != first.Version ||
			st.AttemptState != ConfigAttemptSent || st.AttemptVersion != second.Version || !reflect.DeepEqual(st.AttemptAt, before.AttemptAt) ||
			st.StateRevision != before.StateRevision+1 || !reflect.DeepEqual(st.IsolatedPaths, before.IsolatedPaths) ||
			!reflect.DeepEqual(st.Capabilities, before.Capabilities) {
			t.Fatalf("late ACK changed unrelated facts: %+v", st)
		}
		if d, err := db.Device(ctx, "pc"); err != nil || d.Workspace != first.Content.Workspace {
			t.Fatalf("late ACK did not update device paths: %+v (%v)", d, err)
		}
		wrongHash := storeAckForVersion(second)
		wrongHash.State.ContentHash = first.Hash
		testutil.NoError(t, db.RecordAck(ctx, "pc", owner, token, second.Version, wrongHash))
		if st := mustReadConfigState(t, db, "pc"); st.AppliedVersion != first.Version || st.ReportedHash != first.Hash {
			t.Fatalf("ACK with mismatched hash confirmed a new version: %+v", st)
		}
		testutil.NoError(t, db.RecordAck(ctx, "pc", owner, token, second.Version, storeAckForVersion(second)))
		st = mustReadConfigState(t, db, "pc")
		if st.AppliedVersion != second.Version || st.AttemptState != "" || st.AttemptAt != nil {
			t.Fatalf("current ACK did not confirm desired and clear attempt: %+v", st)
		}
		testutil.NoError(t, db.RecordAck(ctx, "pc", owner, token, first.Version, storeAckForVersion(first)))
		if st := mustReadConfigState(t, db, "pc"); st.AppliedVersion != second.Version || st.ReportedVersion != first.Version {
			t.Fatalf("late ACK regressed applied version: %+v", st)
		}
	})
}

func TestConfigRuntimeWritePreservesDeliveryAndAgentFacts(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner, token, actor := newStoreConfigDevice(t, db, "pc")
		report := storeRegister("pc")
		startup := config.ManagedConfig{Workspace: "/startup"}.Report()
		report.Config.State = proto.AgentConfigState{ManagedState: proto.ManagedIncompatible, ContentHash: report.Config.State.ContentHash,
			Effective: report.Config.State.Effective, StartupConfig: &startup,
			Degraded:  &proto.DegradedDetail{Code: "unreadable", Message: "failed token=example-secret"},
			Fallbacks: []proto.FieldFallback{{Field: "terminal.shell", Reason: "missing", Configured: "/bin/bash", Effective: "/bin/sh"}},
		}
		report.Config.LocalRestrictions = &config.LocalRestrictions{DenyTools: []string{"run_command"}}
		testutil.NoError(t, db.RecordReport(ctx, owner, token, report))
		version := mustPublishConfig(t, db, "pc", newVersion(1), actor)
		failure := &ConfigFailure{Result: proto.ConfigRejected, Message: "failed token=example-secret"}
		testutil.NoError(t, db.SettleConfigAttempt(ctx, "pc", version.Version, failure))
		before := mustReadConfigState(t, db, "pc")
		if before.StartupConfig == nil || before.StartupConfig.Workspace != "/startup" || before.Degraded == nil ||
			before.AttemptError == nil || strings.Contains(before.AttemptError.Message, "example-secret") ||
			strings.Contains(before.Degraded.Message, "example-secret") || len(before.Fallbacks) != 1 ||
			before.LocalRestrictions == nil || len(before.LocalRestrictions.DenyTools) != 1 {
			t.Fatalf("typed/report diagnostic facts did not round trip: %+v", before)
		}
		want := before
		want.IsolatedPaths, want.StateRevision = []string{"/isolated"}, before.StateRevision+1
		testutil.NoError(t, db.RecordRuntime(ctx, "pc", want.IsolatedPaths))
		if got := mustReadConfigState(t, db, "pc"); !reflect.DeepEqual(got, want) {
			t.Fatalf("runtime write changed configuration state: %+v", got)
		}
	})
}

func TestConfigAgentWritesRollBackWhenDeviceFactsFail(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner, token, actor := newStoreConfigDevice(t, db, "pc")
		report := storeRegister("pc")
		testutil.NoError(t, db.RecordReport(ctx, owner, token, report))
		version := mustPublishConfig(t, db, "pc", newVersion(1), actor)
		testutil.NoError(t, db.MarkAttemptSent(ctx, "pc", version.Version))
		before := mustReadConfigState(t, db, "pc")
		device, err := db.Device(ctx, "pc")
		testutil.NoError(t, err)
		triggers := []string{
			`CREATE FUNCTION reject_device_facts() RETURNS TRIGGER LANGUAGE plpgsql AS
					$$ BEGIN RAISE EXCEPTION 'device write fault'; END $$`,
			`CREATE TRIGGER reject_device_facts BEFORE UPDATE OF workspace ON devices
					FOR EACH ROW EXECUTE FUNCTION reject_device_facts()`,
		}
		for _, trigger := range triggers {
			mustExec(t, db.db, trigger)
		}
		report.Config.State = storeReportForVersion(version)
		report.Facts.Workspace = version.Content.Workspace
		for _, write := range []func() error{
			func() error { return db.RecordReport(ctx, owner, token, report) },
			func() error {
				return db.RecordAck(ctx, "pc", owner, token, version.Version, storeAckForVersion(version))
			},
		} {
			if err := write(); err == nil || !strings.Contains(err.Error(), "device write fault") {
				t.Fatalf("device write fault was not returned: %v", err)
			}
			if got := mustReadConfigState(t, db, "pc"); !reflect.DeepEqual(got, before) {
				t.Fatalf("device write failure changed config state: %+v", got)
			}
			if got, err := db.Device(ctx, "pc"); err != nil || !reflect.DeepEqual(got, device) {
				t.Fatalf("device write failure changed device facts: %+v (%v)", got, err)
			}
		}
	})
}

func TestConfigConcurrentWriters(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner, token, actor := newStoreConfigDevice(t, db, "pc")
		base := mustPublishConfig(t, db, "pc", newVersion(1), actor)
		registration := storeRegister("pc")
		registration.Config.State = storeReportForVersion(base)
		ack := storeAckForVersion(base)
		const rounds = 8
		ref := testDeviceRef(t, db, "pc")
		for range rounds {
			start := make(chan struct{})
			results := make(chan error, 4)
			for _, write := range []func() error{
				func() error {
					st, err := db.ConfigState(ctx, "pc")
					if err != nil {
						return err
					}
					_, err = db.PublishConfigVersion(ctx, ref, st.DesiredVersion, st.StateRevision, newVersion(2), actor)
					if errors.Is(err, ErrConfigStale) {
						return nil
					}
					return err
				},
				func() error { return db.RecordReport(ctx, owner, token, registration) },
				func() error { return db.RecordAck(ctx, "pc", owner, token, base.Version, ack) },
				func() error { return db.RecordRuntime(ctx, "pc", []string{"/isolated"}) },
			} {
				go func() {
					<-start
					results <- write()
				}()
			}
			close(start)
			for range 4 {
				if err := <-results; err != nil {
					t.Errorf("concurrent config write: %v", err)
				}
			}
		}
		st := mustReadConfigState(t, db, "pc")
		if st.StateRevision < 1+3*rounds || st.AppliedVersion != base.Version {
			t.Fatalf("concurrent config writes lost updates: %+v", st)
		}
	})
}

func TestConfigPublicationRollsBackStateWhenVersionFails(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		_, _, actor := newStoreConfigDevice(t, db, "pc")
		triggers := []string{
			`CREATE FUNCTION reject_config_version() RETURNS TRIGGER LANGUAGE plpgsql AS
					$$ BEGIN RAISE EXCEPTION 'version write fault'; END $$`,
			`CREATE TRIGGER reject_config_version BEFORE INSERT ON device_config_versions
					FOR EACH ROW EXECUTE FUNCTION reject_config_version()`,
		}
		for _, trigger := range triggers {
			mustExec(t, db.db, trigger)
		}
		if _, err := db.PublishConfigVersion(ctx, testDeviceRef(t, db, "pc"), 0, 0, newVersion(1), actor); err == nil || !strings.Contains(err.Error(), "version write fault") {
			t.Fatalf("version write fault was not returned: %v", err)
		}
		var found int
		err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_config_state WHERE device_id = $1`, "pc").Scan(&found)
		testutil.Requiref(t, err == nil && found == 0, "failed publication created a state row: count=%d, err=%v", found, err)
	})
}
