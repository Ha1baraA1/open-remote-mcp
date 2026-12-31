package hub

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

type revisionFixture struct {
	ref   store.DeviceRef
	cp    *hubFixture
	peer  *store.Store
	actor store.Actor
	conn  *websocket.Conn
}

func newRevisionFixture(t *testing.T) revisionFixture {
	t.Helper()
	dsn := storetest.PostgresDSN(t)
	db := openConfigTestDatabase(t, dsn)
	peer := openConfigTestDatabase(t, dsn)
	cp := testControlPlaneWithOptions(t, Options{DB: db, Logger: jobTestLogger()}, "pc")
	return revisionFixture{
		ref: cp.ref(t, "pc"), cp: cp, peer: peer, actor: cp.actor,
		conn: cp.connect(t, "pc"),
	}
}

func (f revisionFixture) state(t *testing.T) store.ConfigState {
	t.Helper()
	st, err := f.peer.ConfigState(t.Context(), "pc")
	testutil.NoError(t, err)
	return st
}

func (f revisionFixture) start(t *testing.T, ctx context.Context) (proto.Envelope, proto.ConfigPublish, <-chan configPublicationResult) {
	t.Helper()
	prev := f.state(t)
	done := publishConfigAsync(ctx, f.cp, PublishRequest{
		DeviceID: "pc", ExpectedGeneration: f.ref.Generation, Actor: f.actor, ExpectedDesired: prev.DesiredVersion, ExpectedRevision: prev.StateRevision,
		Content:           config.ManagedConfig{Workspace: "/work/pc", Files: config.FilesConfig{AllowedRoots: []string{"/work/pc", "/share"}}},
		ConfirmEscalation: true,
	})
	env, payload := readTestFrame(t, f.conn)
	if env.Type != proto.KindConfigSet {
		t.Fatalf("expected config.set, got %q", env.Type)
	}
	publish := *payload.(*proto.ConfigPublish)
	await(t, func() bool {
		st := f.state(t)
		return st.AttemptVersion == publish.ConfigVersion && st.AttemptState == store.ConfigAttemptSent
	})
	return env, publish, done
}

func ackForConfigPublication(p proto.ConfigPublish) proto.ConfigAck {
	return proto.ConfigAck{
		Result: proto.ConfigOK,
		State: proto.AgentConfigState{
			ManagedState: proto.ManagedOK, ConfigVersion: p.ConfigVersion, ContentHash: p.ContentHash, Effective: p.Content.Report(),
		},
		AppliedPaths: &proto.ResolvedPaths{
			Workspace: p.Content.Workspace, Shell: "/bin/sh", AllowedRoots: slices.Clone(p.Content.Files.AllowedRoots),
		},
	}
}

func (f revisionFixture) setRuntimeIsolation(t *testing.T, paths []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	runtime, err := f.cp.runtime.AgentRuntimeOwned(ctx, "pc", f.actor.UserID)
	testutil.NoError(t, err)
	change := RuntimeChange{Debug: new(true), LogOutput: new("stdout")}
	env, done := f.cp.requestRuntime(t, ctx, f.conn, runtime.Revision, change)
	writeTestFrame(t, f.conn, proto.KindRuntimeAck, env.ID, proto.RuntimeAck{
		State: &proto.RuntimeState{Debug: true, LogOutput: "stdout"}, IsolatedPaths: paths,
	})
	testutil.NoError(t, receiveBefore(t, ctx, done, "runtime acknowledgement did not unblock the waiter"))
	if got := f.state(t).IsolatedPaths; !slices.Equal(got, paths) {
		t.Fatalf("runtime caller returned before isolation was visible on second pool: %v", got)
	}
}

func TestConfigRevisionIsolationAndDelivery(t *testing.T) {
	for _, order := range []string{"runtime before config", "config before runtime", "runtime after unconfirmed wait"} {
		t.Run(order, func(t *testing.T) {
			f := newRevisionFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			env, sent, done := f.start(t, ctx)
			paths := []string{"/var/lib/protected-logs"}
			if order == "runtime after unconfirmed wait" {
				cancel()
				result := waitConfigPublication(t, done)
				if result.err != nil || result.outcome.Result != proto.ConfigUnconfirmed {
					t.Fatalf("cancelled wait did not preserve the written attempt: %+v", result)
				}
			}
			if order != "config before runtime" {
				f.setRuntimeIsolation(t, paths)
			}
			ack := ackForConfigPublication(sent)
			writeTestFrame(t, f.conn, proto.KindConfigAck, env.ID, ack)
			if order == "runtime after unconfirmed wait" {
				await(t, func() bool { return f.state(t).AppliedVersion == sent.ConfigVersion })
			} else {
				result := waitConfigPublication(t, done)
				if result.err != nil || result.outcome.Result != proto.ConfigOK || result.outcome.Status != ConfigStatusApplied {
					t.Fatalf("publication: %+v", result)
				}
			}
			if order == "config before runtime" {
				f.setRuntimeIsolation(t, paths)
			}

			st := f.state(t)
			row, err := f.peer.DeviceOwned(t.Context(), "pc", f.actor.UserID)
			if err != nil || st.AppliedVersion != sent.ConfigVersion || st.ReportedVersion != sent.ConfigVersion ||
				st.ManagedState != proto.ManagedOK || st.AttemptState != "" || !slices.Equal(st.IsolatedPaths, paths) ||
				row.Workspace != ack.AppliedPaths.Workspace || !slices.Equal(row.AllowedRoots, ack.AppliedPaths.AllowedRoots) {
				t.Fatalf("ACK and runtime isolation did not settle together: state=%+v row=%+v err=%v", st, row, err)
			}
		})
	}
}

func TestUnconfirmedConfigurationRecoversAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hadBaseline bool
		readBackNew bool
	}{
		{name: "read back new record", hadBaseline: true, readBackNew: true},
		{name: "read back previous record", hadBaseline: true},
		{name: "read back empty record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRevisionFixture(t)
			ctx := t.Context()
			var baseline proto.ConfigPublish
			if tc.hadBaseline {
				request, sent, first := f.start(t, ctx)
				writeTestFrame(t, f.conn, proto.KindConfigAck, request.ID, ackForConfigPublication(sent))
				if result := waitConfigPublication(t, first); result.err != nil || result.outcome.Status != ConfigStatusApplied {
					t.Fatalf("baseline publication: %+v", result)
				}
				baseline = sent
			}

			request, sent, done := f.start(t, ctx)
			ack := ackForConfigPublication(sent)
			ack.Result = proto.ConfigUnconfirmed
			writeTestFrame(t, f.conn, proto.KindConfigAck, request.ID, ack)
			result := waitConfigPublication(t, done)
			if result.err != nil || result.outcome.Result != proto.ConfigUnconfirmed || result.outcome.Status != ConfigStatusUnconfirmed {
				t.Errorf("unconfirmed publication: %+v", result)
			}
			snap, err := f.cp.config.ConfigSnapshotOwned(ctx, "pc", f.actor.UserID)
			if err != nil || snap.Status != ConfigStatusUnconfirmed || snap.AppliedVersion != baseline.ConfigVersion ||
				snap.ReportedVersion != sent.ConfigVersion || snap.ReportedHash != sent.ContentHash {
				t.Errorf("unconfirmed snapshot did not preserve the previous durable version: %+v, %v", snap, err)
			}
			row, err := f.peer.DeviceOwned(ctx, "pc", f.actor.UserID)
			if err != nil || row.Workspace != ack.AppliedPaths.Workspace || !slices.Equal(row.AllowedRoots, ack.AppliedPaths.AllowedRoots) {
				t.Fatalf("unconfirmed ACK did not update effective paths: %+v, %v", row, err)
			}

			reg := testRegistration("pc")
			readBack := baseline
			if tc.readBackNew {
				readBack = sent
			}
			if readBack.ConfigVersion != 0 {
				observed := ackForConfigPublication(readBack)
				reg.Config.State = observed.State
				reg.Facts.ResolvedPaths = *observed.AppliedPaths
			}
			if tc.readBackNew {
				// A reconnect of the same process only proves the current memory state.
				reg.Config.PersistenceUnconfirmed = true
				f.cp.register(t, reg)
				snap, err := f.cp.ConfigService().ConfigSnapshotOwned(ctx, "pc", f.actor.UserID)
				if err != nil || snap.Status != ConfigStatusUnconfirmed || snap.AppliedVersion != baseline.ConfigVersion ||
					snap.ReportedVersion != sent.ConfigVersion {
					t.Fatalf("same process reconnect confirmed an in-memory record: %+v, %v", snap, err)
				}
				reg.Config.PersistenceUnconfirmed = false
			}
			f.conn, _ = f.cp.register(t, reg)
			if !tc.readBackNew {
				env, payload := readTestFrame(t, f.conn)
				retry, ok := payload.(*proto.ConfigPublish)
				if env.Type != proto.KindConfigSet || !ok || retry.ConfigVersion != sent.ConfigVersion ||
					retry.ContentHash != sent.ContentHash || retry.BaseVersion != baseline.ConfigVersion {
					t.Fatalf("registration did not recover the desired configuration: %q %+v", env.Type, payload)
				}
				writeTestFrame(t, f.conn, proto.KindConfigAck, env.ID, ackForConfigPublication(*retry))
			}
			await(t, func() bool {
				st := f.state(t)
				return st.AppliedVersion == sent.ConfigVersion && st.ReportedVersion == sent.ConfigVersion && st.AttemptState == ""
			})
		})
	}
}

func TestEarlierAckUpdatesFactsWithoutSettlingNewTarget(t *testing.T) {
	f := newRevisionFixture(t)
	ctx := t.Context()
	env, sent, first := f.start(t, ctx)
	current := f.state(t)
	newVersion, err := f.peer.PublishConfigVersion(ctx, f.ref, current.DesiredVersion, current.StateRevision, store.NewConfigVersion{
		Schema: config.ManagedSchema, Content: config.ManagedConfig{Workspace: "/work/new"}.Normalize(),
		Source: store.ConfigSourcePublished,
	}, f.actor)
	testutil.NoError(t, err)
	testutil.NoError(t, f.peer.MarkAttemptSent(ctx, "pc", newVersion.Version))
	writeTestFrame(t, f.conn, proto.KindConfigAck, env.ID, ackForConfigPublication(sent))
	result := waitConfigPublication(t, first)
	testutil.Requiref(t, result.err == nil && result.outcome.Result == proto.ConfigOK, "earlier acknowledgement: %+v", result)
	st := f.state(t)
	row, err := f.peer.DeviceOwned(ctx, "pc", f.actor.UserID)
	if err != nil || st.ReportedConfig == nil || st.ReportedConfig.Workspace != sent.Content.Workspace ||
		row.Workspace != sent.Content.Workspace || st.AppliedVersion != sent.ConfigVersion ||
		st.DesiredVersion != newVersion.Version || st.AttemptVersion != newVersion.Version || st.AttemptState != store.ConfigAttemptSent {
		t.Fatalf("earlier ACK changed a later attempt: state=%+v row=%+v err=%v", st, row, err)
	}
}

func TestMismatchedConfigAckDoesNotChangeEffectiveState(t *testing.T) {
	f := newRevisionFixture(t)
	ctx := t.Context()
	request, sent, done := f.start(t, ctx)
	ack := ackForConfigPublication(sent)
	ack.State.ConfigVersion++
	writeTestFrame(t, f.conn, proto.KindConfigAck, request.ID, ack)
	result := waitConfigPublication(t, done)
	if result.err != nil || result.outcome.Result != proto.ConfigUnconfirmed {
		t.Fatalf("mismatched acknowledgement settled the publication: %+v", result)
	}
	await(t, func() bool { return !f.cp.registry.Live("pc").Online })
	st := f.state(t)
	row, err := f.peer.DeviceOwned(ctx, "pc", f.actor.UserID)
	if err != nil || st.AppliedVersion != 0 || st.ReportedVersion != 0 ||
		st.AttemptVersion != sent.ConfigVersion || st.AttemptState != store.ConfigAttemptSent || row.Workspace != "/home/pc" {
		t.Fatalf("mismatched acknowledgement updated the effective state: state=%+v row=%+v err=%v", st, row, err)
	}
}

func TestRetiredConfigWaiterCannotOverwriteReconnect(t *testing.T) {
	f := newRevisionFixture(t)
	ctx := t.Context()
	oldRequest, sent, first := f.start(t, ctx)
	old := f.cp.registry.session("pc")
	testutil.Require(t, old != nil, "no session before replacement")
	reg := testRegistration("pc")
	reg.IsolatedPaths = []string{"/var/lib/new-control"}
	f.conn, _ = f.cp.register(t, reg)
	current := f.cp.registry.Live("pc")
	testutil.Requiref(t, current.Online && current.Epoch != old.Epoch, "replacement did not publish a new session: %+v", current)
	result := waitConfigPublication(t, first)
	testutil.Requiref(t, result.err == nil && result.outcome.Result == proto.ConfigUnconfirmed, "retired pending publication: %+v", result)
	env, payload := readTestFrame(t, f.conn)
	p, ok := payload.(*proto.ConfigPublish)
	if env.Type != proto.KindConfigSet || !ok || p.ConfigVersion != sent.ConfigVersion || p.BaseVersion != reg.Config.State.ConfigVersion {
		t.Fatalf("replacement did not receive the desired configuration: %q %+v", env.Type, p)
	}
	// The reader may already have queued the ACK when the replacement
	// closes the old socket. Submit it at that event boundary.
	late := ackForConfigPublication(sent)
	late.AppliedPaths.Workspace = "/var/lib/old-report"
	if f.cp.server.handleEvent(old, proto.Envelope{Type: proto.KindConfigAck, ID: oldRequest.ID}, &late) {
		t.Fatal("an event buffered on the retired session was accepted")
	}
	if st := f.state(t); st.AppliedVersion != 0 || st.ReportedVersion != reg.Config.State.ConfigVersion {
		t.Fatalf("retired ACK changed the replacement's report: %+v", st)
	}
	writeTestFrame(t, f.conn, proto.KindConfigAck, env.ID, ackForConfigPublication(*p))
	await(t, func() bool { return f.state(t).AppliedVersion == p.ConfigVersion })
	state := f.state(t)
	if state.AttemptState != "" || !slices.Equal(state.IsolatedPaths, reg.IsolatedPaths) {
		t.Fatalf("previous waiter changed the new report: %+v", state)
	}
}

func TestConfigPublicationRejectsAStaleStateRevision(t *testing.T) {
	f := newRevisionFixture(t)
	ctx := t.Context()
	before := f.state(t)
	testutil.NoError(t, f.peer.RecordRuntime(ctx, "pc", []string{"/var/lib/independent-control"}))
	_, err := f.cp.config.Publish(ctx, PublishRequest{
		DeviceID: "pc", ExpectedGeneration: f.ref.Generation, Actor: f.actor, ExpectedDesired: before.DesiredVersion, ExpectedRevision: before.StateRevision,
		Content: config.ManagedConfig{Workspace: "/home/pc"},
	})
	testutil.Requiref(t, errors.Is(err, store.ErrConfigStale), "stale config revision was accepted: %v", err)
	if st := f.state(t); st.StateRevision != before.StateRevision+1 || st.DesiredVersion != before.DesiredVersion {
		t.Fatalf("stale publication changed state: prior=%+v after=%+v", before, st)
	}
}
