package hub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/coder/websocket"
)

func updateTestAgent(arch string) agentrelease.Agent {
	return agentrelease.Agent{Version: "v1.0.0", OS: "linux", Arch: arch, Variant: agentrelease.DefaultVariant, CanUpdate: true}
}

func updateTestOffer(info agentrelease.Agent, version string) *agentrelease.Offer {
	path := agentrelease.AssetRelPath(info.OS, info.Arch, info.Variant)
	return &agentrelease.Offer{
		Version: version, TunnelProto: proto.Version, OS: info.OS, Arch: info.Arch, Variant: info.Variant,
		URL:    "https://registry.example.test/agent/" + version + "/" + path,
		SHA256: strings.Repeat("a", 64), Size: 123, ManifestSHA256: strings.Repeat("b", 64),
	}
}

func (cp *hubFixture) registerUpdateAgent(t *testing.T, id string, info agentrelease.Agent) (*websocket.Conn, *proto.RegisterAck) {
	t.Helper()
	registration := testRegistration(id)
	registration.Agent = info
	return cp.register(t, registration)
}

func readUpdateTestFrame(t *testing.T, conn *websocket.Conn, kind proto.Kind) any {
	t.Helper()
	frame, payload := readTestFrame(t, conn)
	if frame.Type != kind {
		t.Fatalf("unexpected frame type %s, want %s", frame.Type, kind)
	}
	return payload
}

func setUpdateTarget(t *testing.T, cp *hubFixture, id string, offer *agentrelease.Offer) {
	t.Helper()
	testutil.NoError(t, cp.UpdateService().SetTargets(t.Context(), map[string]*agentrelease.Offer{id: offer}, testGenerations(t, cp.db), cp.actor))
}

func TestUpdateTargetsAreAtomicAndSurviveDisconnect(t *testing.T) {
	cp := testControlPlane(t, "pc", "pi")
	pc, pi := updateTestAgent("amd64"), updateTestAgent("arm64")
	online, _ := cp.registerUpdateAgent(t, "pc", pc)
	offline, _ := cp.registerUpdateAgent(t, "pi", pi)
	testutil.NoError(t, offline.CloseNow())
	await(t, func() bool { return !cp.registry.Live("pi").Online })
	pcOffer, piOffer := updateTestOffer(pc, "v1.1.0"), updateTestOffer(pi, "v1.1.0")
	err := cp.UpdateService().SetTargets(t.Context(), map[string]*agentrelease.Offer{"pc": pcOffer, "pi": pcOffer}, testGenerations(t, cp.db), cp.actor)
	testutil.Requiref(t, errors.Is(err, store.ErrInvalid), "incompatible batch: %v", err)
	row, err := cp.db.Device(t.Context(), "pc")
	if err != nil || row.AgentUpdate != nil {
		t.Fatalf("incompatible batch partially persisted: %v, %+v", err, row.AgentUpdate)
	}

	err = cp.UpdateService().SetTargets(t.Context(), map[string]*agentrelease.Offer{"pc": pcOffer, "pi": piOffer}, testGenerations(t, cp.db), cp.actor)
	testutil.NoError(t, err)
	frame := readUpdateTestFrame(t, online, proto.KindUpdateOffer).(*proto.UpdateOffer)
	testutil.Requiref(t, frame.Revision == 1 && sameUpdate(frame.Offer, pcOffer), "online Agent did not receive exactly the first target: %+v", frame)
	reconnected, ack := cp.registerUpdateAgent(t, "pi", pi)
	frame = readUpdateTestFrame(t, reconnected, proto.KindUpdateOffer).(*proto.UpdateOffer)
	if frame.Revision != 1 || !sameUpdate(frame.Offer, piOffer) {
		t.Fatalf("offline Agent did not receive the durable target on reconnect: %+v, %+v", ack, frame)
	}
	pi.Version = piOffer.Version
	_, ack = cp.registerUpdateAgent(t, "pi", pi)
	testutil.Requiref(t, cp.registry.Live("pi").Update == nil, "installed version was offered again: %+v", ack)
	row, err = cp.db.Device(t.Context(), "pi")
	if err != nil || row.Agent == nil || *row.Agent != pi {
		t.Fatalf("installed version was not stored: %+v, %v", row.Agent, err)
	}
	pi.Version, pi.CanUpdate = "v1.0.0", false
	_, ack = cp.registerUpdateAgent(t, "pi", pi)
	testutil.Requiref(t, cp.registry.Live("pi").Update == nil, "offer disclosed to Agent without update capability: %+v", ack)
}

func TestUpdateBarrierFollowsAdmittedWorkAndFencesCommittedTarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cp := testControlPlane(t, "pc")
	cp.jobs.SetJobHandler(&testJobHandler{result: func(context.Context, string, string, uint64, string, device.Result, *proto.ExecStats) bool {
		return true
	}})
	info := updateTestAgent("amd64")
	conn, _ := cp.registerUpdateAgent(t, "pc", info)
	setUpdateTarget(t, cp, "pc", updateTestOffer(info, "v1.1.0"))
	offer := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	start := func(id string) error {
		return startJobTest(cp, ctx, "pc", hashToken(cp.tokens["pc"]), 2, func(context.Context, device.Info) (JobStart, error) {
			return JobStart{ID: id, Name: "run_command", Args: json.RawMessage(`{}`), TimeoutSeconds: 30}, nil
		}, nil)
	}
	testutil.NoError(t, start("initial_job"))
	done := cp.callAsync(ctx, "pc", "read_file", nil)
	// Wait for admission without consuming the frames whose FIFO order is under test.
	calls := &cp.registry.session("pc").calls
	await(t, func() bool {
		calls.mu.Lock()
		defer calls.mu.Unlock()
		for _, call := range calls.pending {
			if call.outbound != nil {
				return true
			}
		}
		return false
	})
	step := proto.UpdateStep{Revision: offer.Revision}
	writeTestFrame(t, conn, proto.KindUpdatePrepared, "", step)
	job, _ := readTestFrame(t, conn)
	call, _ := readTestFrame(t, conn)
	if job.Type != proto.KindJobStart || call.Type != proto.KindToolCall {
		t.Fatalf("update overtook admitted work: %s, %s", job.Type, call.Type)
	}
	drain := readUpdateTestFrame(t, conn, proto.KindUpdateDrain).(*proto.UpdateStep)
	if drain.Revision != step.Revision {
		t.Fatalf("drain revision = %d, want %d", drain.Revision, step.Revision)
	}
	if err := start("blocked_job"); !errors.Is(err, ErrJobBusy) {
		t.Fatalf("job admitted during update drain: %v", err)
	}
	if result := cp.call(ctx, "pc", "read_file", nil); result.Meta == nil || result.Meta.Status != "busy" {
		t.Fatalf("call admitted during update drain: %+v", result)
	}
	// The Hub rejects a ready notification until the last durable job result
	// has been processed, even though the Agent has already received drain.
	writeTestFrame(t, conn, proto.KindUpdateReady, "", step)
	rejected := readUpdateTestFrame(t, conn, proto.KindUpdateReject).(*proto.UpdateReject)
	testutil.Requiref(t, rejected.Revision == step.Revision && rejected.Reason == "active_jobs", "ready with an outstanding job: %+v", rejected)
	result := proto.ToolResult{Result: device.Result{Value: "completed"}}
	writeTestFrame(t, conn, proto.KindJobResult, job.ID, result)
	ack, _ := readTestFrame(t, conn)
	testutil.Requiref(t, ack.Type == proto.KindJobResultAck && ack.ID == job.ID, "expected acknowledgement of persisted job result: %+v", ack)
	writeTestFrame(t, conn, proto.KindToolResult, call.ID, result)
	if got := receiveBefore(t, ctx, done, "call result missing"); got.IsError {
		t.Fatalf("admitted call failed during drain: %+v", got)
	}

	setUpdateTarget(t, cp, "pc", updateTestOffer(info, "v1.2.0"))
	next := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	step.Revision = next.Revision
	writeTestFrame(t, conn, proto.KindUpdatePrepared, "", step)
	readUpdateTestFrame(t, conn, proto.KindUpdateDrain)
	writerCtx, resumeWriter := context.WithCancel(ctx)
	defer resumeWriter()
	writerParked := make(chan struct{})
	if session := cp.registry.session("pc"); session == nil || !session.SendFrameSource(func() []byte {
		close(writerParked)
		<-writerCtx.Done()
		return nil
	}) {
		t.Fatal("could not park the writer before the commit frame")
	}
	receiveBefore(t, ctx, writerParked, "tunnel writer did not park")
	writeTestFrame(t, conn, proto.KindUpdateReady, "", step)
	await(t, func() bool {
		status := cp.LiveSnapshot()["pc"].Update
		return status != nil && status.Phase == UpdateCommitted
	})
	setUpdateTarget(t, cp, "pc", nil)
	row, err := cp.db.Device(t.Context(), "pc")
	if err != nil || row.AgentUpdate != nil {
		t.Fatalf("clearing the desired target after enqueue did not persist: %+v, %v", row.AgentUpdate, err)
	}
	resumeWriter()
	commit := readUpdateTestFrame(t, conn, proto.KindUpdateCommit).(*proto.UpdateStep)
	testutil.Requiref(t, *commit == step, "wrong commit revision: %+v", commit)
	if err := start("blocked_until_abort"); !errors.Is(err, ErrJobBusy) {
		t.Fatalf("clearing an already committed target reopened dispatch: %v", err)
	}
	writeTestFrame(t, conn, proto.KindUpdateAborted, "", proto.UpdateAborted{
		Revision: step.Revision, Stage: "activate", Reason: "activate_failed",
	})
	withdraw := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	if withdraw.Offer != nil || withdraw.Revision <= step.Revision {
		t.Fatalf("latest target missing after failed activation: %+v", withdraw)
	}
	if err := start("after_abort"); err != nil {
		t.Fatalf("dispatch remained blocked after failed activation: %v", err)
	}
}

func TestUpdateBarrierOnFullFIFOClosesWithoutWaiting(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	info := updateTestAgent("amd64")
	s := &Session{Channel: proto.NewChannel(ctx, nil), Device: DeviceRef{ID: "pc", Agent: info}}
	s.route.Open()
	c := &UpdateController{}
	s.update.revision, s.update.offer = 1, updateTestOffer(info, "v1.1.0")
	s.update.setStatus(UpdatePreparing, nil)
	frame, err := proto.Encode(proto.KindJobCancel, "queued_job", nil)
	testutil.NoError(t, err)
	for range cap(s.Outgoing) {
		testutil.Require(t, s.SendFrame(frame, nil), "failed to fill dispatch FIFO")
	}

	done := make(chan bool, 1)
	go func() {
		ok, _ := c.onPreparedLocked(s, proto.UpdateStep{Revision: s.update.revision})
		done <- ok
	}()
	if accepted := testutil.Receive(t, done, time.Second, "drain blocked behind the full FIFO"); accepted || s.route.CanDispatch() || len(s.Control) != 0 {
		t.Fatal("drain escaped the full dispatch FIFO or left dispatch open")
	}
	testutil.Receive(t, s.Ctx.Done(), time.Second, "full FIFO did not close the session")
}

func TestUpdateReadyRechecksPersistedSignaturesAndIgnoresStaleAbort(t *testing.T) {
	cp := testControlPlane(t, "pc")
	info := updateTestAgent("amd64")
	conn, _ := cp.registerUpdateAgent(t, "pc", info)
	first := updateTestOffer(info, "v1.1.0")
	material := make([]byte, 64)
	first.Signatures = []agentrelease.Signature{{
		KeyID: base64.RawURLEncoding.EncodeToString(make([]byte, 6)),
		Sig:   base64.RawURLEncoding.EncodeToString(material),
	}}
	setUpdateTarget(t, cp, "pc", first)
	initial := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	step := proto.UpdateStep{Revision: initial.Revision}
	writeTestFrame(t, conn, proto.KindUpdatePrepared, "", step)
	readUpdateTestFrame(t, conn, proto.KindUpdateDrain)

	next := *first
	material[0] = 1
	next.Signatures = []agentrelease.Signature{{
		KeyID: first.Signatures[0].KeyID, Sig: base64.RawURLEncoding.EncodeToString(material),
	}}
	// Simulate a target committed before its reconciliation notification.
	testutil.NoError(t, cp.db.SetTargetsForActor(t.Context(), map[string]*agentrelease.Offer{"pc": &next}, testGenerations(t, cp.db), cp.actor))
	writeTestFrame(t, conn, proto.KindUpdateReady, "", step)
	replacement := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	if replacement.Revision <= initial.Revision || !sameUpdate(replacement.Offer, &next) {
		t.Fatalf("commit did not observe the updated signature set: %+v", replacement)
	}
	writeTestFrame(t, conn, proto.KindUpdateAborted, "", proto.UpdateAborted{
		Revision: initial.Revision, Stage: "drain", Reason: "canceled",
	})
	writeTestFrame(t, conn, proto.KindUpdatePrepared, "", proto.UpdateStep{Revision: replacement.Revision})
	drain := readUpdateTestFrame(t, conn, proto.KindUpdateDrain).(*proto.UpdateStep)
	testutil.Requiref(t, drain.Revision == replacement.Revision, "stale abort affected the replacement: %+v", drain)
	status := cp.registry.Live("pc").Update
	testutil.Requiref(t, status != nil && status.LastAbort == nil, "stale failure became visible: %+v", status)
}

func TestUpdateAbortPublishesSanitizedStatusAndResumesQueuedConfig(t *testing.T) {
	cp := testControlPlane(t, "pc")
	info := updateTestAgent("amd64")
	conn, _ := cp.registerUpdateAgent(t, "pc", info)
	setUpdateTarget(t, cp, "pc", updateTestOffer(info, "v1.1.0"))
	offer := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	writeTestFrame(t, conn, proto.KindUpdatePrepared, "", proto.UpdateStep{Revision: offer.Revision})
	readUpdateTestFrame(t, conn, proto.KindUpdateDrain)
	actor := cp.actor
	snapshot, err := cp.config.ConfigSnapshotOwned(t.Context(), "pc", actor.UserID)
	testutil.NoError(t, err)
	outcome, err := cp.config.Publish(t.Context(), PublishRequest{
		DeviceID: "pc", ExpectedGeneration: snapshot.Generation, Actor: actor, ExpectedDesired: snapshot.DesiredVersion, ExpectedRevision: snapshot.StateRevision,
		Content: config.ManagedConfig{Workspace: "/home/pc"}, ConfirmEscalation: true,
	})
	if err != nil || outcome.Version == 0 || outcome.Status != ConfigStatusQueued {
		t.Fatalf("config did not remain queued while draining: %+v, %v", outcome, err)
	}
	writeTestFrame(t, conn, proto.KindUpdateAborted, "", proto.UpdateAborted{
		Revision: offer.Revision, Stage: "drain", Reason: "drain_timeout", Message: "read /home/private/config; token=value",
	})
	frame, payload := readTestFrame(t, conn)
	if frame.Type != proto.KindConfigSet {
		t.Fatalf("release of update barrier did not resume config: %s", frame.Type)
	}
	publication := payload.(*proto.ConfigPublish)
	if publication.ConfigVersion != outcome.Version {
		t.Fatalf("queued config version = %d, want %d", publication.ConfigVersion, outcome.Version)
	}
	ack := tunneltest.NewManaged("/home/pc").Apply(t.Context(), *publication)
	writeTestFrame(t, conn, proto.KindConfigAck, frame.ID, ack)
	await(t, func() bool {
		state, err := cp.db.ConfigState(t.Context(), "pc")
		return err == nil && state.AppliedVersion == publication.ConfigVersion
	})
	status := cp.registry.Live("pc").Update
	testutil.Requiref(t, status != nil && status.Phase == UpdateIdle && status.LastAbort != nil, "missing visible abort: %+v", status)
	failure := status.LastAbort
	if failure.Version != offer.Offer.Version || failure.Stage != "drain" || failure.Reason != "drain_timeout" ||
		failure.Message != "details redacted" || failure.At.IsZero() {
		t.Fatalf("unexpected failure snapshot: %+v", failure)
	}
	failure.Message = "mutation from caller"
	testutil.Require(t, cp.registry.Live("pc").Update.LastAbort.Message == "details redacted", "mutable failure escaped the live snapshot")
	setUpdateTarget(t, cp, "pc", updateTestOffer(info, "v1.2.0"))
	readUpdateTestFrame(t, conn, proto.KindUpdateOffer)
	await(t, func() bool {
		status := cp.registry.Live("pc").Update
		return status != nil && status.Phase == UpdatePreparing && status.LastAbort == nil
	})
}

func observeUpdateReconciliation(t *testing.T) (MetricsHooks, func(reconcileOutcome)) {
	t.Helper()
	outcomes := make(chan string, 8)
	return MetricsHooks{OnReconcile: func(kind, outcome string) {
			if kind == "update" {
				select {
				case outcomes <- outcome:
				case <-t.Context().Done():
				}
			}
		}}, func(want reconcileOutcome) {
			t.Helper()
			select {
			case outcome := <-outcomes:
				testutil.Requiref(t, outcome == string(want), "update reconciliation = %q, want %q", outcome, want)
			case <-time.After(5 * time.Second):
				t.Fatalf("update reconciliation did not report %q", want)
			}
		}
}

func TestExplicitSameTargetRetriesAfterAbort(t *testing.T) {
	metrics, awaitReconcile := observeUpdateReconciliation(t)
	cp := testControlPlaneWithOptions(t, Options{Logger: jobTestLogger(), Metrics: metrics}, "pc")
	info := updateTestAgent("amd64")
	conn, _ := cp.registerUpdateAgent(t, "pc", info)
	awaitReconcile(reconcileNoop)
	target := updateTestOffer(info, "v1.1.0")
	setUpdateTarget(t, cp, "pc", target)
	awaitReconcile(reconcileDelivered)
	initial := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	writeTestFrame(t, conn, proto.KindUpdateAborted, "", proto.UpdateAborted{
		Revision: initial.Revision, Stage: "prepare", Reason: "download_failed",
	})
	await(t, func() bool {
		status := cp.LiveSnapshot()["pc"].Update
		return status != nil && status.Phase == UpdateIdle && status.LastAbort != nil
	})
	cp.reconciler.Enqueue("pc")
	awaitReconcile(reconcileNoop)
	setUpdateTarget(t, cp, "pc", target)
	awaitReconcile(reconcileDelivered)
	retried := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	if retried.Revision <= initial.Revision || !sameUpdate(retried.Offer, target) {
		t.Fatalf("explicit retry did not start a new attempt: %+v", retried)
	}
	if status := cp.LiveSnapshot()["pc"].Update; status == nil || status.Phase != UpdatePreparing || status.LastAbort != nil {
		t.Fatalf("retry retained stale failure: %+v", status)
	}
	cp.reconciler.Enqueue("pc")
	awaitReconcile(reconcileNoop)
}

func TestOnlineUpdateRoundTripWithAgent(t *testing.T) {
	cp := testControlPlane(t, "pc")
	server := cp.serve()
	info := updateTestAgent("amd64")
	hooks := testUpdateHooks("pc")
	hooks.Info = info
	activated := make(chan struct{}, 1)
	hooks.Prepare = func(context.Context, agentrelease.Offer) (func() error, func(), error) {
		return func() error {
			activated <- struct{}{}
			return errors.New("simulated activation failure")
		}, func() {}, nil
	}
	executor := testExecutor(func(context.Context, string, json.RawMessage) device.Result {
		return device.Result{Value: "ok"}
	})
	startTestAgent(t, t.Context(), server.URL, "pc", cp.tokens["pc"], testRegistration("pc").Facts, executor, jobTestLogger(), hooks)
	await(t, func() bool { return cp.registry.Live("pc").Online })
	setUpdateTarget(t, cp, "pc", updateTestOffer(info, "v1.1.0"))
	testutil.Receive(t, activated, 5*time.Second, "actual Agent did not activate a committed update")
	await(t, func() bool {
		status := cp.registry.Live("pc").Update
		return status != nil && status.LastAbort != nil && status.LastAbort.Stage == "activate" &&
			status.LastAbort.Reason == "activate_failed"
	})
}
