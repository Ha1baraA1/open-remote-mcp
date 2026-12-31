package jobs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/coder/websocket"
)

func TestApprovedJobDoesNotStartInChangedWorkspace(t *testing.T) {
	db := openFlowStore(t)
	seedJobStore(t, db)
	ctx := testGrant(t, db, "approval workspace")
	call := device.CallInfoFrom(ctx)
	const id = "pc"
	token, err := db.CreateDeviceOwned(ctx, id, "workspace test", call.OwnerUserID)
	testutil.NoError(t, err)
	testutil.NoError(t, db.SetToolPolicies(ctx, id, map[string]string{"read_file": "ask"}))
	cp, logger := flowControlPlane(t, db)
	first := registerFlowAgent(t, cp, id, token, proto.JobInventory{})
	s := NewService(db, cp.JobBridge(), Config{Logger: logger, ScanInterval: time.Millisecond})
	cp.JobBridge().SetJobHandler(s)
	t.Cleanup(func() { cp.JobBridge().SetJobHandler(nil) })
	submitApproved := func(target device.ResolvedTarget) string {
		t.Helper()
		job, err := s.Submit(ctx, target, "read_file", json.RawMessage(`{"path":"fixture.txt"}`), 30, 0)
		if err != nil || job.Job.Status != store.JobPendingApproval {
			t.Fatalf("submit: %s, %v", job.Job.Status, err)
		}
		previews, err := s.PendingForUser(ctx, call.OwnerUserID)
		if err != nil || len(previews) != 1 || previews[0].ID != job.Job.ID ||
			previews[0].Scope != target.Info.ApprovalScope() || !previews[0].CredentialBound {
			t.Fatalf("stored approval scope does not match the original target: %+v, %v", previews, err)
		}
		testutil.NoError(t, s.ResolveApproval(ctx, call.OwnerUserID, job.Job.ID, true, device.ApprovalHuman))
		return job.Job.ID
	}
	stale := submitApproved(resolveFlowTarget(t, ctx, cp, id))
	testutil.NoError(t, first.CloseNow())
	waitForApprovalFlow(t, func() bool { return !cp.JobBridge().IsOnline(id) })
	second := registerFlowAgentWorkspace(t, cp, id, token, "/home/new-flow", proto.JobInventory{})
	fresh := submitApproved(resolveFlowTarget(t, ctx, cp, id))
	testutil.NoError(t, s.Start(ctx))
	defer s.Close()

	start := readFlowFrame(t, second, proto.KindJobStart, fresh).(*proto.JobStart)
	if start.ApprovalFingerprint != resolveFlowTarget(t, ctx, cp, id).Info.ApprovalScope().Fingerprint() {
		t.Fatal("job frame omitted the approved workspace binding")
	}
	job, err := db.GetJob(ctx, stale, false)
	if err != nil || job.Status != store.JobDenied || job.ErrorCode != "approval_context_changed" {
		t.Fatalf("old approval still eligible: %s %q %v", job.Status, job.ErrorCode, err)
	}
	writeFlowFrame(t, second, proto.KindJobResult, fresh, proto.ToolResult{Result: device.ApprovalScopeFailure()})
	readFlowFrame(t, second, proto.KindJobResultAck, fresh)
	job, err = db.GetJob(ctx, fresh, true)
	if err != nil || job.Status != store.JobDenied || job.ErrorCode != device.ApprovalContextChanged {
		t.Fatalf("executor's stale approval result did not settle the job: %s %q %v", job.Status, job.ErrorCode, err)
	}
}

func waitForApprovalFlow(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !ready() {
		select {
		case <-deadline.C:
			t.Fatal("approval flow did not converge")
		case <-tick.C:
		}
	}
}

func registerFlowAgentCapabilities(t *testing.T, cp *hub.ControlPlane, id, token string, caps []device.CapabilityManifest) *websocket.Conn {
	t.Helper()
	server := httptest.NewServer(cp.Handler())
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + proto.ConnectPath
	headers := http.Header{"X-Device-Id": {id}, "Authorization": {"Bearer " + token}}
	conn, response, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	conn.SetReadLimit(proto.MaxAgentMessage)
	writeFlowFrame(t, conn, proto.KindRegister, "", proto.Register{
		RegisterHead: proto.RegisterHead{
			Proto: proto.Version, DeviceID: id,
			Agent: agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		},
		HostEnv: proto.HostEnv{OSUser: "agent", InstanceID: "12345678-1234-4000-8000-123456789abc"},
		Facts: proto.HostFacts{
			ResolvedPaths: proto.ResolvedPaths{Workspace: "/home/flow", Shell: "/bin/sh"},
			Capabilities:  caps,
		},
		Config:  tunneltest.NewManaged("/home/flow").Current(),
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
	})
	ack := readFlowFrame(t, conn, proto.KindRegisterAck, "").(*proto.RegisterAck)
	if ack.Error != nil || ack.ConnID == 0 {
		t.Fatalf("registration failed: %+v", ack.Error)
	}
	waitForApprovalFlow(t, func() bool { return cp.JobBridge().IsOnline(id) })
	return conn
}

func TestAllowModeCapabilityJobContractDriftFencing(t *testing.T) {
	db := openFlowStore(t)
	seedJobStore(t, db)
	ctx := testGrant(t, db, "capability contract drift")
	call := device.CallInfoFrom(ctx)
	const id = "pc"
	token, err := db.CreateDeviceOwned(ctx, id, "capability test", call.OwnerUserID)
	testutil.NoError(t, err)
	testutil.NoError(t, db.SetToolPolicies(ctx, id, map[string]string{"cap.k3s_logs": "allow"}))

	hashV1 := strings.Repeat("a", 64)
	hashV2 := strings.Repeat("b", 64)
	capV1 := device.CapabilityManifest{
		Name:              "k3s_logs",
		Summary:           "Read pod logs",
		ParamsSummary:     []string{"pod"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":128}},"required":["pod"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 60,
		ContractHash:      hashV1,
	}
	cp, logger := flowControlPlane(t, db)
	agentConn := registerFlowAgentCapabilities(t, cp, id, token, []device.CapabilityManifest{capV1})
	s := NewService(db, cp.JobBridge(), Config{Logger: logger, ScanInterval: time.Hour})
	cp.JobBridge().SetJobHandler(s)
	t.Cleanup(func() { cp.JobBridge().SetJobHandler(nil) })

	// Path 1: allow-mode capability receives ApprovalContextChanged from Agent -> stays JobDenied/approval_context_changed.
	target := resolveFlowTarget(t, ctx, cp, id)
	submitted, err := s.Submit(ctx, target, "cap.k3s_logs", json.RawMessage(`{"contract_hash":"`+hashV1+`","arguments":{"pod":"api-0"}}`), 30, 0)
	testutil.NoError(t, err)
	testutil.Requiref(t, submitted.Job.Status == store.JobQueued, "submitted status = %s", submitted.Job.Status)

	stop, err := s.dispatch(ctx, submitted.Job)
	testutil.Requiref(t, !stop && err == nil, "dispatch allow capability: stop=%v err=%v", stop, err)
	_ = readFlowFrame(t, agentConn, proto.KindJobStart, submitted.Job.ID).(*proto.JobStart)
	writeFlowFrame(t, agentConn, proto.KindJobResult, submitted.Job.ID, proto.ToolResult{
		Result: device.StatusFailure(device.ApprovalContextChanged, "capability binary or protected file changed on host"),
	})
	readFlowFrame(t, agentConn, proto.KindJobResultAck, submitted.Job.ID)

	settled, err := db.GetJob(ctx, submitted.Job.ID, true)
	if err != nil || settled.Status != store.JobDenied || settled.ErrorCode != device.ApprovalContextChanged {
		t.Fatalf("allow-mode capability drift settlement = (%s, %q, %v), want (%s, %q)",
			settled.Status, settled.ErrorCode, err, store.JobDenied, device.ApprovalContextChanged)
	}

	// Path 2: JobBridge detects contract_hash drift after claim -> JobStartApprovalChangedUnsent -> JobDenied/approval_context_changed.
	drifted, err := s.Submit(ctx, target, "cap.k3s_logs", json.RawMessage(`{"contract_hash":"`+hashV1+`","arguments":{"pod":"api-1"}}`), 30, 0)
	testutil.NoError(t, err)
	var terminates int
	s.db = &hookStore{
		jobStore: db,
		startJob: func(ctx context.Context, jobID, deviceID string, max int) (store.Job, error) {
			started, err := db.StartJob(ctx, jobID, deviceID, max)
			if err == nil {
				// Simulate live session manifest differing from the claimed job payload.
				started.ArgsJSON = json.RawMessage(`{"contract_hash":"` + hashV2 + `","arguments":{"pod":"api-1"}}`)
			}
			return started, err
		},
		terminateJob: func(ctx context.Context, jobID string, term store.JobTermination) (store.Job, bool, error) {
			terminates++
			return db.TerminateJob(ctx, jobID, term)
		},
	}
	stop, err = s.dispatch(ctx, drifted.Job)
	testutil.Requiref(t, !stop && err == nil, "drifted bridge dispatch: stop=%v err=%v", stop, err)
	testutil.Requiref(t, terminates == 1, "expected exactly 1 unsent compensation terminate, got %d", terminates)

	denied, err := db.GetJob(ctx, drifted.Job.ID, false)
	if err != nil || denied.Status != store.JobDenied || denied.ErrorCode != device.ApprovalContextChanged || denied.StartedAt != nil {
		t.Fatalf("bridge drift compensation = (%+v, %v), want denied/%s with nil started_at",
			denied, err, device.ApprovalContextChanged)
	}
}
