package jobs

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/coder/websocket"
)

// Each allowed operation opens one store transaction. The nil embedding makes
// an extra job-store operation in a hot path fail the test.
type flowJobStore struct {
	jobStore
	store                      *store.Store
	creates, starts, completes atomic.Int32
}

func (s *flowJobStore) CreateJob(ctx context.Context, job store.Job, opt store.JobCreateOptions) (store.Job, device.PolicyDecision, error) {
	s.creates.Add(1)
	return s.store.CreateJob(ctx, job, opt)
}

func (s *flowJobStore) StartJob(ctx context.Context, id, deviceID string, maxPerDevice int) (store.Job, error) {
	s.starts.Add(1)
	return s.store.StartJob(ctx, id, deviceID, maxPerDevice)
}

func (s *flowJobStore) CompleteJob(ctx context.Context, id string, completion store.JobCompletion) (store.Job, bool, error) {
	s.completes.Add(1)
	return s.store.CompleteJob(ctx, id, completion)
}

func (s *flowJobStore) assertCalls(t *testing.T, creates, starts, completes int32) {
	t.Helper()
	got := [3]int32{s.creates.Load(), s.starts.Load(), s.completes.Load()}
	want := [3]int32{creates, starts, completes}
	testutil.Requiref(t, got == want, "store calls (CreateJob, StartJob, CompleteJob) = %v, want %v", got, want)
}

func TestJobFlowUsesOneStoreTransactionPerStep(t *testing.T) {
	db := openFlowStore(t)
	user, err := db.BootstrapAdmin(t.Context(), store.User{Username: "subject", DisplayName: "Subject", PasswordHash: "test"})
	testutil.NoError(t, err)
	const deviceID = "pc"
	token, err := db.CreateDeviceOwned(t.Context(), deviceID, "flow test", user.ID)
	testutil.NoError(t, err)
	access, _, err := db.CreateAccessToken(t.Context(), store.CreateAccessTokenInput{
		Name: "flow test", OwnerUserID: user.ID, ExpectedUserEpoch: user.TokenEpoch,
		DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	call := device.CallInfo{
		OwnerUserID: user.ID, UserEpoch: user.TokenEpoch, TokenEpoch: access.Epoch,
		ClientID: store.PATClientPrefix + access.ID, GrantID: access.GrantID, AuthType: "pat", RequestID: "jobs-flow",
		DeviceScope: access.DeviceScope,
	}
	ctx := device.WithCallInfo(t.Context(), call)

	cp, logger := flowControlPlane(t, db)
	conn := registerFlowAgent(t, cp, deviceID, token, proto.JobInventory{})
	target := resolveFlowTarget(t, ctx, cp, deviceID)
	counted := &flowJobStore{store: db}
	service := NewService(db, cp.JobBridge(), Config{Logger: logger, MaxJobsPerDevice: 1})
	service.db = counted
	cp.JobBridge().SetJobHandler(service)
	t.Cleanup(func() { cp.JobBridge().SetJobHandler(nil) })

	args := json.RawMessage(`{"path":"ignored-by-test-agent"}`)
	for i, revoke := range []bool{false, true} {
		completed := int32(i)
		view, err := service.Submit(ctx, target, "read_file", args, 30, 0)
		if err != nil || view.Job.Status != store.JobQueued {
			t.Fatalf("submit status = %s, error = %v", view.Job.Status, err)
		}
		counted.assertCalls(t, completed+1, completed, completed)
		if stop, err := service.dispatch(ctx, view.Job); stop || err != nil {
			t.Fatalf("dispatch stop = %v, error = %v", stop, err)
		}
		start := readFlowFrame(t, conn, proto.KindJobStart, view.Job.ID).(*proto.JobStart)
		if start.Name != "read_file" || start.TimeoutSeconds != 30 || string(start.Args) != string(args) ||
			start.Trace != (proto.CallTrace{RequestID: call.RequestID, GrantID: call.GrantID}) {
			t.Fatalf("start frame did not carry the job's inputs and trace")
		}
		counted.assertCalls(t, completed+1, completed+1, completed)

		if revoke {
			testutil.NoError(t, db.RevokeUserTokens(ctx, user.ID))
		}
		writeFlowFrame(t, conn, proto.KindJobResult, view.Job.ID, proto.ToolResult{
			Result: device.Result{Value: map[string]string{"content": "job output"}},
		})
		readFlowFrame(t, conn, proto.KindJobResultAck, view.Job.ID)
		counted.assertCalls(t, completed+1, completed+1, completed+1)

		job, err := db.GetJob(ctx, view.Job.ID, true)
		testutil.NoError(t, err)
		if revoke {
			if job.Status != store.JobCancelled || job.ErrorCode != "revoked" || len(job.ResultJSON) != 0 {
				t.Fatalf("revoked result status = %s, code = %s, result bytes = %d", job.Status, job.ErrorCode, len(job.ResultJSON))
			}
		} else if job.Status != store.JobSucceeded || !strings.Contains(string(job.ResultJSON), `"content":"job output"`) {
			t.Fatalf("acknowledged result was not persisted: %s", job.Status)
		}
	}
}

func openFlowStore(t *testing.T) *store.Store {
	t.Helper()
	db := storetest.Open(t)
	ring, err := secretbox.NewKeyring(make([]byte, 32))
	testutil.NoError(t, err)
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(t.Context(), ring))
	return db
}

func flowControlPlane(t *testing.T, db *store.Store) (*hub.ControlPlane, *slog.Logger) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cp, err := hub.New(hub.Options{DB: db, Logger: logger})
	testutil.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := cp.Close(ctx); err != nil {
			t.Errorf("close control plane: %v", err)
		}
	})
	return cp, logger
}

func resolveFlowTarget(t *testing.T, ctx context.Context, cp *hub.ControlPlane, id string) device.ResolvedTarget {
	t.Helper()
	resolved := device.NewResolver(cp.Catalog()).Resolve(ctx, device.CallInfoFrom(ctx), id, device.ResolveOptions{RequireOnline: true})
	if resolved.Failure != nil || resolved.Target.Generation == 0 {
		t.Fatalf("could not resolve live agent %s: %v", id, resolved.Failure)
	}
	return resolved.Target
}

func registerFlowAgent(t *testing.T, cp *hub.ControlPlane, id, token string, jobs proto.JobInventory) *websocket.Conn {
	t.Helper()
	return registerFlowAgentWorkspace(t, cp, id, token, "/home/flow", jobs)
}

func registerFlowAgentWorkspace(t *testing.T, cp *hub.ControlPlane, id, token, workspace string, jobs proto.JobInventory) *websocket.Conn {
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
		Facts:   proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: workspace, Shell: "/bin/sh"}},
		Config:  tunneltest.NewManaged(workspace).Current(),
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
		Jobs:    jobs,
	})
	ack := readFlowFrame(t, conn, proto.KindRegisterAck, "").(*proto.RegisterAck)
	if ack.Error != nil || ack.ConnID == 0 {
		t.Fatalf("registration failed: %+v", ack.Error)
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	// The registration ACK is written before the connection is published.
	for !cp.JobBridge().IsOnline(id) {
		select {
		case <-ctx.Done():
			t.Fatal("registered connection was not published")
		case <-ticker.C:
		}
	}
	return conn
}

func writeFlowFrame(t *testing.T, conn *websocket.Conn, kind proto.Kind, id string, payload any) {
	t.Helper()
	frame, err := proto.Encode(kind, id, payload)
	testutil.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	testutil.NoError(t, conn.Write(ctx, websocket.MessageText, frame))
}

func readFlowFrame(t *testing.T, conn *websocket.Conn, kind proto.Kind, id string) any {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	typ, frame, err := conn.Read(ctx)
	testutil.NoError(t, err)
	env, payload, err := proto.Decode(frame, proto.SideHub)
	if err != nil || typ != websocket.MessageText || env.Type != kind || env.ID != id {
		t.Fatalf("frame = %s %q, want %s %q: %v", env.Type, env.ID, kind, id, err)
	}
	return payload
}
