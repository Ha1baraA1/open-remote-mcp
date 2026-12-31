package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest/ws"
	"github.com/coder/websocket"
)

const (
	pipeAgentURL   = "ws://example.test" + proto.ConnectPath
	testAgentToken = "super-secret-bearer-token-xyz"
)

func testStopReconnect(context.Context, time.Duration) error { return context.Canceled }

type testExecutor func(context.Context, device.ExecRequest) device.Result

func (f testExecutor) Execute(ctx context.Context, req device.ExecRequest) device.Result {
	return f(ctx, req)
}

var noToolResult = testExecutor(func(context.Context, device.ExecRequest) device.Result { return device.Result{} })

func jobTestLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func callConnection(t *testing.T, logger *slog.Logger, executor device.Executor) *agentConnection {
	c := &agentConnection{
		Channel: proto.NewChannel(t.Context(), nil), deviceID: "pc", slots: make(chan struct{}, proto.MaxCalls),
		active: make(map[string]context.CancelFunc), log: logger, executor: executor,
	}
	t.Cleanup(func() {
		c.Cancel()
		c.calls.Wait()
	})
	return c
}

func (c *agentConnection) finishCall(writeErr error) []byte {
	item := <-c.Outgoing
	item.Done <- writeErr
	c.calls.Wait()
	return item.Frame
}

func testHostFacts(workspace, shell string) proto.HostFacts {
	return proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: workspace, Shell: shell}}
}

func testUpdateHooks(id string) AgentUpdateHooks {
	managed := tunneltest.NewManaged("/home/test/dev")
	return AgentUpdateHooks{
		Info:    agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		HostEnv: proto.HostEnv{Hostname: id, OSUser: "test", InstanceID: "00000000-0000-4000-8000-000000000001"},
		Config:  &AgentConfigHooks{Current: managed.Current, Apply: managed.Apply},
		Runtime: &AgentRuntimeHooks{
			Current: func() (proto.RuntimeBoot, []string) {
				return proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}}, []string{"/protected"}
			},
			Apply: func(_ context.Context, req proto.RuntimeSet) (proto.RuntimeState, []string, error) {
				return proto.RuntimeState{Debug: req.Debug, LogOutput: "stdout"}, []string{"/protected"}, nil
			},
		},
		Confirm: func(context.Context) error { return nil },
		UpdateStatus: func(_ context.Context, _ time.Time, change func(*agentconfig.AgentLocalStatus) error) error {
			return change(&agentconfig.AgentLocalStatus{})
		},
	}
}

// testHub drives a real Agent over a pipe (also usable with synctest) or TCP.
// Each accept reads registration and leaves the timing of the ACK to the test.
type testHub struct {
	t        *testing.T
	ctx      context.Context
	cancel   context.CancelFunc
	accepted chan *websocket.Conn
	peer     *websocket.Conn
	done     chan struct{}
	err      error
}

func newTestHub(t *testing.T) *testHub {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	return &testHub{t: t, ctx: ctx, cancel: cancel, accepted: make(chan *websocket.Conn, 1), done: make(chan struct{})}
}

func startPipeAgent(t *testing.T, hooks AgentUpdateHooks, executor device.Executor, log *slog.Logger, options RunOptions) *testHub {
	h := newTestHub(t)
	options.httpClient = &http.Client{Transport: ws.Transport(h.accepted)}
	if options.ReconnectWait == nil {
		options.ReconnectWait = testStopReconnect
	}
	h.start(pipeAgentURL, testHostFacts("/home/pc", "/bin/sh"), hooks, executor, log, options)
	return h
}

func startTCPAgent(t *testing.T, hooks AgentUpdateHooks, executor device.Executor, options RunOptions) *testHub {
	h := newTestHub(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		select {
		case h.accepted <- conn:
			<-h.ctx.Done()
		case <-h.ctx.Done():
		}
	}))
	t.Cleanup(server.Close)
	url := "ws" + strings.TrimPrefix(server.URL, "http") + proto.ConnectPath
	h.start(url, testHostFacts("/home/test/dev", "/bin/sh"), hooks, executor, jobTestLogger(), options)
	return h
}

func (h *testHub) start(url string, facts proto.HostFacts, hooks AgentUpdateHooks, executor device.Executor, log *slog.Logger, options RunOptions) {
	go func() {
		defer close(h.done)
		h.err = RunWithOptions(h.ctx, url, "pc", testAgentToken, facts, executor, log, hooks, options)
	}()
	h.t.Cleanup(func() {
		h.cancel()
		select {
		case <-h.done:
		case <-time.After(5 * time.Second):
			h.t.Error("agent did not stop after cancellation")
		}
	})
}

func (h *testHub) accept() *proto.Register {
	h.t.Helper()
	select {
	case h.peer = <-h.accepted:
	case <-h.done:
		h.t.Fatalf("agent stopped before registration: %v", h.err)
	case <-h.ctx.Done():
		h.t.Fatal(h.ctx.Err())
	}
	conn := h.peer
	h.t.Cleanup(func() { _ = conn.CloseNow() })
	return h.read(proto.KindRegister, "").(*proto.Register)
}

func (h *testHub) wait() {
	h.t.Helper()
	select {
	case <-h.done:
		if !errors.Is(h.err, context.Canceled) {
			h.t.Fatalf("agent returned %v", h.err)
		}
	case <-time.After(5 * time.Second):
		h.t.Fatal("agent did not stop")
	}
}

func (h *testHub) write(kind proto.Kind, id string, payload any) {
	h.t.Helper()
	frame, err := proto.Encode(kind, id, payload)
	if err == nil {
		err = h.peer.Write(h.ctx, websocket.MessageText, frame)
	}
	if err != nil {
		h.t.Fatalf("write %s: %v", kind, err)
	}
}

func (h *testHub) ack(connID uint64) {
	h.t.Helper()
	h.write(proto.KindRegisterAck, "", proto.RegisterAck{Proto: proto.Version, ConnID: connID})
}

func (h *testHub) read(kind proto.Kind, id string) any {
	h.t.Helper()
	message, raw, err := h.peer.Read(h.ctx)
	if err != nil || message != websocket.MessageText {
		h.t.Fatalf("reading %s: got message %v, err=%v", kind, message, err)
	}
	env, payload, err := proto.Decode(raw, proto.SideAgent)
	if err != nil || env.Type != kind || env.ID != id {
		h.t.Fatalf("expected %s %q, got %s %q, err=%v", kind, id, env.Type, env.ID, err)
	}
	return payload
}

func (h *testHub) ping() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.ctx, time.Second)
	defer cancel()
	heartbeat := testHub{t: h.t, ctx: ctx, peer: h.peer}
	heartbeat.write(proto.KindPing, "", nil)
	heartbeat.read(proto.KindPong, "")
}

func waitSignal[T any](t *testing.T, ctx context.Context, signal <-chan T) T {
	t.Helper()
	select {
	case v := <-signal:
		return v
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		var zero T
		return zero
	}
}
