package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestLargestEscapedTextWriteFitsTransportBudgets(t *testing.T) {
	args, err := json.Marshal(map[string]string{"path": strings.Repeat("x", device.MaxHostPathLength), "content": "", "if_revision": "r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	testutil.NoError(t, err)
	encoded, err := proto.Encode(proto.KindToolCall, strings.Repeat("i", 128), proto.ToolCall{
		Name: "write_file", Args: args,
		Trace: proto.CallTrace{RequestID: strings.Repeat("r", proto.MaxAuditIDLength), GrantID: strings.Repeat("g", proto.MaxAuditIDLength)},
	})
	testutil.NoError(t, err)
	escaped, err := json.Marshal("<")
	testutil.NoError(t, err)
	// '<' is valid file content that JSON expands to six bytes.
	expansion := (len(escaped) - 2) * limits.TextWriteBytes
	if len(args)+expansion > proto.MaxArguments || len(encoded)+expansion > proto.MaxAgentMessage || len(encoded)+expansion > limits.MCPRequestBytes {
		t.Fatal("a maximum-size escaped text write cannot cross the transport")
	}
}

func TestLargeEscapedArgumentsAndUTF8ResultSurviveTunnel(t *testing.T) {
	cp := testControlPlane(t, "pc")
	peer := cp.connect(t, "pc")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	args, err := json.Marshal(map[string]string{"path": "large.txt", "content": strings.Repeat("<", 1<<20)})
	testutil.NoError(t, err)
	if len(args) <= 4<<20 {
		t.Fatal("fixture must exceed four MiB after escaping")
	}
	results := cp.callAsync(ctx, "pc", "write_file", args)
	env, payload, err := readHubFrame(ctx, peer)
	call, ok := payload.(*proto.ToolCall)
	if err != nil || env.Type != proto.KindToolCall || !ok {
		t.Fatalf("large call was not forwarded: type=%q err=%v", env.Type, err)
	}
	testutil.Require(t, string(call.Args) == string(args), "large arguments changed in transit")
	content := strings.Repeat("大文本", 30<<10)
	exit := 0
	answer := device.Result{
		Value: map[string]any{"content": content},
		Meta:  &device.ResultMeta{ExitCode: &exit},
	}
	writeTestFrame(t, peer, proto.KindToolResult, env.ID, proto.ToolResult{Result: answer})
	result := <-results
	got := jsonValue(t, result)
	body, _ := got["content"].(string)
	if body != content || got["device"] != "pc" || result.Meta == nil ||
		result.Meta.ExitCode == nil || *result.Meta.ExitCode != 0 || result.Meta.Truncated {
		t.Fatalf("large result was lost or truncated: content_bytes=%d device=%v meta=%+v", len(body), got["device"], result.Meta)
	}
}

func TestBoundedLargeResultPreservesUTF8AndMetadata(t *testing.T) {
	content := strings.Repeat("<界", proto.MaxResultMessage/9+1024)
	exit := 17
	payload, frame, err := proto.EncodeToolResult(proto.KindToolResult, "large", device.Result{
		Value: map[string]any{"content": content, "device": "pc", "path": "large.txt"},
		Meta:  &device.ResultMeta{ExitCode: &exit},
	}, nil)
	if err != nil || !json.Valid(frame) || len(frame) > proto.MaxResultMessage || len(frame) > proto.MaxHubMessage {
		t.Fatalf("bounded result is invalid or oversized: bytes=%d err=%v", len(frame), err)
	}
	got := jsonValue(t, payload.Result)
	preview, ok := got["content"].(string)
	meta := payload.Result.Meta
	if !ok || !utf8.ValidString(preview) || len(preview) >= len(content) || meta == nil || !meta.Truncated ||
		meta.ExitCode == nil || *meta.ExitCode != 17 || got["device"] != "pc" || got["path"] != "large.txt" {
		t.Fatalf("truncation lost UTF-8 or metadata: preview_bytes=%d meta=%+v device=%v path=%v", len(preview), meta, got["device"], got["path"])
	}
}

type gatedListener struct {
	net.Listener
	started chan struct{}
	release chan struct{}
	unblock func()
	once    sync.Once
}

func (cp *hubFixture) gatedServer(t *testing.T) (*gatedListener, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(cp.Handler())
	listener := &gatedListener{Listener: srv.Listener, started: make(chan struct{}), release: make(chan struct{})}
	listener.unblock = sync.OnceFunc(func() { close(listener.release) })
	srv.Listener = listener
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(listener.unblock)
	return listener, srv.URL
}

func (l *gatedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &gatedConn{Conn: conn, listener: l}, nil
}

type gatedConn struct {
	net.Conn
	listener *gatedListener
	written  int
}

func (c *gatedConn) Write(p []byte) (int, error) {
	c.written += len(p)
	if c.written > 1<<20 {
		c.listener.once.Do(func() {
			close(c.listener.started)
			<-c.listener.release
		})
	}
	return c.Conn.Write(p)
}

func TestSlowWritePrioritizesControlsAndSkipsQueuedCancellation(t *testing.T) {
	cp := testControlPlane(t, "pc")
	listener, url := cp.gatedServer(t)
	peer := connectTestAgent(t, cp, url, "pc", cp.tokens["pc"])
	connection := cp.registry.session("pc")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	largeArgs, err := json.Marshal(map[string]any{"path": "large.txt", "content": strings.Repeat("x", 6<<20), "if_absent": true})
	testutil.NoError(t, err)
	firstCtx, cancelFirst := context.WithCancel(ctx)
	defer cancelFirst()
	firstResult := cp.callAsync(firstCtx, "pc", "write_file", largeArgs)
	receiveBefore(t, ctx, listener.started, "large write did not start")

	secondCtx, cancelSecond := context.WithCancel(ctx)
	defer cancelSecond()
	secondResult := cp.callAsync(secondCtx, "pc", "write_file", json.RawMessage(`{"path":"cancelled","content":"skip","if_absent":true}`))
	await(t, func() bool { return len(connection.Outgoing) == 1 })
	cancelSecond()
	if result := receiveBefore(t, ctx, secondResult, "queued cancellation did not return"); jsonValue(t, result)["status"] != "cancelled" {
		t.Fatalf("unexpected second result: %+v", result)
	}

	thirdResult := cp.callAsync(ctx, "pc", "read_file", json.RawMessage(`{"path":"next"}`))
	await(t, func() bool { return len(connection.Outgoing) == 2 })
	ping, err := proto.Encode(proto.KindPing, "", nil)
	testutil.Requiref(t, err == nil && connection.Send(ctx, ping), "ping was not queued: %v", err)
	cancelFirst()
	if result := receiveBefore(t, ctx, firstResult, "in-flight cancellation did not return"); jsonValue(t, result)["status"] != device.StatusExecutionOutcomeUnknown {
		t.Fatalf("unexpected first result: %+v", result)
	}

	listener.unblock()
	got, payload, err := readHubFrame(ctx, peer)
	call, ok := payload.(*proto.ToolCall)
	if err != nil || got.Type != proto.KindToolCall || !ok || call.Name != "write_file" {
		t.Fatalf("large call did not survive slow write: type=%q err=%v", got.Type, err)
	}
	firstID := got.ID
	if got, _, err = readHubFrame(ctx, peer); err != nil || got.Type != proto.KindToolCancel || got.ID != firstID {
		t.Fatalf("in-flight cancellation did not follow its call: type=%s id=%s (%v)", got.Type, got.ID, err)
	}
	if got, _, err = readHubFrame(ctx, peer); err != nil || got.Type != proto.KindPing {
		t.Fatalf("ping did not precede queued data: type=%s (%v)", got.Type, err)
	}
	got, payload, err = readHubFrame(ctx, peer)
	call, ok = payload.(*proto.ToolCall)
	if err != nil || got.Type != proto.KindToolCall || !ok || string(call.Args) != `{"path":"next"}` {
		t.Fatalf("cancelled queued call was not skipped: type=%s (%v)", got.Type, err)
	}
	connection.calls.mu.Lock()
	pending := len(connection.calls.pending)
	connection.calls.mu.Unlock()
	testutil.Requiref(t, pending == 2, "skipped call did not release capacity: %d calls pending", pending)
	answer := proto.ToolResult{Result: device.Result{Value: "done"}}
	for _, id := range []string{firstID, got.ID} {
		writeTestFrame(t, peer, proto.KindToolResult, id, answer)
	}
	if result := receiveBefore(t, ctx, thirdResult, "next call did not complete"); result.IsError || result.Value == nil {
		t.Fatalf("next call did not complete: %+v", result)
	}
	connection.calls.mu.Lock()
	pending = len(connection.calls.pending)
	connection.calls.mu.Unlock()
	testutil.Requiref(t, pending == 0, "completed calls retained capacity: %d calls pending", pending)
}

func TestReplacementDoesNotWaitForOldSocketWrite(t *testing.T) {
	cp := testControlPlane(t, "pc")
	listener, url := cp.gatedServer(t)
	_ = connectTestAgent(t, cp, url, "pc", cp.tokens["pc"])
	original := cp.registry.Live("pc")

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	largeArgs, err := json.Marshal(map[string]string{"content": strings.Repeat("x", 3<<20)})
	testutil.NoError(t, err)
	callDone := cp.callAsync(ctx, "pc", "write_file", largeArgs)
	receiveBefore(t, ctx, listener.started, "old socket write did not start")
	_ = connectTestAgent(t, cp, url, "pc", cp.tokens["pc"])
	if live := cp.registry.Live("pc"); !live.Online || live.Epoch <= original.Epoch {
		t.Fatalf("replacement did not become online while old socket was closing: %+v", live)
	}
	if result := receiveBefore(t, ctx, callDone, "old call was not cancelled"); !result.IsError {
		t.Fatalf("old call did not fail on replacement: %+v", result)
	}
}

func TestAgentWaitsForOldExecutionsBeforeReconnecting(t *testing.T) {
	cp := testControlPlane(t, "pc")
	srv := cp.serve()
	started := make(chan struct{})
	cancelled := make(chan struct{})
	finish := make(chan struct{})
	exited := make(chan struct{})
	type retryEvent struct {
		beforeExit bool
		delay      time.Duration
	}
	retries := make(chan retryEvent, 1)
	var release sync.Once
	defer release.Do(func() { close(finish) })
	agentCtx, stopAgent := context.WithCancel(t.Context())
	defer stopAgent()
	agentDone := make(chan error, 1)
	executor := testExecutor(func(ctx context.Context, _ string, _ json.RawMessage) device.Result {
		defer close(exited)
		close(started)
		<-ctx.Done()
		close(cancelled)
		<-finish
		return device.Failure(ctx.Err().Error())
	})
	go func() {
		options := agent.RunOptions{ReconnectWait: func(ctx context.Context, delay time.Duration) error {
			event := retryEvent{delay: delay}
			select {
			case <-exited:
			default:
				event.beforeExit = true
			}
			select {
			case retries <- event:
			default:
			}
			return ctx.Err()
		}}
		agentDone <- agent.RunWithOptions(agentCtx, agentURL(srv.URL), "pc", cp.tokens["pc"], testRegistration("pc").Facts, executor, jobTestLogger(), testUpdateHooks("pc"), options)
	}()
	await(t, func() bool { return cp.registry.Live("pc").Online })
	callDone := cp.callAsync(t.Context(), "pc", "run_command", nil)
	testutil.Receive(t, started, 5*time.Second, "old execution did not start")
	cp.registry.session("pc").Close()
	testutil.Receive(t, cancelled, 5*time.Second, "old execution was not cancelled on disconnect")
	testutil.Receive(t, callDone, 5*time.Second, "disconnected call did not return")
	select {
	case err := <-agentDone:
		t.Fatalf("agent exited while an old execution was draining: %v", err)
	default:
	}
	testutil.Require(t, !cp.registry.Live("pc").Online, "agent reconnected before the old execution stopped")
	release.Do(func() { close(finish) })
	retry := testutil.Receive(t, retries, 5*time.Second, "agent did not retry after the old execution stopped")
	testutil.Require(t, !retry.beforeExit, "agent attempted to reconnect before the old execution stopped")
	if retry.delay < time.Second || retry.delay > 1250*time.Millisecond {
		t.Fatalf("first retry delay = %v, want 1s plus up to 25%% jitter", retry.delay)
	}
	await(t, func() bool { return cp.registry.Live("pc").Online })
	stopAgent()
	if err := testutil.Receive(t, agentDone, 5*time.Second, "agent did not stop"); !errors.Is(err, context.Canceled) {
		t.Fatalf("agent exit: %v", err)
	}
}
