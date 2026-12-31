package hub

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest/ws"
	"github.com/coder/websocket"
)

func newExchangePipe(t *testing.T) (*Session, *websocket.Conn) {
	t.Helper()
	hub, peer := ws.Pipe(t)
	hub.SetReadLimit(proto.MaxHubMessage)
	session := &Session{Channel: proto.NewChannel(t.Context(), hub)}
	session.route.Open()
	server := &Server{}
	session.StartLoops(func() { server.heartbeat(session) })
	t.Cleanup(func() {
		peer.CloseNow()
		session.Close()
		session.Wait()
	})
	return session, peer
}

func TestControlAckSurvivesSlowResultOnWire(t *testing.T) {
	content := (config.ManagedConfig{Workspace: "/home/pc"}).Normalize()
	publication := proto.ConfigPublish{ConfigVersion: 1, BaseHash: content.Hash(), ConfigSchema: config.ManagedSchema, ContentHash: content.Hash(), Content: content}
	configReply := proto.ConfigAck{Result: proto.ConfigRejected, State: testConfigReport("pc").State}
	configExchange := func(s *Session) *Exchange[proto.ConfigAck] { return &s.config.exchange }
	for _, foreground := range []bool{true, false} {
		name := "background configuration"
		var wait time.Duration
		if foreground {
			name = "foreground configuration"
			wait = proto.ConfigApplyTimeout + 5*time.Second
		}
		t.Run(name, func(t *testing.T) {
			checkSlowResultAck(t, configExchange, proto.KindConfigSet, publication, proto.KindConfigAck, configReply, wait)
		})
	}
	t.Run("runtime settings", func(t *testing.T) {
		reply := proto.RuntimeAck{State: &proto.RuntimeState{LogOutput: "stdout", Debug: true}, IsolatedPaths: []string{"/control"}}
		checkSlowResultAck(t, func(s *Session) *Exchange[proto.RuntimeAck] { return &s.runtime.exchange },
			proto.KindRuntimeSet, proto.RuntimeSet{LogOutput: "stdout", Debug: true}, proto.KindRuntimeAck, reply, proto.AgentRuntimeTimeout)
	})
}

func checkSlowResultAck[T any](t *testing.T, exchange func(*Session) *Exchange[T], kind proto.Kind, request any, replyKind proto.Kind, reply T, wait time.Duration) {
	t.Helper()
	_, base, err := proto.EncodeToolResult(proto.KindToolResult, "slow-result", device.Result{Value: ""}, nil)
	testutil.NoError(t, err)
	_, result, err := proto.EncodeToolResult(proto.KindToolResult, "slow-result", device.Result{
		Value: strings.Repeat("x", proto.MaxResultMessage-len(base)),
	}, nil)
	if err != nil || len(result) != proto.MaxResultMessage {
		t.Fatalf("maximum result frame: %d bytes, %v", len(result), err)
	}
	synctest.Test(t, func(t *testing.T) {
		s, peer := newExchangePipe(t)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		x := exchange(s)
		call, err := x.Begin(s.Ctx, s, kind, request)
		testutil.NoError(t, err)
		env, _, err := readHubFrame(ctx, peer)
		if err != nil || env.Type != kind {
			t.Fatalf("control request: %s, %v", env.Type, err)
		}
		go func() {
			for {
				if _, _, err := readHubFrame(ctx, peer); err != nil {
					return
				}
			}
		}()
		accepted := make(chan error, 1)
		go func() {
			first, _, err := s.Read()
			if err != nil || first.Type != proto.KindToolResult {
				accepted <- errors.New("large result did not reach the Hub")
				return
			}
			ack, _, err := s.Read()
			if err != nil || ack.Type != replyKind {
				accepted <- errors.New("control ACK did not reach the Hub")
				return
			}
			payload, err := ack.DecodePayload(proto.SideAgent)
			if err != nil || !x.Complete(ack.ID, *payload.(*T), nil) {
				accepted <- errors.New("control ACK could not confirm the exchange")
				return
			}
			accepted <- nil
		}()

		waited := make(chan error, 1)
		if wait > 0 {
			requestCtx, cancelRequest := context.WithTimeout(ctx, wait)
			defer cancelRequest()
			go func() {
				_, err := call.Wait(requestCtx)
				waited <- err
			}()
		}
		writer, err := peer.Writer(ctx, websocket.MessageText)
		testutil.NoError(t, err)
		for remaining := result; len(remaining) != 0; {
			chunk := min(len(remaining), 128<<10)
			if _, err := writer.Write(remaining[:chunk]); err != nil {
				t.Fatalf("control ACK expiry interrupted a legal result with %d bytes remaining: %v", len(remaining), err)
			}
			remaining = remaining[chunk:]
			time.Sleep(time.Second)
		}
		testutil.NoError(t, writer.Close())
		if wait > 0 && !errors.Is(<-waited, ErrExchangeUnconfirmed) {
			t.Fatal("foreground waiter did not return an unconfirmed outcome within its budget")
		}
		frame, err := proto.Encode(replyKind, env.ID, reply)
		testutil.NoError(t, err)
		if err := peer.Write(ctx, websocket.MessageText, frame); err != nil {
			t.Fatalf("write late control ACK: %v", err)
		}
		if err := <-accepted; err != nil {
			t.Fatal(err)
		}
		if _, err := call.Wait(ctx); err != nil || s.Ctx.Err() != nil {
			t.Fatalf("successful confirmation lost the session: %v, %v", err, s.Ctx.Err())
		}
	})
}

func TestMissingControlAckStillClosesSession(t *testing.T) {
	pong, err := proto.Encode(proto.KindPong, "", nil)
	testutil.NoError(t, err)
	_, unrelated, err := proto.EncodeToolResult(proto.KindToolResult, "other-request", device.Result{Value: strings.Repeat("x", 2048)}, nil)
	testutil.NoError(t, err)
	for _, tc := range []struct {
		name  string
		frame []byte
		close time.Duration
	}{
		{"heartbeats only", pong, 45 * time.Second},
		{"continual unrelated data", unrelated, 150 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, peer := newExchangePipe(t)
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
				defer cancel()
				started := time.Now()
				call, err := s.runtime.exchange.Begin(s.Ctx, s, proto.KindRuntimeSet, proto.RuntimeSet{Reset: true})
				testutil.NoError(t, err)
				if env, _, err := readHubFrame(ctx, peer); err != nil || env.Type != proto.KindRuntimeSet {
					t.Fatalf("runtime request: %s, %v", env.Type, err)
				}
				s.Go(func() {
					for {
						if _, _, err := s.Read(); err != nil {
							return
						}
					}
				})
				for {
					env, _, err := readHubFrame(ctx, peer)
					if err != nil {
						var closed websocket.CloseError
						if elapsed := time.Since(started); elapsed != tc.close || !errors.As(err, &closed) || closed.Reason != "agent_sync_timeout" {
							t.Fatalf("missing ACK closed after %v, want %v and agent_sync_timeout: %v", elapsed, tc.close, err)
						}
						break
					}
					if env.Type != proto.KindPing {
						t.Fatalf("heartbeat frame: %s", env.Type)
					}
					testutil.NoError(t, peer.Write(ctx, websocket.MessageText, tc.frame))
				}
				if _, err := call.Wait(ctx); !errors.Is(err, ErrExchangeUnconfirmed) {
					t.Fatalf("lost control ACK: %v", err)
				}
			})
		})
	}
}

func TestRuntimeWriterChecksCancellationBeforeWait(t *testing.T) {
	cp := testControlPlane(t, "pc")
	listener, url := cp.gatedServer(t)
	peer := connectTestAgent(t, cp, url, "pc", cp.tokens["pc"])
	owner := cp.identity.OwnerUserID
	initial := awaitTestRuntime(t, cp, owner, "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	large := json.RawMessage(`{"content":"` + strings.Repeat("x", 2<<20) + `"}`)
	result := cp.callAsync(ctx, "pc", "write_file", large)
	receiveBefore(t, ctx, listener.started, "preceding frame did not reach the blocked writer")
	requestCtx, cancelRequest := context.WithCancel(ctx)
	defer cancelRequest()
	call, _, err := cp.runtime.beginOwned(requestCtx, "pc", initial.Revision, RuntimeChange{LogOutput: new("stdout"), Debug: new(true)}, cp.actor)
	testutil.NoError(t, err)
	cancelRequest()
	marker := cp.callAsync(ctx, "pc", "read_file", json.RawMessage(`{"path":"marker"}`))
	listener.unblock()
	first, _ := readTestFrame(t, peer)
	if first.Type != proto.KindToolCall {
		t.Fatalf("preceding call: %q", first.Type)
	}
	second, body := readTestFrame(t, peer)
	if second.Type != proto.KindToolCall || body.(*proto.ToolCall).Name != "read_file" {
		t.Fatalf("canceled mutation was written before its waiter ran: %q", second.Type)
	}
	if _, err := call.Wait(requestCtx); !errors.Is(err, ErrExchangeUnavailable) {
		t.Fatalf("skipped write has uncertain outcome: %v", err)
	}
	writeTestFrame(t, peer, proto.KindToolResult, first.ID, proto.ToolResult{Result: device.Result{Value: "ok"}})
	writeTestFrame(t, peer, proto.KindToolResult, second.ID, proto.ToolResult{Result: device.Result{Value: "ok"}})
	for _, done := range []<-chan device.Result{result, marker} {
		if got := receiveBefore(t, ctx, done, "tool calls did not continue on the same connection"); got.IsError {
			t.Fatalf("tool result: %+v", got)
		}
	}
}
