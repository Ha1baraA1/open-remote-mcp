package agent

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestAgentCommandSessionsReleasePendingOnDisconnect(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  proto.Kind
		start func(*agentConnection, chan struct{}, *atomic.Int32) (func(string, bool) bool, *atomic.Int32)
	}{
		{
			name: "configuration", kind: proto.KindConfigAck,
			start: func(c *agentConnection, started chan struct{}, applied *atomic.Int32) (func(string, bool) bool, *atomic.Int32) {
				publish, current := commandTestConfig()
				session := newAgentConfigSession(c, &AgentConfigHooks{
					Current: func() proto.AgentConfigReport { return proto.AgentConfigReport{State: current} },
					Apply: func(ctx context.Context, _ proto.ConfigPublish) proto.ConfigAck {
						if applied.Add(1) == 1 {
							close(started)
						}
						<-ctx.Done()
						return proto.ConfigAck{Result: proto.ConfigUnavailable, State: current}
					},
				})
				return func(id string, updating bool) bool {
					return session.enqueue(id, &publish, updating)
				}, &c.configPending
			},
		},
		{
			name: "runtime", kind: proto.KindRuntimeAck,
			start: func(c *agentConnection, started chan struct{}, applied *atomic.Int32) (func(string, bool) bool, *atomic.Int32) {
				session := newAgentRuntimeSession(c, &AgentRuntimeHooks{Apply: func(ctx context.Context, _ proto.RuntimeSet) (proto.RuntimeState, []string, error) {
					if applied.Add(1) == 1 {
						close(started)
					}
					<-ctx.Done()
					return proto.RuntimeState{}, nil, ctx.Err()
				}})
				return func(id string, updating bool) bool {
					return session.enqueue(id, &proto.RuntimeSet{Reset: true}, updating)
				}, &c.runtimePending
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCommandTestConnection(t)
			started := make(chan struct{})
			var applied atomic.Int32
			enqueue, pending := tc.start(c, started, &applied)
			testutil.Require(t, enqueue("first", false), "failed to enqueue first command")
			select {
			case <-started:
			case <-c.Ctx.Done():
				t.Fatal("connection closed before command started")
			}
			testutil.Require(t, enqueue("queued", false) && enqueue("busy", false) && enqueue("draining", true), "failed to enqueue or reject subsequent command")
			for _, id := range []string{"busy", "draining"} {
				payload := readCommandAck(t, c, tc.kind, id)
				if tc.kind == proto.KindConfigAck {
					ack := payload.(*proto.ConfigAck)
					want := proto.ConfigBusy
					if id == "draining" {
						want = proto.ConfigUnavailable
					}
					if ack.Result != want || ack.State.Effective.Workspace != "/workspace" || ack.AppliedPaths != nil {
						t.Fatalf("unexpected config acknowledgement for %s: %+v", id, ack)
					}
				} else {
					ack := payload.(*proto.RuntimeAck)
					testutil.Requiref(t, ack.Error != nil && ack.Error.Code == "unavailable" && ack.State == nil, "unexpected runtime acknowledgement for %s: %+v", id, ack)
				}
			}
			if got := pending.Load(); got != 2 {
				t.Fatalf("pending before disconnect = %d, want 2", got)
			}
			c.Cancel()
			c.Wait()
			if got := pending.Load(); got != 0 {
				t.Fatalf("pending after disconnect = %d, want 0", got)
			}
			if got := applied.Load(); got != 1 {
				t.Fatalf("applied %d commands after disconnect, want 1", got)
			}
			testutil.Require(t, !enqueue("after", false) && pending.Load() == 0, "command was accepted after disconnect")
		})
	}
}

func TestAgentCommandQueueStopRacesEnqueue(t *testing.T) {
	for range 256 {
		var pending atomic.Int32
		queue := newAgentCommandQueue[proto.RuntimeSet](t.Context(), &pending)
		start := make(chan struct{})
		var done sync.WaitGroup
		done.Go(func() {
			<-start
			queue.enqueue("command", proto.RuntimeSet{Reset: true})
		})
		done.Go(func() {
			<-start
			queue.stop()
		})
		close(start)
		done.Wait()
		if got := pending.Load(); got != 0 || len(queue.messages) != 0 {
			t.Fatalf("queue stopped with pending=%d and %d messages", got, len(queue.messages))
		}
		testutil.Require(t, !queue.enqueue("late", proto.RuntimeSet{Reset: true}) && pending.Load() == 0, "stopped queue accepted a command")
	}
}

func TestAgentConfigurationReconnectsOnInvalidApplyAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*proto.ConfigAck)
	}{
		{"missing paths", func(ack *proto.ConfigAck) { ack.AppliedPaths = nil }},
		{"different version", func(ack *proto.ConfigAck) { ack.State.ConfigVersion++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCommandTestConnection(t)
			publish, state := commandTestConfig()
			state.ManagedState, state.ConfigVersion = proto.ManagedOK, publish.ConfigVersion
			ack := proto.ConfigAck{Result: proto.ConfigOK, State: state,
				AppliedPaths: &proto.ResolvedPaths{Workspace: "/workspace", Shell: "/bin/sh"}}
			tc.change(&ack)
			session := newAgentConfigSession(c, &AgentConfigHooks{
				Apply: func(context.Context, proto.ConfigPublish) proto.ConfigAck { return ack },
			})
			testutil.Require(t, session.enqueue("apply", &publish, false), "configuration command was not accepted")
			select {
			case <-c.Ctx.Done():
				reason, err := proto.ClassifyReadDisconnect(c.Channel, nil, "", c.Ctx.Err())
				testutil.Requiref(t, reason == "protocol_error", "unexpected disconnect after invalid configuration acknowledgement: %s (%v)", reason, err)
			case out := <-c.Control:
				t.Fatalf("invalid application acknowledgement was queued: %s", out.Frame)
			}
			c.Wait()
			if got := c.configPending.Load(); got != 0 {
				t.Fatalf("closed connection has %d pending configurations", got)
			}
		})
	}
}

func TestAgentConfigurationQueuesSnapshotBeforeNewerAppliedState(t *testing.T) {
	c := newCommandTestConnection(t)
	publish, current := commandTestConfig()
	applied := current
	applied.ManagedState, applied.ConfigVersion = proto.ManagedOK, publish.ConfigVersion

	observed, allowReply, ackReady := make(chan struct{}), make(chan struct{}), make(chan struct{})
	session := newAgentConfigSession(c, &AgentConfigHooks{
		Apply: func(ctx context.Context, _ proto.ConfigPublish) proto.ConfigAck {
			select {
			case <-observed:
			case <-ctx.Done():
			}
			close(ackReady)
			return proto.ConfigAck{Result: proto.ConfigOK, State: applied,
				AppliedPaths: &proto.ResolvedPaths{Workspace: "/workspace", Shell: "/bin/sh"}}
		},
		Current: func() proto.AgentConfigReport {
			close(observed)
			select {
			case <-allowReply:
			case <-c.Ctx.Done():
			}
			return proto.AgentConfigReport{State: current}
		},
	})
	testutil.Require(t, session.enqueue("apply", &publish, false), "configuration was not queued")
	replied := make(chan bool, 1)
	go func() { replied <- session.enqueue("draining", &publish, true) }()
	<-ackReady
	select {
	case out := <-c.Control:
		t.Fatalf("applied acknowledgement passed the older snapshot: %s", out.Frame)
	case <-time.After(25 * time.Millisecond):
	}
	close(allowReply)
	testutil.Require(t, <-replied, "draining acknowledgement was not queued")
	first := readCommandAck(t, c, proto.KindConfigAck, "draining").(*proto.ConfigAck)
	second := readCommandAck(t, c, proto.KindConfigAck, "apply").(*proto.ConfigAck)
	if first.State.ConfigVersion != current.ConfigVersion || second.State.ConfigVersion != publish.ConfigVersion {
		t.Fatalf("unexpected configuration versions in acknowledgement order: %d, %d", first.State.ConfigVersion, second.State.ConfigVersion)
	}
}

func TestAgentRuntimeRejectsForeignPathAndThenResets(t *testing.T) {
	c := newCommandTestConnection(t)
	state := proto.RuntimeState{LogOutput: "file", LogDirectory: "/logs", LogFile: "/logs/agent.log"}
	applied := make(chan proto.RuntimeSet, 1)
	session := newAgentRuntimeSession(c, &AgentRuntimeHooks{
		Apply: func(_ context.Context, requested proto.RuntimeSet) (proto.RuntimeState, []string, error) {
			applied <- requested
			return state, []string{"/control", "/logs"}, nil
		},
	})
	foreign := proto.RuntimeSet{LogOutput: "file", LogDirectory: `C:\logs`}
	frame, err := proto.Encode(proto.KindRuntimeSet, "foreign", foreign)
	testutil.NoError(t, err)
	env, payload, err := proto.Decode(frame, proto.SideHub)
	testutil.Requiref(t, err == nil && session.enqueue(env.ID, payload.(*proto.RuntimeSet), false), "runtime command failed at session boundary: %v", err)
	rejected := readCommandAck(t, c, proto.KindRuntimeAck, "foreign").(*proto.RuntimeAck)
	if rejected.Error == nil || rejected.Error.Code != "rejected" || c.runtimePending.Load() != 0 {
		t.Fatalf("unexpected foreign-platform path acknowledgement: %+v", rejected)
	}
	testutil.Require(t, session.enqueue("reset", &proto.RuntimeSet{Reset: true}, false), "runtime reset command was not accepted")
	ack := readCommandAck(t, c, proto.KindRuntimeAck, "reset").(*proto.RuntimeAck)
	if requested := <-applied; !requested.Reset || ack.State == nil || *ack.State != state ||
		len(ack.IsolatedPaths) != 2 || ack.IsolatedPaths[1] != "/logs" {
		t.Fatalf("unexpected runtime reset acknowledgement: %+v", ack)
	}
}

func newCommandTestConnection(t *testing.T) *agentConnection {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	c := &agentConnection{Channel: proto.NewChannel(ctx, nil), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	t.Cleanup(func() {
		cancel()
		c.Close()
		c.Wait()
	})
	return c
}

func commandTestConfig() (proto.ConfigPublish, proto.AgentConfigState) {
	cfg := config.ManagedConfig{Workspace: "/workspace"}.Normalize()
	return proto.ConfigPublish{ConfigVersion: 1, BaseHash: cfg.Hash(), ConfigSchema: config.ManagedSchema, ContentHash: cfg.Hash(), Content: cfg},
		proto.AgentConfigState{ManagedState: proto.ManagedAbsent, ContentHash: cfg.Hash(), Effective: cfg.Report()}
}

func readCommandAck(t *testing.T, c *agentConnection, kind proto.Kind, id string) any {
	t.Helper()
	select {
	case out := <-c.Control:
		envelope, payload, err := proto.Decode(out.Frame, proto.SideAgent)
		if err != nil || envelope.Type != kind || envelope.ID != id {
			t.Fatalf("unexpected acknowledgement %q: %v", out.Frame, err)
		}
		return payload
	case <-c.Ctx.Done():
		t.Fatal("connection closed before acknowledgement")
	}
	return nil
}
