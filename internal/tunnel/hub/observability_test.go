package hub

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestRejectedCallsHaveNoRemoteReply(t *testing.T) {
	tests := []struct {
		name   string
		status string
		modify func(context.Context, *Session, *device.ResolvedTarget) (context.Context, string, json.RawMessage)
	}{
		{"cancelled", "cancelled", func(ctx context.Context, _ *Session, _ *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			ctx, cancel := context.WithCancel(ctx)
			cancel()
			return ctx, "read_file", nil
		}},
		{"deadline", "timeout", func(ctx context.Context, _ *Session, _ *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			ctx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
			defer cancel()
			return ctx, "read_file", nil
		}},
		{"invalid target", "denied", func(ctx context.Context, _ *Session, target *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			target.TokenHash = ""
			return ctx, "read_file", nil
		}},
		{"invalid name", "invalid", func(ctx context.Context, _ *Session, _ *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			return ctx, "bad tool name", nil
		}},
		{"offline", "offline", func(ctx context.Context, s *Session, _ *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			s.Cancel()
			return ctx, "read_file", nil
		}},
		{"credentials changed", "denied", func(ctx context.Context, _ *Session, target *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			target.TokenHash = "old-token"
			return ctx, "read_file", nil
		}},
		{"connection changed", "denied", func(ctx context.Context, _ *Session, target *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			target.Generation++
			return ctx, "read_file", nil
		}},
		{"tool disabled", "denied", func(ctx context.Context, s *Session, _ *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			info := s.routingInfo()
			info.Deny = []string{"read_file"}
			s.info.Store(&info)
			return ctx, "read_file", nil
		}},
		{"approval context changed", device.ApprovalContextChanged, func(ctx context.Context, _ *Session, target *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			target.ApprovalFingerprint = "outdated"
			return ctx, "read_file", nil
		}},
		{"device draining", "busy", func(ctx context.Context, s *Session, _ *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			s.route.Drain()
			return ctx, "read_file", nil
		}},
		{"call slots full", "busy", func(ctx context.Context, s *Session, _ *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			for range proto.MaxCalls {
				s.calls.reserve()
			}
			return ctx, "read_file", nil
		}},
		{"invalid arguments", "invalid", func(ctx context.Context, _ *Session, _ *device.ResolvedTarget) (context.Context, string, json.RawMessage) {
			return ctx, "read_file", json.RawMessage(`[]`)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bridge, s, target := isolatedJobBridge(t, device.Info{})
			catalog := &DeviceCatalog{registry: bridge.registry, gates: bridge.gates}
			ctx := device.WithCallInfo(t.Context(), device.CallInfo{
				OwnerUserID: target.OwnerUserID, RequestID: "request", GrantID: "grant",
			})
			ctx, name, args := tc.modify(ctx, s, &target)
			got := catalog.Call(ctx, target, name, args)
			requireCallStatus(t, got.Result, tc.status)
			if got.ReceivedReply || got.ConnID != 0 || len(s.Outgoing) != 0 {
				t.Fatalf("rejection reached the Agent: %+v", got)
			}
		})
	}
}

func TestAgentErrorReplyPreservesExecutionStats(t *testing.T) {
	cp := testControlPlane(t, "pc")
	agent := cp.connect(t, "pc")
	ctx := device.WithCallInfo(t.Context(), cp.identity)
	target := catalogTarget(t, cp, cp.identity.OwnerUserID, "pc")
	done := make(chan device.CallResult, 1)
	go func() { done <- cp.catalog.Call(ctx, target, "run_command", nil) }()
	call, _ := readTestFrame(t, agent)
	zero := int64(0)
	writeTestFrame(t, agent, proto.KindToolResult, call.ID, proto.ToolResult{
		Result: device.StatusFailure("disconnected", "executor error"), Stats: &proto.ExecStats{ExecMs: 20, ProcessMs: &zero},
	})
	got := awaitJobEvent(t, done)
	requireCallStatus(t, got.Result, "disconnected")
	if !got.ReceivedReply || got.ExecMS == nil || *got.ExecMS != 20 || got.ProcessMS == nil || *got.ProcessMS != 0 {
		t.Fatalf("real error reply lost its stats: %+v", got)
	}
}

func TestCallForwardsOnlyApprovedFingerprint(t *testing.T) {
	cp := testControlPlane(t, "pc")
	agent := cp.connect(t, "pc")
	ctx := device.WithCallInfo(t.Context(), cp.identity)
	target := catalogTarget(t, cp, cp.identity.OwnerUserID, "pc")
	for _, fingerprint := range []string{"", target.Info.ApprovalScope().Fingerprint()} {
		target.ApprovalFingerprint = fingerprint
		done := make(chan device.CallResult, 1)
		go func() { done <- cp.catalog.Call(ctx, target, "read_file", nil) }()
		frame, payload := readTestFrame(t, agent)
		call, ok := payload.(*proto.ToolCall)
		if frame.Type != proto.KindToolCall || !ok || call.ApprovalFingerprint != fingerprint {
			t.Fatalf("unexpected call frame: %+v / %+v", frame, payload)
		}
		writeTestFrame(t, agent, proto.KindToolResult, frame.ID, proto.ToolResult{Result: device.ApprovalScopeFailure()})
		got := awaitJobEvent(t, done)
		requireCallStatus(t, got.Result, device.ApprovalContextChanged)
		testutil.Require(t, got.ReceivedReply, "Agent error was reported as a Hub rejection")
	}
}

func TestExecutionStatsBounds(t *testing.T) {
	negative, zero, twelve, tooLarge := int64(-1), int64(0), int64(12), int64(21)
	for _, tc := range []struct {
		name  string
		stats *proto.ExecStats
		sync  bool
		job   bool
	}{
		{"nil", nil, false, false},
		{"valid zero", &proto.ExecStats{ExecMs: 0, ProcessMs: &zero}, true, true},
		{"valid process", &proto.ExecStats{ExecMs: 20, ProcessMs: &twelve}, true, true},
		{"negative exec", &proto.ExecStats{ExecMs: -1}, false, false},
		{"negative process", &proto.ExecStats{ExecMs: 20, ProcessMs: &negative}, false, false},
		{"process exceeds exec", &proto.ExecStats{ExecMs: 20, ProcessMs: &tooLarge}, false, false},
		{"sync exceeds deadline", &proto.ExecStats{ExecMs: 160_001}, false, true},
		{"job exceeds deadline", &proto.ExecStats{ExecMs: int64(limits.JobMaxTimeoutSeconds+30)*1000 + 1}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := boundedSyncExecStats(tc.stats) != nil; got != tc.sync {
				t.Errorf("sync accepted = %t, want %t", got, tc.sync)
			}
			if got := boundedExecStats(tc.stats) != nil; got != tc.job {
				t.Errorf("job accepted = %t, want %t", got, tc.job)
			}
		})
	}
}

func TestHeartbeatSnapshotAndRTT(t *testing.T) {
	rtts := make(chan time.Duration, 4)
	cp := testControlPlaneWithOptions(t, Options{Logger: jobTestLogger(), Metrics: MetricsHooks{
		OnHeartbeatRTT: func(rtt time.Duration) { rtts <- rtt },
	}}, "pc")
	agent := cp.connect(t, "pc")
	session := cp.registry.session("pc")
	// Avoid the pre-existing once-per-minute last_seen/credential maintenance.
	session.lastTouch.Store(time.Now().Add(time.Minute).UnixNano())
	owner := cp.identity.OwnerUserID
	before, err := cp.db.DeviceOwned(t.Context(), "pc", owner)
	testutil.NoError(t, err)
	ping, err := proto.Encode(proto.KindPing, "", nil)
	testutil.NoError(t, err)
	sendPing := func() {
		t.Helper()
		testutil.Require(t, session.queueHeartbeat(ping), "could not queue heartbeat")
		env, _ := readTestFrame(t, agent)
		if env.Type != proto.KindPing {
			t.Fatalf("expected ping, got %s", env.Type)
		}
	}

	// Old agents still acknowledge the heartbeat and contribute RTT, without
	// manufacturing a runtime snapshot.
	sendPing()
	writeTestFrame(t, agent, proto.KindPong, "", nil)
	if rtt := awaitJobEvent(t, rtts); rtt < 0 {
		t.Fatalf("negative RTT: %s", rtt)
	}
	if got := cp.registry.Live("pc").Telemetry; got != nil {
		t.Fatalf("empty pong created a snapshot: %+v", got)
	}

	stats := proto.HeartbeatStats{UptimeSec: 42, MemBytes: 12_000, MemLimitBytes: 24_000,
		Goroutines: 10, ActiveCalls: 3, ActiveJobs: 2, PendingResults: 4, PendingResultBytes: 600}
	sendPing()
	writeTestFrame(t, agent, proto.KindPong, "", stats)
	if rtt := awaitJobEvent(t, rtts); rtt < 0 {
		t.Fatalf("negative RTT: %s", rtt)
	}
	got := cp.registry.Live("pc").Telemetry
	if got == nil || got.HeartbeatStats != stats || got.LastHeartbeatAt.IsZero() || got.RTTMs < 0 {
		t.Fatalf("heartbeat snapshot = %+v", got)
	}
	got.ActiveCalls = 99
	if again := cp.registry.Live("pc").Telemetry; again.ActiveCalls != stats.ActiveCalls {
		t.Fatalf("snapshot was not copied: %+v", again)
	}
	if all := cp.AgentHeartbeatStats(); len(all) != 1 || all[0] != stats {
		t.Fatalf("active snapshots = %+v", all)
	}
	after, err := cp.db.DeviceOwned(t.Context(), "pc", owner)
	if err != nil || before.LastSeenAt == nil || after.LastSeenAt == nil || !before.LastSeenAt.Equal(*after.LastSeenAt) {
		t.Fatalf("snapshot unexpectedly changed persisted last_seen: %v -> %v (%v)", before.LastSeenAt, after.LastSeenAt, err)
	}
	testutil.NoError(t, cp.db.Close())
	stats.ActiveCalls = 7
	sendPing()
	writeTestFrame(t, agent, proto.KindPong, "", stats)
	awaitJobEvent(t, rtts)
	if got := cp.registry.Live("pc").Telemetry; got == nil || got.HeartbeatStats != stats {
		t.Fatalf("snapshot did not update with the database unavailable: %+v", got)
	}
	session.Cancel()
	testutil.Require(t, cp.registry.Live("pc").Telemetry == nil && len(cp.AgentHeartbeatStats()) == 0, "disconnected session exposed stale telemetry")
}

func TestHeartbeatCorrelatesOutstandingPingsInOrder(t *testing.T) {
	s := &Session{Channel: proto.NewChannel(t.Context(), nil)}
	defer s.Cancel()
	testutil.Require(t, s.queueHeartbeat([]byte("ping")) && s.queueHeartbeat([]byte("ping")), "heartbeat queue rejected a ping")
	if len(s.Control) != 2 {
		t.Fatalf("queued %d pings, want two", len(s.Control))
	}
	stats := &proto.HeartbeatStats{ActiveCalls: 4}
	if _, matched := s.recordHeartbeat(time.Now(), stats); matched || s.heartbeatInfo.Load() != nil {
		t.Fatal("pong matched a ping before the writer started it")
	}
	first, second := <-s.Control, <-s.Control
	first.FrameSource()
	second.FrameSource()
	if _, matched := s.recordHeartbeat(time.Now(), stats); !matched {
		t.Fatal("first pong did not match the first ping")
	}
	if _, matched := s.recordHeartbeat(time.Now(), stats); !matched {
		t.Fatal("second pong did not match the second ping")
	}
	if _, matched := s.recordHeartbeat(time.Now(), stats); matched {
		t.Fatal("unmatched pong was counted")
	}
	for range 33 {
		testutil.Require(t, s.queueHeartbeat([]byte("ping")), "could not enqueue ping")
		(<-s.Control).FrameSource()
	}
	if len(s.pingSent) != 32 || s.pingUntracked != 1 {
		t.Fatalf("unbounded pending pings: tracked=%d untracked=%d", len(s.pingSent), s.pingUntracked)
	}
	now := time.Now().Add(time.Second)
	for range 32 {
		if _, matched := s.recordHeartbeat(now, stats); !matched {
			t.Fatal("tracked ping did not produce an RTT")
		}
	}
	lastRTT := s.heartbeatInfo.Load().RTTMs
	stats.ActiveCalls++
	if _, matched := s.recordHeartbeat(now.Add(time.Second), stats); matched {
		t.Fatal("overflowed ping sequence produced a misleading RTT")
	}
	if got := s.heartbeatInfo.Load(); got.RTTMs != lastRTT || got.HeartbeatStats != *stats {
		t.Fatalf("overflowed ping should refresh stats but retain RTT %d: %+v", lastRTT, got)
	}
	testutil.Require(t, s.queueHeartbeat([]byte("ping")), "could not enqueue ping after backlog cleared")
	(<-s.Control).FrameSource()
	if _, matched := s.recordHeartbeat(time.Now(), stats); !matched {
		t.Fatal("RTT measurement did not resume after backlog cleared")
	}
}
