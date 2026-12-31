package eventstream

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestEventBrokerScopesAndValidatesSignals(t *testing.T) {
	var broker Broker
	alice := subscribeTestStream(t, t.Context(), &broker, "alice", "first")
	otherSession := subscribeTestStream(t, t.Context(), &broker, "alice", "second")
	bob := subscribeTestStream(t, t.Context(), &broker, "bob", "first")
	t.Cleanup(broker.Close)

	for _, ev := range []Frame{
		{Name: "devices", Data: `{"deviceId":"pc","kind":"online"}`},
		{Name: "device_config", Data: `{"deviceId":"pc","stateRevision":7,"status":"applied"}`},
		{Name: "approvals", Data: `{"pendingCount":2,"delta":1}`},
		{Name: "jobs", Data: `{"jobId":"job_example","status":"running","lastSeq":42}`},
		{Name: "jobs", Data: `{"jobId":"job_example","status":"running","lastSeq":43,"progressOnly":true}`},
		{Name: "grants", Data: `{"grantId":"example","reason":"refresh_replay"}`},
		{Name: "grants", Data: `{"grantId":"example","reason":"code_replay"}`},
		{Name: "grants", Data: `{"grantId":"example","reason":"scope_updated"}`},
	} {
		broker.PublishUser("alice", Event{Name: ev.Name, Data: json.RawMessage(ev.Data)})
		requireBrokerEvent(t, alice, ev)
		requireBrokerEvent(t, otherSession, ev)
	}

	broker.PublishSession("alice", "first", Event{Name: "session", Data: json.RawMessage(`{"action":"sudo_updated","sudoUntil":"2026-12-09T09:10:00Z"}`)})
	requireBrokerEvent(t, alice, Frame{Name: "session", Data: `{"action":"sudo_updated","sudoUntil":"2026-12-09T09:10:00Z"}`})

	for _, ev := range []Event{
		{Name: "jobs", Data: json.RawMessage(`{"jobId":"job_example","status":"running","lastSeq":42,"result":"private"}`)},
		{Name: "approvals", Data: json.RawMessage(`{"pendingCount":2,"delta":1,"args":{}}`)},
		{Name: "device_config", Data: json.RawMessage(`{"deviceId":"pc","stateRevision":7,"status":"private"}`)},
		{Name: "devices", Data: json.RawMessage(`{"deviceId":"pc","kind":"online","Kind":"offline"}`)},
		{Name: "devices", Data: json.RawMessage(`{"deviceId":"pc\n","kind":"online"}`)},
		{Name: "ready", Data: json.RawMessage(`{}`)},
		{Name: "resync\nevent: ready", Data: json.RawMessage(`{}`)},
	} {
		broker.PublishUser("alice", ev)
	}
	broker.PublishAll(Event{Name: "devices", Data: json.RawMessage(`{"deviceId":"pc","kind":"online"}`)})
	broker.PublishSession("alice", "", Event{Name: "session", Data: json.RawMessage(revokedEvent.Data)})
	for _, sub := range []*Subscription{alice, otherSession, bob} {
		if ev, ok := sub.Next(); ok {
			t.Fatalf("unexpected event for %q: %+v", sub.userID, ev)
		}
	}

	broker.PublishAll(Event{Name: "resync", Data: json.RawMessage(`{}`)})
	for _, sub := range []*Subscription{alice, otherSession, bob} {
		requireBrokerEvent(t, sub, resyncEvent)
	}
	broker.SessionRevoked("alice", "first")
	requireBrokerEvent(t, alice, revokedEvent)
	if ev, ok := otherSession.Next(); ok {
		t.Fatalf("revocation reached another session: %+v", ev)
	}
}

func TestEventBrokerOverflowFoldsIntoResync(t *testing.T) {
	var dropped atomic.Int32
	broker := NewBroker(Hooks{OnDropped: func() { dropped.Add(1) }})
	t.Cleanup(broker.Close)
	sub := subscribeTestStream(t, t.Context(), broker, "alice", "first")
	ev := Event{Name: "jobs", Data: json.RawMessage(`{"jobId":"job_example","status":"running","lastSeq":42}`)}
	fillQueue := func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range queueSize + 2 {
				broker.PublishUser("alice", ev)
			}
		}()
		testutil.Receive(t, done, 3*time.Second, "publishing blocked on an undrained stream")
	}

	fillQueue()
	if got := dropped.Load(); got != queueSize+2 {
		t.Fatalf("dropped event hooks = %d, want %d", got, queueSize+2)
	}
	requireBrokerEvent(t, sub, resyncEvent)
	if ev, ok := sub.Next(); ok {
		t.Fatalf("stale event after resync: %+v", ev)
	}
	broker.PublishUser("alice", ev)
	requireBrokerEvent(t, sub, Frame{Name: ev.Name, Data: string(ev.Data)})

	fillQueue()
	broker.SessionRevoked("alice", "first")
	requireBrokerEvent(t, sub, revokedEvent)
	if ev, ok := sub.Next(); ok {
		t.Fatalf("event after revocation: %+v", ev)
	}
}

func TestEventBrokerRejectsExcessStreamsAndCloses(t *testing.T) {
	var active int
	broker := NewBroker(Hooks{OnStreamsDelta: func(n int) { active += n }})
	streams := []*Subscription{subscribeTestStream(t, t.Context(), broker, "bob", "")}
	if broker.AtStreamLimit("alice") || broker.AtStreamLimit("bob") || broker.AtStreamLimit("") {
		t.Fatal("unexpected stream limit before capacity")
	}
	for range streamsPerUser {
		streams = append(streams, subscribeTestStream(t, t.Context(), broker, "alice", ""))
	}
	if !broker.AtStreamLimit("alice") || broker.AtStreamLimit("bob") {
		t.Fatal("AtStreamLimit did not reflect per-user stream saturation")
	}
	if _, err := broker.Subscribe(t.Context(), "alice", "", 1); err != ErrStreamLimit || active != streamsPerUser+1 {
		t.Fatalf("excess stream: active=%d, error=%v", active, err)
	}
	for _, sub := range streams {
		if err := sub.ctx.Err(); err != nil {
			t.Fatalf("existing stream was cancelled: %v", err)
		}
	}
	broker.Close()
	if broker.AtStreamLimit("alice") {
		t.Fatal("closed broker reported stream limit")
	}
	broker.Close()
	if _, err := broker.Subscribe(t.Context(), "alice", "", 1); err != errBrokerClosed || active != 0 {
		t.Fatalf("closed broker: active=%d, error=%v", active, err)
	}
	for _, sub := range streams {
		testutil.Require(t, sub.ctx.Err() != nil, "Close did not cancel a stream")
		sub.Close()
	}
	testutil.Requiref(t, active == 0, "stream cleanup after Close changed the gauge: %d", active)
}

func subscribeTestStream(t *testing.T, ctx context.Context, broker *Broker, user, session string) *Subscription {
	t.Helper()
	sub, err := broker.Subscribe(ctx, user, session, 1)
	testutil.NoError(t, err)
	return sub
}

func requireBrokerEvent(t *testing.T, sub *Subscription, want Frame) {
	t.Helper()
	if got, ok := sub.Next(); !ok || got != want {
		t.Fatalf("event = %+v, present=%v, want %+v", got, ok, want)
	}
}
