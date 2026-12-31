package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func TestRuntimeLogFallbackUpdatesTheLiveSnapshot(t *testing.T) {
	type update struct{ owner, deviceID string }
	updates := make(chan update, 4)
	cp := testControlPlaneWithOptions(t, Options{
		OnUpdateEvent: func(owner, id string) { updates <- update{owner, id} },
	}, "pc")
	server := cp.serve()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const subprotocol = "ha1bara-remote-mcp.runtime-status"
	conn, _, err := websocket.Dial(ctx, agentURL(server.URL), &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": {"Bearer " + cp.tokens["pc"]},
			"X-Device-Id":   {"pc"},
		},
		Subprotocols: []string{subprotocol},
	})
	testutil.NoError(t, err)
	defer conn.CloseNow()
	registration := testRegistration("pc")
	registration.IsolatedPaths = []string{"/state", "/logs"}
	registration.Runtime = proto.RuntimeBoot{
		RuntimeState:        proto.RuntimeState{Debug: true, LogOutput: "file", LogDirectory: "/logs", LogFile: "/logs/first.log"},
		DefaultLogDirectory: "/default-logs",
	}
	writeTestFrame(t, conn, proto.KindRegister, "", registration)
	env, payload := readTestFrame(t, conn)
	ack, ok := payload.(*proto.RegisterAck)
	if env.Type != proto.KindRegisterAck || !ok || ack.Error != nil {
		t.Fatalf("registration acknowledgement: %s %+v", env.Type, payload)
	}
	owner := cp.identity.OwnerUserID
	before := awaitTestRuntime(t, cp, owner, "")
	testutil.Requiref(t, before.State == registration.Runtime.RuntimeState, "initial runtime = %+v", before)
	testutil.NoError(t, conn.Write(ctx, websocket.MessageText, []byte(`{"type":"runtime.log_fallback"}`)))
	if got := receiveBefore(t, ctx, updates, "fallback did not notify the owning Console"); got != (update{owner, "pc"}) {
		t.Fatalf("runtime update = %+v", got)
	}
	after := awaitTestRuntime(t, cp, owner, before.Revision)
	if conn.Subprotocol() != subprotocol || !after.LogFallback || after.State != (proto.RuntimeState{Debug: true, LogOutput: "stdout"}) ||
		after.DefaultLogDirectory != before.DefaultLogDirectory {
		t.Fatalf("fallback runtime on %q = %+v", conn.Subprotocol(), after)
	}
	device, found, err := cp.catalog.GetDevice(ctx, owner, "pc")
	testutil.Requiref(t, err == nil && found && device.Epoch == ack.ConnID, "fallback changed the connection: %+v, %v", device, err)
	row, err := cp.db.ConfigState(ctx, "pc")
	if err != nil || !slices.Equal(row.IsolatedPaths, registration.IsolatedPaths) {
		t.Fatalf("fallback changed persisted isolation: %v, %v", row.IsolatedPaths, err)
	}
	if _, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", before.Revision, RuntimeChange{Reset: true}, cp.actor); !errors.Is(err, proto.ErrAgentRuntimeConflict) {
		t.Fatalf("pre-fallback runtime revision accepted: %v", err)
	}
}

func TestRuntimeLogFallbackFollowsTheSettingsAcknowledgement(t *testing.T) {
	cp := testControlPlane(t, "pc")
	server := cp.serve()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	owner := cp.identity.OwnerUserID
	paths := []string{"/state", "/logs"}
	fileState := proto.RuntimeState{Debug: true, LogOutput: "file", LogDirectory: "/logs", LogFile: "/logs/first.log"}
	fallbackState := proto.RuntimeState{Debug: true, LogOutput: "stdout"}
	current := proto.RuntimeState{LogOutput: "stdout"}
	var mu sync.Mutex
	applied, complete := make(chan struct{}), make(chan struct{})
	wake := make(chan struct{}, 1)
	hooks := testUpdateHooks("pc")
	hooks.Runtime = &agent.AgentRuntimeHooks{
		Current: func() (proto.RuntimeBoot, []string) {
			mu.Lock()
			defer mu.Unlock()
			return proto.RuntimeBoot{RuntimeState: current}, paths
		},
		Apply: func(ctx context.Context, requested proto.RuntimeSet) (proto.RuntimeState, []string, error) {
			result := fileState
			result.Debug = requested.Debug
			mu.Lock()
			first := current == (proto.RuntimeState{LogOutput: "stdout"})
			current = result
			mu.Unlock()
			if !first {
				return result, paths, nil
			}
			close(applied)
			select {
			case <-complete:
				return result, paths, nil
			case <-ctx.Done():
				return proto.RuntimeState{}, nil, ctx.Err()
			}
		},
		LogFallback: func() (bool, <-chan struct{}) {
			mu.Lock()
			defer mu.Unlock()
			return current == fallbackState, wake
		},
	}
	start := func() func() {
		facts := proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: "/home/pc", Shell: "/bin/sh"}}
		executor := testExecutor(func(context.Context, string, json.RawMessage) device.Result { return device.Result{} })
		return startTestAgent(t, ctx, server.URL, "pc", cp.tokens["pc"], facts, executor, nil, hooks)
	}
	stop := start()
	initial := awaitTestRuntime(t, cp, owner, "")
	initialDevice, found, err := cp.catalog.GetDevice(ctx, owner, "pc")
	testutil.Requiref(t, err == nil && found && initialDevice.Epoch != 0, "missing initial connection: %+v, %v", initialDevice, err)
	type reply struct {
		snapshot RuntimeSnapshot
		err      error
	}
	replyCh := make(chan reply, 1)
	go func() {
		result, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", initial.Revision,
			RuntimeChange{Debug: new(true), LogOutput: new("file"), LogDirectory: new("/logs")}, cp.actor)
		replyCh <- reply{result, err}
	}()
	receiveBefore(t, ctx, applied, "Agent did not apply the setting")
	// Rotation fails after the change took effect but before its ACK is queued.
	mu.Lock()
	current = fallbackState
	mu.Unlock()
	wake <- struct{}{}
	close(complete)
	confirmed := receiveBefore(t, ctx, replyCh, "Agent did not acknowledge the setting")
	testutil.Requiref(t, confirmed.err == nil && confirmed.snapshot.State == fileState, "unexpected settings acknowledgement: %+v", confirmed)
	final := awaitTestRuntime(t, cp, owner, confirmed.snapshot.Revision)
	testutil.Requiref(t, final.State == fallbackState && final.LogFallback, "fallback was overwritten by the settings acknowledgement: %+v", final)
	finalDevice, found, err := cp.catalog.GetDevice(ctx, owner, "pc")
	testutil.Requiref(t, err == nil && found && finalDevice.Epoch == initialDevice.Epoch, "fallback recovered by reconnecting: %+v, %v", finalDevice, err)

	stop()
	start()
	var reconnected RuntimeSnapshot
	await(t, func() bool {
		var err error
		reconnected, err = cp.runtime.AgentRuntimeOwned(ctx, "pc", owner)
		return err == nil && reconnected.Revision != final.Revision && reconnected.LogFallback
	})
	testutil.Requiref(t, reconnected.State == fallbackState, "reconnected runtime did not report the fallback: %+v", reconnected)
	output, directory := "file", "/logs"
	restore := RuntimeChange{LogOutput: &output, LogDirectory: &directory}
	restored, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", reconnected.Revision, restore, cp.actor)
	if err != nil || restored.State != fileState || restored.LogFallback {
		t.Fatalf("restoring file logging lost the DEBUG setting: %+v, %v", restored, err)
	}
	currentView, err := cp.runtime.AgentRuntimeOwned(ctx, "pc", owner)
	testutil.Requiref(t, err == nil && currentView == restored, "restoring file logging did not clear the fallback: %+v, %v", currentView, err)
}
