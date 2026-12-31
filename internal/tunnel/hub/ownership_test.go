package hub

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestOnlineCatalogUsesCurrentRoutingRecordWithoutDB(t *testing.T) {
	cp := testControlPlane(t, "pc", "nas")
	owner := cp.identity
	registration := testRegistration("pc")
	registration.Facts.DisabledTools = []string{"write_file"}
	registration.Facts.AskTools = []string{"run_command"}
	conn, _ := cp.register(t, registration)

	ctx := device.WithCallInfo(t.Context(), owner)
	ref := cp.ref(t, "pc")
	if _, err := cp.catalog.UpdateDeviceForActor(ctx, ref, new("renamed"), nil, cp.actor); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.catalog.UpdateDeviceForActor(ctx, ref, nil, new(false), cp.actor); err != nil {
		t.Fatal(err)
	}
	records, err := cp.catalog.ListOwnedRecords(ctx, owner.OwnerUserID)
	if err != nil || len(records) != 2 || records[0].Info.ID != "nas" || records[1].Info.ID != "pc" ||
		!records[1].Info.MCPHidden || records[1].Info.Description != "renamed" {
		t.Fatalf("sorted owned records: %+v (%v)", records, err)
	}
	testutil.NoError(t, cp.db.Close())
	target := catalogTarget(t, cp, owner.OwnerUserID, "pc")
	if target.Generation == 0 || !target.Info.Online || target.Info.Description != "renamed" || !target.Info.MCPHidden ||
		len(target.Info.Deny) != 1 || target.Info.Deny[0] != "write_file" ||
		len(target.Info.Ask) != 1 || target.Info.Ask[0] != "run_command" {
		t.Fatalf("incorrect live record: %+v", target.Info)
	}
	target.Info.Deny[0] = "read_file"
	target.Info.Ask[0] = "read_file"
	requireCallStatus(t, cp.catalog.Call(ctx, target, "write_file", nil).Result, "denied")

	for _, generation := range []uint64{target.Generation, 0} {
		target.Generation = generation
		done := make(chan device.Result, 1)
		go func(target device.ResolvedTarget) { done <- cp.catalog.Call(ctx, target, "read_file", nil).Result }(target)
		env, payload := readTestFrame(t, conn)
		testutil.Requiref(t, env.Type == proto.KindToolCall, "expected tool.call, got %+v", env)
		if got := payload.(*proto.ToolCall); got.Name != "read_file" ||
			got.Trace != (proto.CallTrace{RequestID: owner.RequestID, GrantID: owner.GrantID}) {
			t.Fatalf("incorrect typed call: %+v", got)
		}
		writeTestFrame(t, conn, proto.KindToolResult, env.ID, proto.ToolResult{Result: device.Result{Value: "ok"}})
		if result := testutil.Receive(t, done, 5*time.Second, "in-memory dispatch did not return"); result.IsError {
			t.Fatalf("in-memory dispatch failed: %+v", result)
		}
	}
}

func TestReusedDeviceIDRemainsBoundToNewOwner(t *testing.T) {
	cp := testControlPlane(t, "pc", "nas")
	owner := cp.identity
	other := otherCatalogTestUser(t, cp)
	server := cp.serve()
	old := cp.connect(t, "pc")
	stale := catalogTarget(t, cp, owner.OwnerUserID, "pc")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	testutil.NoError(t, cp.catalog.DeleteDeviceForActor(ctx, cp.ref(t, "pc"), cp.actor, nil))
	assertDisconnected(t, old)
	newToken, err := cp.catalog.CreateDeviceForActor(ctx, "pc", "other private device", createHubTestActor(t, cp.db, other))
	testutil.NoError(t, err)
	_ = connectTestAgent(t, cp, server.URL, "pc", newToken)

	requireCallStatus(t, cp.catalog.Call(device.WithCallInfo(ctx, owner), stale, "read_file", nil).Result, "denied")

	owner.DeviceScope = device.SelectedDevicesScope("nas")
	resolver := device.NewResolver(cp.catalog)
	for _, id := range []string{"pc", "missing"} {
		outcome := resolver.Resolve(ctx, owner, id, device.ResolveOptions{RequireOnline: true})
		testutil.Requiref(t, outcome.Failure != nil && outcome.FailureDeviceID == "", "foreign device exposed at resolve: %+v", outcome)
		requireCallStatus(t, *outcome.Failure, "unknown_device")
		choices := jsonValue(t, *outcome.Failure)["candidates"].([]any)
		testutil.Requiref(t, len(choices) == 1 && choices[0].(map[string]any)["id"] == "nas", "foreign device leaked: %#v", choices)
	}
	if _, err := cp.catalog.UpdateDeviceForActor(ctx, cp.ref(t, "pc"), new("stolen"), nil, cp.actor); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("foreign device was mutable: %v", err)
	}
	own := catalogTarget(t, cp, other.ID, "pc")
	if !own.Info.Online || own.Info.Description != "other private device" {
		t.Fatalf("new owner did not receive live facts: %+v", own.Info)
	}
}

func TestDeleteCallbackRunsBeforeDeviceIDCanBeReused(t *testing.T) {
	cp := testControlPlane(t, "pc")
	ref := cp.ref(t, "pc")
	other := createHubTestActor(t, cp.db, otherCatalogTestUser(t, cp))
	entered, release := make(chan struct{}), make(chan struct{})
	deleted := make(chan error, 1)
	go func() {
		deleted <- cp.catalog.DeleteDeviceForActor(t.Context(), ref, cp.actor, func() {
			close(entered)
			<-release
		})
	}()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	select {
	case <-entered:
	case err := <-deleted:
		t.Fatalf("delete did not reach the callback: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("delete did not reach the callback")
	}
	wait := &jobGateWaitContext{Context: t.Context(), waiting: make(chan struct{})}
	created := make(chan error, 1)
	go func() {
		_, err := cp.catalog.CreateDeviceForActor(wait, "pc", "replacement", other)
		created <- err
	}()
	select {
	case <-wait.waiting:
	case err := <-created:
		t.Fatalf("device ID reused before callback completed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("replacement did not wait for the device gate")
	}
	unblock()
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	if err := <-created; err != nil {
		t.Fatal(err)
	}
	called := false
	if err := cp.catalog.DeleteDeviceForActor(t.Context(), cp.ref(t, "pc"), cp.actor, func() { called = true }); !errors.Is(err, store.ErrInvalid) || called {
		t.Fatalf("foreign delete ran callback: err=%v called=%v", err, called)
	}
}

func TestNewDeviceDoesNotInheritPreviousOwnerOfflineTime(t *testing.T) {
	cp := testControlPlane(t, "pc")
	other := otherCatalogTestUser(t, cp)
	original := cp.connect(t, "pc")
	_ = original.CloseNow()
	await(t, func() bool { return cp.registry.Live("pc").OfflineSince != nil })
	testutil.NoError(t, cp.catalog.DeleteDeviceForActor(t.Context(), cp.ref(t, "pc"), cp.actor, nil))
	if _, err := cp.catalog.CreateDeviceForActor(t.Context(), "pc", "new owner", createHubTestActor(t, cp.db, other)); err != nil {
		t.Fatal(err)
	}
	target := catalogTarget(t, cp, other.ID, "pc")
	if target.Info.OwnerUserID != other.ID || target.Info.Online || target.Info.OfflineSince != nil {
		t.Fatalf("new owner inherited connected or offline state: %+v", target.Info)
	}
	list, err := cp.catalog.ListOwnedRecords(t.Context(), other.ID)
	if err != nil || len(list) != 1 || list[0].Info.OfflineSince != nil {
		t.Fatalf("device listing retained the previous owner's offline time: %+v (%v)", list, err)
	}
}

func catalogTarget(t *testing.T, cp *hubFixture, owner, id string) device.ResolvedTarget {
	t.Helper()
	rec, found, err := cp.catalog.GetDevice(t.Context(), owner, id)
	testutil.Requiref(t, err == nil && found, "device %q missing from owner catalog: %v", id, err)
	return device.ResolvedTarget{
		DeviceID: rec.Info.ID, OwnerUserID: rec.Info.OwnerUserID,
		TokenHash: rec.TokenHash, Generation: rec.Epoch, Info: rec.Info,
	}
}

func otherCatalogTestUser(t *testing.T, cp *hubFixture) store.User {
	t.Helper()
	u, err := cp.db.CreateUser(t.Context(), store.User{Username: "other", DisplayName: "Other", PasswordHash: "test"})
	testutil.NoError(t, err)
	return u
}
