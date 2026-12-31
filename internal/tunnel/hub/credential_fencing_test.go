package hub

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestResolvedCredentialFencedDuringMutationAndRestoredOnFailure(t *testing.T) {
	cp := testControlPlane(t, "pc")
	conn := cp.connect(t, "pc")
	identity := cp.identity
	target := catalogTarget(t, cp, identity.OwnerUserID, "pc")

	entered, release := make(chan struct{}), make(chan struct{})
	mutationErr := errors.New("mutation failed")
	mutationDone := make(chan error, 1)
	go func() {
		mutationDone <- cp.catalog.mutateDeviceOwned(t.Context(), store.DeviceRef{ID: "pc"}, identity.OwnerUserID, false, func() error {
			close(entered)
			<-release
			return mutationErr
		})
	}()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	testutil.Receive(t, entered, 5*time.Second, "mutation did not take the device gate")
	ctx, cancel := context.WithTimeout(device.WithCallInfo(t.Context(), identity), 5*time.Second)
	defer cancel()
	waitingCtx, stop := context.WithCancel(ctx)
	defer stop()
	wait := &jobGateWaitContext{Context: waitingCtx, waiting: make(chan struct{})}
	blocked := make(chan device.Result, 1)
	go func() { blocked <- cp.catalog.Call(wait, target, "read_file", nil).Result }()
	select {
	case <-wait.waiting:
	case result := <-blocked:
		t.Fatalf("dispatch did not wait on the mutation: %+v", result)
	case <-ctx.Done():
		t.Fatal("dispatch did not reach the device gate")
	}
	stop()
	requireCallStatus(t, <-blocked, "cancelled")

	unblock()
	if err := <-mutationDone; !errors.Is(err, mutationErr) {
		t.Fatalf("mutation: %v", err)
	}
	done := make(chan device.Result, 1)
	go func() { done <- cp.catalog.Call(ctx, target, "read_file", nil).Result }()
	call, _ := readTestFrame(t, conn)
	testutil.Requiref(t, call.Type == proto.KindToolCall, "dispatch was not restored: %+v", call)
	writeTestFrame(t, conn, proto.KindToolResult, call.ID, proto.ToolResult{Result: device.Result{Value: "ok"}})
	if got := <-done; got.IsError {
		t.Fatalf("call failed after mutation rollback: %+v", got)
	}
}

func TestResolvedTargetFencesReplacementAndRevocation(t *testing.T) {
	cp := testControlPlane(t, "pc")
	server := cp.serve()
	identity := cp.identity
	owner, token := identity.OwnerUserID, cp.tokens["pc"]
	ctx, cancel := context.WithTimeout(device.WithCallInfo(t.Context(), identity), 8*time.Second)
	defer cancel()

	connect := func() device.ResolvedTarget {
		t.Helper()
		_ = connectTestAgent(t, cp, server.URL, "pc", token)
		target := catalogTarget(t, cp, owner, "pc")
		testutil.Require(t, target.Generation != 0, "connection not published")
		return target
	}
	first := connect()
	second := connect()
	requireCallStatus(t, cp.catalog.Call(ctx, first, "read_file", nil).Result, "denied")
	ref := cp.ref(t, "pc")
	if _, err := cp.catalog.SetEnabledForActor(ctx, ref, false, cp.actor); err != nil {
		t.Fatal(err)
	}
	requireCallStatus(t, cp.catalog.Call(ctx, second, "read_file", nil).Result, "offline")
	if _, err := cp.catalog.SetEnabledForActor(ctx, ref, true, cp.actor); err != nil {
		t.Fatal(err)
	}
	third := connect()
	requireCallStatus(t, cp.catalog.Call(ctx, second, "read_file", nil).Result, "denied")
	var err error
	token, err = cp.catalog.RotateTokenForActor(ctx, ref, cp.actor)
	testutil.NoError(t, err)
	connect()
	for _, generation := range []uint64{third.Generation, 0} {
		third.Generation = generation
		requireCallStatus(t, cp.catalog.Call(ctx, third, "read_file", nil).Result, "denied")
	}
}

func TestAmbiguousMutationDoesNotRestoreRevokedConnection(t *testing.T) {
	cp := testControlPlane(t, "pc")
	owner := cp.identity.OwnerUserID
	invalidated := make(chan struct{}, 1)
	cp.jobs.SetJobHandler(&testJobHandler{credentials: func(context.Context, string) ([]string, error) {
		invalidated <- struct{}{}
		return nil, nil
	}})
	conn := cp.connect(t, "pc")
	mutationErr := errors.New("ambiguous commit")
	err := cp.catalog.mutateDeviceOwned(t.Context(), store.DeviceRef{ID: "pc"}, owner, false, func() error {
		if err := cp.db.SetDeviceEnabledOwned(t.Context(), "pc", false, owner); err != nil {
			return err
		}
		return mutationErr
	})
	testutil.Requiref(t, errors.Is(err, mutationErr), "mutation error lost: %v", err)
	select {
	case <-invalidated:
	default:
		t.Fatal("possibly committed mutation did not invalidate jobs")
	}
	testutil.Require(t, !cp.registry.Live("pc").Online, "revoked connection was restored after an ambiguous mutation")
	assertDisconnected(t, conn)
}

func TestOfflineMutationFailureKeepsJobsApprovalsAndOfflineTime(t *testing.T) {
	cp := testControlPlane(t, "pc")
	owner := cp.identity.OwnerUserID
	conn := cp.connect(t, "pc")
	_ = conn.CloseNow()
	await(t, func() bool { return cp.registry.Live("pc").OfflineSince != nil })
	previous := *cp.registry.Live("pc").OfflineSince
	jobs, notices := 0, 0
	cp.jobs.SetJobHandler(&testJobHandler{credentials: func(context.Context, string) ([]string, error) {
		jobs++
		return nil, nil
	}})
	cp.catalog.onEvent = func(string, string, string) { notices++ }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failure := errors.New("mutation rolled back")
	err := cp.catalog.mutateDeviceOwned(ctx, store.DeviceRef{ID: "pc"}, owner, true, func() error {
		cancel()
		return failure
	})
	after := cp.registry.Live("pc").OfflineSince
	if !errors.Is(err, failure) || after == nil || !after.Equal(previous) || jobs != 0 || notices != 0 {
		t.Fatalf("rolled back mutation: err=%v offline=%v jobs=%d notices=%d", err, after, jobs, notices)
	}
}

func TestOfflineAmbiguousMutationStillInvalidates(t *testing.T) {
	for _, change := range []string{"disable", "delete", "unverifiable"} {
		t.Run(change, func(t *testing.T) {
			cp := testControlPlane(t, "pc")
			jobs, notices := 0, 0
			cp.jobs.SetJobHandler(&testJobHandler{credentials: func(context.Context, string) ([]string, error) {
				jobs++
				return nil, nil
			}})
			cp.catalog.onEvent = func(string, string, string) { notices++ }
			owner := cp.identity.OwnerUserID
			failure := errors.New("ambiguous mutation")
			err := cp.catalog.mutateDeviceOwned(t.Context(), store.DeviceRef{ID: "pc"}, owner, change == "delete", func() error {
				var changeErr error
				switch change {
				case "disable":
					changeErr = cp.db.SetDeviceEnabledOwned(t.Context(), "pc", false, owner)
				case "delete":
					changeErr = cp.db.DeleteDeviceOwned(t.Context(), "pc", owner)
				case "unverifiable":
					changeErr = cp.db.Close()
				}
				testutil.NoError(t, changeErr)
				return failure
			})
			testutil.Requiref(t, errors.Is(err, failure) && jobs == 1 && notices == 1, "ambiguous mutation: err=%v jobs=%d notices=%d", err, jobs, notices)
		})
	}
}

func TestDisconnectDuringFailedMutationStillRunsDisconnectCleanup(t *testing.T) {
	cp := testControlPlane(t, "pc")
	disconnected := make(chan struct{}, 1)
	credentials := make(chan struct{}, 1)
	cp.jobs.SetJobHandler(&testJobHandler{
		disconnected: func(context.Context, string, uint64) { disconnected <- struct{}{} },
		credentials:  func(context.Context, string) ([]string, error) { credentials <- struct{}{}; return nil, nil },
	})
	conn := cp.connect(t, "pc")
	owner := cp.identity.OwnerUserID
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	failure := errors.New("mutation rolled back")
	go func() {
		done <- cp.catalog.mutateDeviceOwned(t.Context(), store.DeviceRef{ID: "pc"}, owner, false, func() error {
			close(entered)
			<-release
			return failure
		})
	}()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	testutil.Receive(t, entered, 5*time.Second, "mutation did not begin")
	_ = conn.CloseNow()
	unblock()
	if err := <-done; !errors.Is(err, failure) {
		t.Fatalf("mutation: %v", err)
	}
	testutil.Receive(t, disconnected, 5*time.Second, "disconnect cleanup did not run")
	select {
	case <-credentials:
		t.Fatal("rolled back mutation invalidated credentials")
	default:
	}
}

func TestSyncCallCannotUseRetiredConnection(t *testing.T) {
	cp := testControlPlane(t, "pc")
	entered, release := make(chan struct{}), make(chan struct{})
	cp.jobs.SetJobHandler(&testJobHandler{credentials: func(context.Context, string) ([]string, error) {
		close(entered)
		<-release
		return nil, nil
	}})
	conn := cp.connect(t, "pc")
	identity := cp.identity
	target := catalogTarget(t, cp, identity.OwnerUserID, "pc")
	rotated := rotateCatalogToken(t, cp)
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	select {
	case <-entered:
	case err := <-rotated:
		t.Fatalf("credential rotation did not reach cleanup: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("credential rotation did not reach cleanup")
	}
	ctx, cancel := context.WithTimeout(device.WithCallInfo(t.Context(), identity), time.Second)
	defer cancel()
	result := cp.catalog.Call(ctx, target, "read_file", nil)
	requireCallStatus(t, result.Result, "offline")
	testutil.Require(t, result.ConnID == 0, "retired session accepted a new call")
	unblock()
	if err := <-rotated; err != nil {
		t.Fatal(err)
	}
	assertDisconnected(t, conn)
}

func TestCredentialRotationCancelsInFlightSyncAndJobCalls(t *testing.T) {
	cp := testControlPlane(t, "pc")
	cp.jobs.SetJobHandler(&testJobHandler{credentials: func(context.Context, string) ([]string, error) {
		return []string{"job_1"}, nil
	}})
	conn := cp.connect(t, "pc")
	callDone := cp.callAsync(t.Context(), "pc", "read_file", json.RawMessage(`{}`))
	call, _ := readTestFrame(t, conn)
	testutil.Requiref(t, call.Type == proto.KindToolCall, "missing sync call: %+v", call)
	rotated := rotateCatalogToken(t, cp)
	first, _ := readTestFrame(t, conn)
	second, _ := readTestFrame(t, conn)
	if first.Type != proto.KindToolCancel || first.ID != call.ID || second.Type != proto.KindJobCancel || second.ID != "job_1" {
		t.Fatalf("missing cancellation frames: %+v, %+v", first, second)
	}
	if err := <-rotated; err != nil {
		t.Fatal(err)
	}
	requireCallStatus(t, <-callDone, "disconnected")
}

func TestCredentialInvalidationErrorStillCancelsKnownJob(t *testing.T) {
	cp := testControlPlane(t, "pc")
	invalidationErr := errors.New("job database unavailable")
	cp.jobs.SetJobHandler(&testJobHandler{credentials: func(context.Context, string) ([]string, error) {
		return nil, invalidationErr
	}})
	conn := cp.connect(t, "pc")
	err := startJobTest(cp, t.Context(), "pc", hashToken(cp.tokens["pc"]), limits.JobSlots, func(context.Context, device.Info) (JobStart, error) {
		return JobStart{ID: "job_1", Name: "run_command", Args: json.RawMessage(`{}`), TimeoutSeconds: 60}, nil
	}, nil)
	testutil.NoError(t, err)
	if frame, _ := readTestFrame(t, conn); frame.Type != proto.KindJobStart {
		t.Fatalf("missing job start: %+v", frame)
	}
	rotated := rotateCatalogToken(t, cp)
	if frame, _ := readTestFrame(t, conn); frame.Type != proto.KindJobCancel || frame.ID != "job_1" {
		t.Fatalf("missing best-effort cancel: %+v", frame)
	}
	if err := <-rotated; !errors.Is(err, invalidationErr) {
		t.Fatalf("rotation did not report invalidation error: %v", err)
	}
	assertDisconnected(t, conn)
}

func rotateCatalogToken(t *testing.T, cp *hubFixture) <-chan error {
	t.Helper()
	ref := cp.ref(t, "pc")
	done := make(chan error, 1)
	go func() {
		_, err := cp.catalog.RotateTokenForActor(t.Context(), ref, cp.actor)
		done <- err
	}()
	return done
}
