package hub

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestRecentActivityTracksQueuedWorkOnCurrentConnection(t *testing.T) {
	cp := newTestControlPlane(t, Options{Logger: jobTestLogger()}, "pc")
	start := time.Now().UTC()
	var elapsed atomic.Int64
	cp.registry.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	cp.Start()
	reg := testRegistration("pc")
	hash := strings.Repeat("a", 64)
	reg.Facts.Capabilities = []device.CapabilityManifest{{
		Name: "build", Summary: "Build", MaxTimeoutSeconds: 60, ContractHash: hash,
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
	}}
	conn, _ := cp.register(t, reg)
	target := catalogTarget(t, cp, cp.identity.OwnerUserID, "pc")
	grant := cp.identity.GrantID
	expect := func(file, execution time.Time) {
		t.Helper()
		got := cp.RecentActivity(target, grant)
		if got == nil || got.LastFileDispatchAt != file || got.LastExecutionDispatchAt != execution {
			t.Fatalf("activity = %+v, want file %v and execution %v", got, file, execution)
		}
	}

	result := cp.callAsync(t.Context(), "pc", device.ToolWriteFile, json.RawMessage(`{"path":"a","content":"x","if_absent":true}`))
	call, _ := readTestFrame(t, conn)
	testutil.Require(t, call.Type == proto.KindToolCall, "expected a file call")
	expect(start, time.Time{})
	writeTestFrame(t, conn, proto.KindToolResult, call.ID, proto.ToolResult{Result: device.Failure("not written")})
	testutil.Require(t, awaitJobEvent(t, result).IsError, "expected a rejected file call")
	testutil.Require(t, cp.RecentActivity(target, "other") == nil, "activity crossed grants")
	staleOwner, staleToken, staleEpoch := target, target, target
	staleOwner.OwnerUserID = "other"
	staleToken.TokenHash = "another-token"
	staleEpoch.Generation = 0
	for _, stale := range []device.ResolvedTarget{staleOwner, staleToken, staleEpoch} {
		testutil.Require(t, cp.RecentActivity(stale, grant) == nil, "activity leaked to a stale target")
	}

	elapsed.Store(int64(time.Minute))
	job := testJobStart("job_build", "cap.build")
	job.Trace.GrantID = grant
	job.Args = json.RawMessage(`{"contract_hash":"` + hash + `","arguments":{}}`)
	testutil.NoError(t, cp.jobs.StartJob(t.Context(), target, job.Name, 1, func(context.Context) (JobStart, error) {
		expect(start, time.Time{})
		return job, nil
	}, nil))
	requireJobFrame(t, conn, proto.KindJobStart, job.ID)
	expect(start, start.Add(time.Minute))
	elapsed.Store(int64(2 * time.Minute))
	expect(time.Time{}, start.Add(time.Minute))
	elapsed.Store(int64(3 * time.Minute))
	testutil.Require(t, cp.RecentActivity(target, grant) == nil, "polling extended activity expiry")

	result = cp.callAsync(t.Context(), "pc", device.ToolSessionSend, json.RawMessage(`{"name":"build","key":"Enter"}`))
	call, _ = readTestFrame(t, conn)
	expect(time.Time{}, start.Add(3*time.Minute))
	writeTestFrame(t, conn, proto.KindToolResult, call.ID, proto.ToolResult{Result: device.Result{Value: "ok"}})
	testutil.Require(t, !awaitJobEvent(t, result).IsError, "session call failed")
	cp.connect(t, "pc")
	next := catalogTarget(t, cp, cp.identity.OwnerUserID, "pc")
	testutil.Require(t, next.Generation != target.Generation && cp.RecentActivity(next, grant) == nil &&
		cp.RecentActivity(target, grant) == nil, "activity survived a connection replacement")
}

func TestRecentActivityIgnoresReadsAndEvictsByLastDispatch(t *testing.T) {
	cp := testControlPlane(t, "pc")
	conn := cp.connect(t, "pc")
	target := catalogTarget(t, cp, cp.identity.OwnerUserID, "pc")
	dispatch := func(grantID, tool string) {
		t.Helper()
		identity := cp.identity
		identity.GrantID = grantID
		result := cp.callAsync(device.WithCallInfo(t.Context(), identity), "pc", tool, nil)
		call, _ := readTestFrame(t, conn)
		testutil.Require(t, call.Type == proto.KindToolCall, "expected tool call")
		writeTestFrame(t, conn, proto.KindToolResult, call.ID, proto.ToolResult{Result: device.Result{Value: "ok"}})
		testutil.Require(t, !awaitJobEvent(t, result).IsError, "tool call failed")
	}
	for _, tool := range []string{device.ToolReadFile, device.ToolSearchContent, device.ToolSessionRead, device.ToolSessionList} {
		dispatch("read-only", tool)
	}
	testutil.Require(t, cp.RecentActivity(target, "read-only") == nil, "read-only calls recorded activity")
	for i := range activityMaxGrants {
		dispatch(strconv.Itoa(i), device.ToolEditFile)
	}
	dispatch("0", device.ToolRunCommand)
	testutil.Require(t, cp.RecentActivity(target, "1") != nil, "evicted before reaching capacity")
	dispatch("new", device.ToolMoveFile)
	testutil.Require(t, cp.RecentActivity(target, "1") == nil &&
		cp.RecentActivity(target, "0") != nil && cp.RecentActivity(target, "new") != nil, "wrong grant evicted")
}

func TestRecentActivityIgnoresFailedEnqueues(t *testing.T) {
	bridge, session, target := isolatedJobBridge(t, device.Info{})
	cp := &ControlPlane{planeServices: &planeServices{deviceAccess: &deviceAccess{registry: bridge.registry}}}
	catalog := &DeviceCatalog{registry: bridge.registry, gates: bridge.gates}
	call := device.CallInfo{OwnerUserID: target.OwnerUserID, RequestID: "request", GrantID: "grant"}
	for range cap(session.Outgoing) {
		session.Outgoing <- proto.Outbound{}
	}
	requireCallStatus(t, catalog.Call(device.WithCallInfo(t.Context(), call), target, device.ToolWriteFile, nil).Result, device.StatusBusy)
	<-session.Outgoing
	err := bridge.StartJob(t.Context(), target, device.ToolRunCommand, 1, func(context.Context) (JobStart, error) {
		session.Outgoing <- proto.Outbound{}
		return testJobStart("job_failed", device.ToolRunCommand), nil
	}, nil)
	testutil.Requiref(t, errors.Is(err, ErrJobBusy), "job dispatch = %v", err)
	testutil.Require(t, cp.RecentActivity(target, call.GrantID) == nil, "full queue recorded activity")
}
