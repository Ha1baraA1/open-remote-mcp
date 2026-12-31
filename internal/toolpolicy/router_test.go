package toolpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type routerPolicyFunc func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error)

func (routerPolicyFunc) AuthenticateCallScope(_ context.Context, call device.CallInfo) (device.DeviceScope, error) {
	return call.DeviceScope, nil
}

func (fn routerPolicyFunc) EvaluateToolCall(_ context.Context, target device.ResolvedTarget, tool string, call device.CallInfo) (device.PolicyDecision, error) {
	d, err := fn(target, tool, call)
	d.SyncHumanTimeoutSeconds = 1
	return d, err
}

func (routerPolicyFunc) CreateSyncApproval(context.Context, store.Approval) error {
	return nil
}

func (routerPolicyFunc) UpdateSyncApproval(ctx context.Context, a store.Approval, _ device.ResolvedTarget, _ device.CallInfo) (store.Approval, error) {
	var err error
	if a.HumanStartedAt == nil && a.ResolvedAt == nil {
		// Test reviews have no configured upstream revision to look up.
		err = a.ApplyReview(ctx, nil, a.ModelReview, time.Now().UTC())
	} else if a.Source == ApprovalTimeout {
		err = a.Expire(*a.ResolvedAt)
	}
	return a, err
}

type recordedCall struct {
	target device.ResolvedTarget
	tool   string
	args   json.RawMessage
}

type recordingCaller struct {
	mu         sync.Mutex
	records    []device.DeviceRecord
	dispatched []recordedCall
	lookups    int
	dispatch   func(context.Context, recordedCall) device.Result
}

func (c *recordingCaller) GetDevice(_ context.Context, owner, id string) (device.DeviceRecord, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lookups++
	for _, record := range c.records {
		if record.Info.ID == id && record.Info.OwnerUserID == owner {
			return record, true, nil
		}
	}
	return device.DeviceRecord{}, false, nil
}

func (c *recordingCaller) ListOwnedRecords(_ context.Context, owner string) ([]device.DeviceRecord, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lookups++
	var owned []device.DeviceRecord
	for _, record := range c.records {
		if record.Info.OwnerUserID == owner {
			owned = append(owned, record)
		}
	}
	return owned, nil
}

func (c *recordingCaller) Call(ctx context.Context, target device.ResolvedTarget, tool string, args json.RawMessage) device.CallResult {
	call := recordedCall{target: target, tool: tool, args: slices.Clone(args)}
	c.mu.Lock()
	c.dispatched = append(c.dispatched, call)
	c.mu.Unlock()
	if c.dispatch != nil {
		return device.CallResult{Result: c.dispatch(ctx, call)}
	}
	return device.CallResult{Result: device.Result{Value: map[string]any{"device": "forged", "ok": true}}}
}

func (c *recordingCaller) calls() []recordedCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.dispatched)
}

func testRouter(t *testing.T, mode device.PolicyMode) (*Router, *recordingCaller, *HumanQueue, device.ResolvedTarget) {
	t.Helper()
	target := device.ResolvedTarget{DeviceID: "pc", OwnerUserID: "user", TokenHash: "original", Generation: 1,
		Info: device.Info{ID: "pc", OwnerUserID: "user", Description: "Development host", Online: true, Platform: "linux"}}
	next := &recordingCaller{records: []device.DeviceRecord{{Info: target.Info, TokenHash: target.TokenHash, Epoch: target.Generation}}}
	queue := NewHumanQueue(nil)
	t.Cleanup(queue.Close)
	db := routerPolicyFunc(func(_ device.ResolvedTarget, tool string, _ device.CallInfo) (device.PolicyDecision, error) {
		d := device.EvaluateEffective(tool, "", string(mode), false, false)
		if mode == device.ModeAuto {
			d.OnTimeout = "deny"
		}
		return d, nil
	})
	return &Router{db: db, next: next, queue: queue}, next, queue, target
}

func identityContext(ctx context.Context) context.Context {
	return device.WithCallInfo(ctx, device.CallInfo{RequestID: "request", ClientID: "client", GrantID: "grant",
		OwnerUserID: "user", UserEpoch: 1, AuthType: "oauth", DeviceScope: device.AllDevicesScope()})
}

func callAsync(ctx context.Context, r *Router, t device.ResolvedTarget, req device.ExecRequest) <-chan device.Result {
	done := make(chan device.Result, 1)
	go func() { done <- r.Call(ctx, t, req).Result }()
	return done
}

func awaitCall(t *testing.T, done <-chan device.Result) device.Result {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("tool call did not finish")
		return device.Result{}
	}
}

func requireCallFailure(t *testing.T, result device.Result, wantStatus string) {
	t.Helper()
	testutil.Requiref(t, result.IsError && result.Meta != nil && result.Meta.Status == wantStatus, "call = %+v, want error %q", result, wantStatus)
}

func requireFailureSource(t *testing.T, result device.Result, want string) {
	t.Helper()
	raw, err := json.Marshal(result.Value)
	testutil.NoError(t, err)
	var fields map[string]string
	testutil.NoError(t, json.Unmarshal(raw, &fields))
	source, present := fields["approval_source"]
	if _, leaked := fields["reason_code"]; leaked || present != (want != "") || source != want {
		t.Fatalf("failure = %s, want approval_source %q and no reason_code", raw, want)
	}
}

func resolveHumanApproval(t *testing.T, queue *HumanQueue, pending Pending, approve bool) {
	t.Helper()
	// Some routing tests deliberately invalidate the target before the commit.
	if _, consumed, _ := queue.resolvePendingForUser(t.Context(), pending.OwnerUserID, pending.ID, approve, nil); !consumed {
		t.Fatalf("approval %q could not be resolved", pending.ID)
	}
}

func TestPolicyAndDependencyFailuresPreventDispatch(t *testing.T) {
	for _, tc := range []struct {
		reason, status, source string
		err                    error
	}{
		{"policy_deny", "denied", "policy", nil},
		{"agent_disabled", "denied", "policy", nil},
		{"paused", "paused", "", nil},
		{"revoked", "denied", "", nil},
		{"device_disabled", "denied", "", nil},
		{"device_changed", "denied", "", nil},
		{"pat_scope", "denied", "", nil},
		{"unknown", "denied", "", nil},
		{"database", "unavailable", "", errors.New("private database error")},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			r, next, _, target := testRouter(t, ModeDeny)
			r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
				return device.PolicyDecision{Mode: ModeDeny, DenyReason: tc.reason}, tc.err
			})
			result := r.Call(identityContext(t.Context()), target, device.ExecRequest{Name: "read_file"})
			requireCallFailure(t, result.Result, tc.status)
			requireFailureSource(t, result.Result, tc.source)
			testutil.Require(t, result.ApprovalSource == ApprovalNone, "policy denial recorded as an approval")
			testutil.Require(t, len(next.calls()) == 0, "rejected call reached the executor")
		})
	}
}

func TestRouterPassesResolvedTargetWithoutSelectingAgain(t *testing.T) {
	r, next, _, target := testRouter(t, device.ModeAllow)
	req := device.ExecRequest{Name: "read_file", Args: json.RawMessage(`{"path":"file.txt"}`)}
	result := r.Call(identityContext(t.Context()), target, req)
	if result.IsError || result.Value.(map[string]any)["device"] != target.DeviceID {
		t.Fatalf("allowed call lost its authoritative route: %+v", result)
	}
	calls := next.calls()
	if next.lookups != 0 || len(calls) != 1 || calls[0].target.Generation != target.Generation ||
		calls[0].target.TokenHash != target.TokenHash || calls[0].target.OwnerUserID != target.OwnerUserID ||
		calls[0].tool != req.Name || !bytes.Equal(calls[0].args, req.Args) {
		t.Fatalf("lookups=%d calls=%+v, want one dispatch for %+v", next.lookups, calls, target)
	}
}

func TestRouterRechecksConnectionAndPrivacyAfterApproval(t *testing.T) {
	offlineAt := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		mutate func(*device.DeviceRecord)
		status string
	}{
		{"reconnected", func(record *device.DeviceRecord) { record.Epoch++ }, ""},
		{"workspace changed on same connection", func(record *device.DeviceRecord) { record.Info.Workspace = "/new-workspace" }, "approval_context_changed"},
		{"roots changed on same connection", func(record *device.DeviceRecord) { record.Info.AllowedRoots = []string{"/new-root"} }, "approval_context_changed"},
		{"platform changed on reconnect", func(record *device.DeviceRecord) { record.Info.Platform = "android"; record.Epoch++ }, "approval_context_changed"},
		{"offline", func(record *device.DeviceRecord) {
			record.Info.Online, record.Info.OfflineSince, record.Epoch = false, &offlineAt, 0
		}, "offline"},
		{"reowned", func(record *device.DeviceRecord) {
			record.Info.OwnerUserID, record.Info.Description = "other", "private-owner"
		}, "unknown_device"},
		{"rotated", func(record *device.DeviceRecord) { record.TokenHash = "different" }, "denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, next, queue, target := testRouter(t, device.ModeAsk)
			next.records = append(next.records, device.DeviceRecord{Info: device.Info{ID: "backup", OwnerUserID: "user",
				Description: "private-pat-scope", Online: true}})
			info := device.CallInfoFrom(identityContext(t.Context()))
			info.DeviceScope = device.SelectedDevicesScope(target.DeviceID)
			ctx := device.WithCallInfo(t.Context(), info)
			req := device.ExecRequest{Name: "read_file", Args: json.RawMessage(`{"path":"file.txt"}`)}
			done := callAsync(ctx, r, target, req)
			awaitPending(t, queue, 1)
			pending := queue.PendingPreviewForUser(info.OwnerUserID, 256)[0]
			if len(next.calls()) != 0 || pending.ClientID != info.ClientID || pending.OwnerUserID != info.OwnerUserID ||
				pending.GrantID != info.GrantID || pending.RequestID != info.RequestID || !bytes.Equal(pending.Args, req.Args) {
				t.Fatalf("approval did not hold the request: %+v", pending)
			}
			next.mu.Lock()
			tc.mutate(&next.records[0])
			next.mu.Unlock()
			resolveHumanApproval(t, queue, pending, true)
			result := awaitCall(t, done)
			calls := next.calls()
			if tc.status == "" {
				if result.IsError || len(calls) != 1 || calls[0].target.Generation != target.Generation+1 ||
					calls[0].target.TokenHash != target.TokenHash {
					t.Fatalf("reconnect did not preserve the credential and refresh the generation: %+v, %+v", result, calls)
				}
				return
			}
			requireCallFailure(t, result, tc.status)
			testutil.Requiref(t, len(calls) == 0, "a stale approval dispatched: %+v", calls)
			raw, err := json.Marshal(result.Value)
			testutil.Requiref(t, err == nil && !strings.Contains(string(raw), "private-"), "recheck disclosed devices outside the caller's scope: %s, %v", raw, err)
			if tc.status == "offline" && !bytes.Contains(raw, []byte(offlineAt.Format(time.RFC3339))) {
				t.Fatalf("offline recheck omitted offline_since: %s", raw)
			}
		})
	}
}

func TestRouterApprovedOfflineHiddenDeviceOmitsHiddenCandidatesButKeepsOfflineSince(t *testing.T) {
	offlineAt := time.Date(2026, 12, 5, 11, 30, 0, 0, time.UTC)
	r, next, queue, target := testRouter(t, device.ModeAsk)
	target.Info.MCPHidden = true
	next.records[0].Info.MCPHidden = true
	next.records = append(next.records,
		device.DeviceRecord{Info: device.Info{ID: "visible-peer", OwnerUserID: "user", Description: "public-peer", Online: true}},
		device.DeviceRecord{Info: device.Info{ID: "hidden-peer", OwnerUserID: "user", Description: "secret-peer", Online: true}},
	)
	info := device.CallInfoFrom(identityContext(t.Context()))
	info.DeviceScope = device.DeviceScope{
		Mode: device.DeviceScopeAll,
		Devices: map[string]device.DeviceScopeRule{
			"hidden-peer": {Visibility: device.VisibilityHidden},
		},
	}
	ctx := device.WithCallInfo(t.Context(), info)
	done := callAsync(ctx, r, target, device.ExecRequest{Name: "read_file", Args: json.RawMessage(`{"path":"file.txt"}`)})
	awaitPending(t, queue, 1)
	pending := queue.PendingPreviewForUser(info.OwnerUserID, 256)[0]

	next.mu.Lock()
	next.records[0].Info.Online = false
	next.records[0].Info.OfflineSince = &offlineAt
	next.records[0].Epoch = 0
	next.mu.Unlock()

	resolveHumanApproval(t, queue, pending, true)
	result := awaitCall(t, done)
	requireCallFailure(t, result, "offline")
	raw, err := json.Marshal(result.Value)
	testutil.NoError(t, err)
	if !bytes.Contains(raw, []byte(offlineAt.Format(time.RFC3339))) {
		t.Fatalf("offline hidden device omitted offline_since: %s", raw)
	}
	if !strings.Contains(string(raw), "public-peer") {
		t.Fatalf("visible peer missing from candidates: %s", raw)
	}
	if strings.Contains(string(raw), "Development host") || strings.Contains(string(raw), "secret-peer") {
		t.Fatalf("hidden devices leaked into candidates: %s", raw)
	}
}

func TestHumanQueueCancelGrantDevicesTargetsOnlyRemovedDevices(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	keep := enqueue(q, t.Context(), Pending{OwnerUserID: "u1", DeviceID: "dev-keep", GrantID: "grant-1"})
	drop := enqueue(q, t.Context(), Pending{OwnerUserID: "u1", DeviceID: "dev-drop", GrantID: "grant-1"})
	other := enqueue(q, t.Context(), Pending{OwnerUserID: "u1", DeviceID: "dev-drop", GrantID: "grant-2"})
	awaitPending(t, q, 3)

	q.CancelGrantDevices("grant-1", device.SelectedDevicesScope("dev-keep").Allows)
	awaitDecision(t, drop, "denied")
	for _, request := range awaitPending(t, q, 2) {
		resolveHumanApproval(t, q, request, true)
	}
	awaitDecision(t, keep, "approved")
	awaitDecision(t, other, "approved")
}

func TestRouterRejectsStaleAllowBeforeDispatch(t *testing.T) {
	for _, mode := range []string{"ask", "deny"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, next, queue, target := testRouter(t, device.ModeAllow)
				evaluated, release := make(chan struct{}), make(chan struct{})
				checks := 0
				r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
					checks++
					if checks > 1 {
						return device.EvaluateEffective("read_file", "", mode, false, false), nil
					}
					decision := device.EvaluateEffective("read_file", "", "allow", false, false)
					close(evaluated)
					<-release
					return decision, nil
				})
				done := callAsync(identityContext(t.Context()), r, target, device.ExecRequest{Name: "read_file"})
				<-evaluated
				err := queue.UpdatePolicies(t.Context(), target.DeviceID, map[string]string{"read_file": mode}, func(items []Pending) ([]string, error) {
					close(release)
					synctest.Wait()
					if len(items) != 1 || len(next.calls()) != 0 {
						t.Fatalf("stale allow reached dispatch during policy update: items=%+v calls=%+v", items, next.calls())
					}
					return []string{items[0].ID}, nil
				})
				testutil.NoError(t, err)
				requireCallFailure(t, awaitCall(t, done), "denied")
				if checks != 1 || queue.PendingCount() != 0 || len(next.calls()) != 0 {
					t.Fatalf("obsolete allow retried: checks=%d pending=%d calls=%d", checks, queue.PendingCount(), len(next.calls()))
				}
			})
		})
	}
}

func TestRouterPolicyChangeDoesNotReopenApproval(t *testing.T) {
	r, next, queue, target := testRouter(t, device.ModeAsk)
	var checks atomic.Int32
	r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
		if checks.Add(1) == 1 {
			return device.EvaluateEffective("read_file", "ask", "", false, false), nil
		}
		return device.EvaluateEffective("read_file", "allow", "", false, false), nil
	})
	done := callAsync(identityContext(t.Context()), r, target, device.ExecRequest{Name: "read_file"})
	pending := awaitPending(t, queue, 1)[0]
	testutil.NoError(t, queue.UpdatePolicies(t.Context(), target.DeviceID, map[string]string{"read_file": "allow"}, func([]Pending) ([]string, error) {
		return []string{pending.ID}, nil
	}))
	requireCallFailure(t, awaitCall(t, done), "denied")
	if checks.Load() != 1 || queue.PendingCount() != 0 || len(next.calls()) != 0 {
		t.Fatalf("obsolete approval retried: checks=%d pending=%d calls=%d", checks.Load(), queue.PendingCount(), len(next.calls()))
	}
}

func TestRouterRevocationDoesNotReopenApproval(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel func(*HumanQueue)
	}{
		{"user", func(q *HumanQueue) { q.CancelUser("user") }},
		{"grant", func(q *HumanQueue) { q.CancelGrant("grant") }},
		{"device", func(q *HumanQueue) { q.CancelDevice("pc") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, next, queue, target := testRouter(t, device.ModeAsk)
			var checks atomic.Int32
			r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
				checks.Add(1)
				return device.EvaluateEffective("read_file", "ask", "", false, false), nil
			})
			done := callAsync(identityContext(t.Context()), r, target, device.ExecRequest{Name: "read_file"})
			awaitPending(t, queue, 1)
			tc.cancel(queue)
			requireCallFailure(t, awaitCall(t, done), "denied")
			if checks.Load() != 1 || queue.PendingCount() != 0 || len(next.calls()) != 0 {
				t.Fatalf("revoked request remained active: checks=%d pending=%d calls=%d", checks.Load(), queue.PendingCount(), len(next.calls()))
			}
		})
	}
}

func TestRouterRejectsInvalidationDuringFinalApprovalCheck(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "unchanged_policy"
		if changed {
			name = "changed_policy"
		}
		t.Run(name, func(t *testing.T) {
			r, next, queue, target := testRouter(t, device.ModeAsk)
			checks := 0
			r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
				checks++
				if checks == 2 {
					err := queue.UpdatePolicies(t.Context(), target.DeviceID, map[string]string{"read_file": "deny"}, func(pending []Pending) ([]string, error) {
						var ids []string
						if changed {
							for _, request := range pending {
								ids = append(ids, request.ID)
							}
						}
						return ids, nil
					})
					if err != nil {
						return device.PolicyDecision{}, err
					}
				}
				return device.EvaluateEffective("read_file", "ask", "", false, false), nil
			})
			done := callAsync(identityContext(t.Context()), r, target, device.ExecRequest{Name: "read_file"})
			resolveHumanApproval(t, queue, awaitPending(t, queue, 1)[0], true)
			result := awaitCall(t, done)
			if changed {
				requireCallFailure(t, result, "denied")
				testutil.Requiref(t, len(next.calls()) == 0, "stale approval reached execution: %+v", result)
			} else if result.IsError || len(next.calls()) != 1 {
				t.Fatalf("policy write with unchanged effective policy blocked dispatch: %+v", result)
			}
		})
	}
}

func TestRouterCancelsDispatchOnUserRevocation(t *testing.T) {
	r, next, queue, target := testRouter(t, device.ModeAllow)
	started := make(chan struct{})
	next.dispatch = func(ctx context.Context, _ recordedCall) device.Result {
		close(started)
		<-ctx.Done()
		return device.StatusFailure("cancelled", "tool call was cancelled")
	}
	done := callAsync(identityContext(t.Context()), r, target, device.ExecRequest{Name: "read_file"})
	testutil.Receive(t, started, 2*time.Second, "dispatch did not start")
	queue.CancelUser("user")
	requireCallFailure(t, awaitCall(t, done), "cancelled")
}

func TestRouterCancelsApprovedDispatchOnlyOnEffectivePolicyChange(t *testing.T) {
	r, next, queue, target := testRouter(t, device.ModeAsk)
	started := make(chan context.Context, 1)
	next.dispatch = func(ctx context.Context, _ recordedCall) device.Result {
		started <- ctx
		<-ctx.Done()
		return device.StatusFailure("cancelled", "tool call was cancelled")
	}
	done := callAsync(identityContext(t.Context()), r, target, device.ExecRequest{Name: "read_file"})
	pending := awaitPending(t, queue, 1)[0]
	resolveHumanApproval(t, queue, pending, true)
	ctx := testutil.Receive(t, started, 2*time.Second, "dispatch did not start")
	for _, mode := range []string{"ask", "deny"} {
		err := queue.UpdatePolicies(t.Context(), target.DeviceID, map[string]string{"read_file": mode}, func(items []Pending) ([]string, error) {
			if len(items) != 1 || items[0].ID != pending.ID || items[0].OwnerUserID != pending.OwnerUserID {
				t.Fatalf("wrong in-flight policy snapshot: %+v", items)
			}
			if mode == "deny" {
				return []string{pending.ID}, nil
			}
			return nil, nil
		})
		testutil.NoError(t, err)
		if mode == "ask" && ctx.Err() != nil {
			t.Fatal("unchanged policy cancelled dispatch")
		}
	}
	requireCallFailure(t, awaitCall(t, done), "cancelled")
}

func TestRouterReturnsHumanApprovalFailures(t *testing.T) {
	for status, source := range map[string]string{"denied": "human", "cancelled": "", "approval_timeout": "timeout"} {
		t.Run(status, func(t *testing.T) {
			r, next, queue, target := testRouter(t, device.ModeAsk)
			ctx, cancel := context.WithCancel(identityContext(t.Context()))
			defer cancel()
			done := callAsync(ctx, r, target, device.ExecRequest{Name: "read_file"})
			if status != "approval_timeout" {
				pending := awaitPending(t, queue, 1)[0]
				if status == "denied" {
					resolveHumanApproval(t, queue, pending, false)
				} else {
					cancel()
				}
			}
			result := awaitCall(t, done)
			requireCallFailure(t, result, status)
			requireFailureSource(t, result, source)
			testutil.Require(t, queue.PendingCount() == 0 && len(next.calls()) == 0, "failed approval remained active")
		})
	}
}
