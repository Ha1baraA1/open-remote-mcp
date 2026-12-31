package toolpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRouterUsesTheHumanDeadlineAtAdjudication(t *testing.T) {
	for _, tc := range []struct {
		name       string
		advance    time.Duration
		cancel     bool
		wantSource ApprovalSource
		wantStatus string
	}{
		{"deny immediately before deadline", time.Second - time.Nanosecond, false, ApprovalHuman, "denied"},
		{"deny at deadline", time.Second, false, ApprovalTimeout, ""},
		{"caller timeout first", time.Second, true, ApprovalNone, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, next, q, target := testRouter(t, ModeAuto)
				r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
					return device.PolicyDecision{Mode: ModeAuto, OnTimeout: "allow"}, nil
				})
				r.review = func(context.Context, store.ModelRequest) (store.ModelReview, error) {
					time.Sleep(3 * time.Second)
					return store.ModelReview{ReasonCode: "model_timeout"}, nil
				}
				ctx := identityContext(t.Context())
				if tc.cancel {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, 4*time.Second-time.Nanosecond)
					defer cancel()
				}
				done := make(chan device.CallResult, 1)
				go func() { done <- r.Call(ctx, target, device.ExecRequest{Name: "read_file"}) }()
				synctest.Wait()
				testutil.Require(t, q.PendingCount() == 0, "model phase occupied a human slot")
				time.Sleep(3 * time.Second)
				synctest.Wait()
				item := awaitPending(t, q, 1)[0]
				if time.Until(item.ExpiresAt) != time.Second {
					t.Fatalf("model time reduced human deadline: %v", item.ExpiresAt)
				}
				time.Sleep(tc.advance)
				_, accepted := q.ResolvePendingForUser(t.Context(), "user", item.ID, false)
				result := <-done
				if accepted != (tc.wantSource == ApprovalHuman) || result.ApprovalSource != tc.wantSource ||
					result.Dispatched != (tc.wantStatus == "") || len(next.calls()) > 1 || q.PendingCount() != 0 {
					t.Fatalf("accepted=%t result=%+v pending=%d", accepted, result, q.PendingCount())
				}
				if tc.wantStatus != "" {
					requireCallFailure(t, result.Result, tc.wantStatus)
				}
			})
		})
	}
}

func TestRouterReviewsOnlyEligibleAutoCalls(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tool     string
		mode     device.PolicyMode
		action   string
		reason   string
		source   ApprovalSource
		localAsk bool
	}{
		{name: "approve", tool: "read_file", mode: ModeAuto, action: "approve", reason: "within_policy", source: ApprovalAuto},
		{name: "deny", tool: "read_file", mode: ModeAuto, action: "deny", reason: "outside_scope", source: ApprovalAuto},
		{name: "escalate", tool: "read_file", mode: ModeAuto, action: "escalate", reason: "insufficient_context", source: ApprovalHuman},
		{name: "existing_ask", tool: "read_file", mode: ModeAsk, source: ApprovalHuman},
		{name: "agent_local_ask", tool: "read_file", mode: ModeAuto, localAsk: true, source: ApprovalHuman},
		{name: "stateless_command", tool: "run_command", mode: ModeAuto, action: "approve", reason: "within_policy", source: ApprovalAuto},
		{name: "hard_blocked_session", tool: "session_send", mode: ModeAsk, source: ApprovalHuman},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, next, queue, target := testRouter(t, tc.mode)
			if tc.localAsk {
				r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
					return device.EvaluateEffective("read_file", "auto", "", false, true), nil
				})
			}
			req := device.ExecRequest{Name: tc.tool, Args: json.RawMessage(`{}`)}
			reviews := 0
			r.review = func(_ context.Context, review store.ModelRequest) (store.ModelReview, error) {
				reviews++
				if review.ID == "" || review.Tool != tc.tool || review.Target.Info.Platform != target.Info.Platform || !bytes.Equal(review.Args, req.Args) || queue.PendingCount() != 0 {
					t.Error("review input changed or model phase appeared in human queue")
				}
				return store.ModelReview{ModelDecision: tc.action, ReasonCode: tc.reason}, nil
			}
			done := callAsync(identityContext(t.Context()), r, target, req)
			if tc.source == ApprovalHuman {
				pending := awaitPending(t, queue, 1)[0]
				testutil.Require(t, len(next.calls()) == 0, "tool reached execution without human approval")
				resolveHumanApproval(t, queue, pending, true)
			}
			result := awaitCall(t, done)
			if tc.action == "deny" {
				requireCallFailure(t, result, "denied")
				requireFailureSource(t, result, "auto")
				testutil.Require(t, len(next.calls()) == 0, "gate denial permitted dispatch")
			} else if result.IsError || len(next.calls()) != 1 || next.calls()[0].target.ApprovalSource != tc.source ||
				next.calls()[0].target.ApprovalFingerprint != target.Info.ApprovalScope().Fingerprint() {
				t.Fatalf("approved tool did not execute: %+v", result)
			}
			if reviews > 1 || (reviews == 1) != (tc.action != "") || queue.PendingCount() != 0 {
				t.Fatalf("unexpected reviews=%d pending=%d", reviews, queue.PendingCount())
			}
		})
	}
}

func TestRouterCancelsInFlightReviewWithoutRetry(t *testing.T) {
	for _, change := range []string{"policy", "revoked"} {
		t.Run(change, func(t *testing.T) {
			r, next, queue, target := testRouter(t, device.ModeAuto)
			var checks atomic.Int32
			r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
				checks.Add(1)
				return device.PolicyDecision{Mode: ModeAuto, OnTimeout: "allow"}, nil
			})
			started := make(chan struct{}, 2)
			r.review = func(ctx context.Context, _ store.ModelRequest) (store.ModelReview, error) {
				started <- struct{}{}
				<-ctx.Done()
				return store.ModelReview{ModelDecision: "approve"}, nil
			}
			done := callAsync(identityContext(t.Context()), r, target, device.ExecRequest{Name: "read_file"})
			testutil.Receive(t, started, 2*time.Second, "review did not start")
			if change == "policy" {
				testutil.NoError(t, queue.UpdatePolicies(t.Context(), target.DeviceID, map[string]string{"read_file": "allow"}, func(items []Pending) ([]string, error) {
					if len(items) != 1 || items[0].DeviceID != target.DeviceID {
						t.Fatalf("unexpected calls under review: %+v", items)
					}
					return []string{items[0].ID}, nil
				}))
			} else {
				queue.CancelGrant("grant")
			}
			requireCallFailure(t, awaitCall(t, done), "denied")
			testutil.Require(t, len(next.calls()) == 0 && checks.Load() == 1, "obsolete review reached another approval or execution")
			testutil.Require(t, len(started) == 0 && queue.PendingCount() == 0, "finished review left an approval active")
		})
	}
}

func TestRouterDoesNotReuseReviewAfterDeviceWorkspaceChanges(t *testing.T) {
	r, next, _, target := testRouter(t, device.ModeAuto)
	target.Info.Workspace = "/reviewed"
	next.records[0].Info.Workspace = target.Info.Workspace
	r.review = func(context.Context, store.ModelRequest) (store.ModelReview, error) {
		next.records[0].Info.Workspace = "/different"
		return store.ModelReview{ModelDecision: "approve"}, nil
	}
	result := r.Call(identityContext(t.Context()), target, device.ExecRequest{Name: "read_file"})
	requireCallFailure(t, result.Result, device.ApprovalContextChanged)
	testutil.Require(t, len(next.calls()) == 0, "approval survived a change to the workspace seen by the reviewer")
}
