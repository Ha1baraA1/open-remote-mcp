package toolpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRouterCommitsOneSynchronousApproval(t *testing.T) {
	for _, tc := range []struct {
		name, action, reason, status, outcome string
		source                                ApprovalSource
	}{
		{"timeout after model escalation", "allow", "destructive_action", "approval_timeout", "denied", ApprovalTimeout},
		{"allow without upstream", "allow", "not_configured", "", "approved", ApprovalTimeout},
		{"timeout without upstream", "deny", "not_configured", "approval_timeout", "denied", ApprovalTimeout},
		{"host forces human", "allow", "", "approval_timeout", "expired", ApprovalTimeout},
		{"human denies stale model", "allow", "interrupted", "denied", "denied", ApprovalHuman},
		{"cancelled", "allow", "not_configured", "cancelled", "cancelled", ApprovalNone},
		{"policy changed", "allow", "not_configured", "denied", "invalidated", ApprovalNone},
		{"revoked", "allow", "not_configured", "denied", "invalidated", ApprovalNone},
		{"queue full", "allow", "not_configured", "busy", "failed", ApprovalNone},
		{"configuration unavailable", "allow", "", "unavailable", "failed", ApprovalNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := storetest.Open(t)
			owner := createRouterOwner(t, db, "tester")
			host := createRouterDevice(t, db, owner.ID, "pc")
			if tc.name == "host forces human" {
				host.Info.Ask = []string{"read_file"}
			}
			next := &recordingCaller{records: []device.DeviceRecord{host}}
			identity, token := createRouterPAT(t, db, owner)
			target := resolveRouterTarget(t, next, identity)
			rule := store.ToolRule{Mode: "auto", OnTimeout: tc.action, SyncHumanTimeoutSeconds: new(1)}
			testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{"read_file": rule}))
			q := NewHumanQueue(nil)
			defer q.Close()
			if tc.name == "queue full" {
				q.limit = 0
			}
			reviews := 0
			r := NewRouter(db, next, q, func(context.Context, store.ModelRequest) (store.ModelReview, error) {
				reviews++
				switch tc.name {
				case "configuration unavailable":
					return store.ModelReview{}, errors.New("configuration unavailable")
				case "human denies stale model":
					return store.ModelReview{Model: "old", ModelDecision: "approve", ReasonCode: "within_policy", Revision: "replaced"}, nil
				case "timeout after model escalation":
					return store.ModelReview{Model: "test", ModelDecision: "escalate", ReasonCode: "destructive_action"}, nil
				default:
					return store.ModelReview{ReasonCode: "not_configured"}, nil
				}
			})
			callCtx, cancel := context.WithCancel(device.WithCallInfo(ctx, identity))
			defer cancel()
			done := callAsync(callCtx, r, target, device.ExecRequest{Name: "read_file", Args: json.RawMessage(`{"path":"private"}`)})
			var pending Pending
			if tc.outcome != "failed" {
				audit := awaitPending(t, q, 1)[0]
				pending = q.PendingPreviewForUser(owner.ID, 128)[0]
				wantAction := tc.action
				switch tc.name {
				case "host forces human":
					wantAction = ""
				case "timeout after model escalation":
					wantAction = "deny"
				}
				if pending.ReasonCode != tc.reason || pending.OnTimeout != wantAction || audit.OnTimeout != wantAction ||
					pending.ExpiresAt.Sub(pending.CreatedAt) != time.Second {
					t.Fatalf("unexpected pending approval: %+v audit: %+v", pending, audit)
				}
				switch tc.name {
				case "timeout after model escalation":
					rule.SyncHumanTimeoutSeconds = new(60)
					testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{"read_file": rule}))
				case "cancelled":
					cancel()
				case "revoked":
					_, err := db.RevokeAccessTokenOwned(ctx, token, owner.ID)
					testutil.NoError(t, err)
				case "policy changed":
					rule.OnTimeout = "deny"
					testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{"read_file": rule}))
				case "human denies stale model":
					testutil.NoError(t, NewApprovalHub(q, nil).ResolveForUser(ctx, owner.ID, pending.ID, false))
				}
			}
			result := awaitCall(t, done)
			if tc.status != "" {
				requireCallFailure(t, result, tc.status)
			} else if result.IsError {
				t.Fatalf("timeout approval did not execute: %+v", result)
			}
			calls := next.calls()
			if (len(calls) == 1) != (tc.status == "") || len(calls) > 1 || len(calls) == 1 &&
				(calls[0].target.ApprovalSource != tc.source || calls[0].target.ApprovalFingerprint != pending.Scope.Fingerprint()) {
				t.Fatalf("unexpected dispatches: %+v", calls)
			}
			if (reviews == 0) != (tc.name == "host forces human") || reviews > 1 || q.PendingCount() != 0 {
				t.Fatalf("reviews=%d pending=%d", reviews, q.PendingCount())
			}
			history, _, err := db.ApprovalHistory(ctx, owner.ID, store.ApprovalHistoryFilter{Limit: 10})
			testutil.NoError(t, err)
			if len(history) != 1 {
				t.Fatalf("approval history length = %d", len(history))
			}
			a := history[0]
			if a.Source != tc.source || a.Outcome != tc.outcome || a.ReasonCode != tc.reason || a.HumanTimeoutSeconds != 1 ||
				(a.HumanStartedAt == nil) != (tc.outcome == "failed") || (a.DecidedBy == owner.ID) != (tc.source == ApprovalHuman) {
				t.Fatalf("unexpected approval history: %+v", a)
			}
			if a.HumanStartedAt != nil && (a.ID != pending.ID || a.OnTimeout != pending.OnTimeout || !a.ExpiresAt().Equal(pending.ExpiresAt) ||
				a.Source == ApprovalTimeout && a.ResolvedAt.Before(pending.ExpiresAt)) {
				t.Fatalf("approval deadline changed: %+v", a)
			}
			if tc.reason == "interrupted" && a.ModelDecision != "" {
				t.Fatal("stored an obsolete model verdict")
			}
		})
	}
}

func createRouterDevice(t *testing.T, db *store.Store, owner, id string) device.DeviceRecord {
	t.Helper()
	if _, err := db.CreateDeviceOwned(t.Context(), id, "Test host", owner); err != nil {
		t.Fatal(err)
	}
	row, err := db.DeviceOwned(t.Context(), id, owner)
	testutil.NoError(t, err)
	return device.DeviceRecord{TokenHash: row.TokenHash, Epoch: 1,
		Info: device.Info{ID: row.ID, OwnerUserID: row.OwnerUserID, Description: row.Description, Online: true}}
}

func createRouterOwner(t *testing.T, db *store.Store, username string) store.User {
	t.Helper()
	user, err := db.CreateUser(t.Context(), store.User{Username: username, DisplayName: username})
	testutil.NoError(t, err)
	return user
}

func createRouterPAT(t *testing.T, db *store.Store, owner store.User) (device.CallInfo, string) {
	t.Helper()
	pat, _, err := db.CreateAccessToken(t.Context(), store.CreateAccessTokenInput{
		Name: "policy-test", OwnerUserID: owner.ID, ExpectedUserEpoch: owner.TokenEpoch,
		DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	return device.CallInfo{RequestID: "request", AuthType: "pat", OwnerUserID: owner.ID,
		ClientID: store.PATClientPrefix + pat.ID, GrantID: pat.GrantID, UserEpoch: pat.UserEpoch,
		TokenEpoch: pat.Epoch, DeviceScope: pat.DeviceScope}, pat.ID
}

func resolveRouterTarget(t *testing.T, caller device.Catalog, identity device.CallInfo) device.ResolvedTarget {
	t.Helper()
	outcome := device.NewResolver(caller).Resolve(t.Context(), identity, "pc", device.ResolveOptions{RequireOnline: true})
	if outcome.Failure != nil {
		t.Fatalf("initial resolution failed: %+v", *outcome.Failure)
	}
	return outcome.Target
}

type failedCommitStore struct{ policyStore }

func (s failedCommitStore) UpdateSyncApproval(ctx context.Context, a store.Approval, target device.ResolvedTarget, call device.CallInfo) (store.Approval, error) {
	if a.Source == ApprovalHuman {
		return store.Approval{}, errors.New("approval write failed")
	}
	return s.policyStore.UpdateSyncApproval(ctx, a, target, call)
}

func TestRouterReauthorizesApprovedCallAgainstStore(t *testing.T) {
	for _, change := range []string{"unchanged", "paused", "revoked", "rotated", "unavailable", "commit failure"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			db := storetest.Open(t)
			owner := createRouterOwner(t, db, "tester")
			next := &recordingCaller{records: []device.DeviceRecord{createRouterDevice(t, db, owner.ID, "pc")}}
			identity, tokenID := createRouterPAT(t, db, owner)
			testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"read_file": "ask"}))
			target := resolveRouterTarget(t, next, identity)
			queue := NewHumanQueue(nil)
			defer queue.Close()
			r := NewRouter(db, next, queue, nil)
			if change == "commit failure" {
				r.db = failedCommitStore{db}
			}
			done := callAsync(device.WithCallInfo(ctx, identity), r, target, device.ExecRequest{Name: "read_file"})
			pending := awaitPending(t, queue, 1)[0]
			testutil.Require(t, len(next.calls()) == 0, "unapproved call reached dispatch")
			wantStatus := "denied"
			var err error
			switch change {
			case "unchanged":
				wantStatus = ""
			case "paused":
				err = db.SetPaused(ctx, true)
				wantStatus = "paused"
			case "revoked":
				_, err = db.RevokeAccessTokenOwned(ctx, tokenID, owner.ID)
			case "rotated":
				_, err = db.RotateDeviceTokenOwned(ctx, "pc", owner.ID)
			case "unavailable":
				err = db.Close()
				wantStatus = "unavailable"
			case "commit failure":
				wantStatus = "unavailable"
			}
			testutil.NoError(t, err)
			err = NewApprovalHub(queue, nil).ResolveForUser(ctx, owner.ID, pending.ID, true)
			if (err == nil) != (wantStatus == "") {
				t.Fatalf("approval acknowledgement after %s: %v", change, err)
			}
			result := awaitCall(t, done)
			if wantStatus == "" {
				testutil.Requiref(t, !result.IsError && len(next.calls()) == 1, "approved call failed: %+v", result)
				return
			}
			requireCallFailure(t, result, wantStatus)
			if len(next.calls()) != 0 {
				t.Fatalf("approval survived %s: %+v", change, next.calls())
			}
		})
	}
}

func TestRouterAutoApprovalRechecksLiveAgentPolicy(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner := createRouterOwner(t, db, "tester")
	next := &recordingCaller{records: []device.DeviceRecord{createRouterDevice(t, db, owner.ID, "pc")}}
	identity, _ := createRouterPAT(t, db, owner)
	target := resolveRouterTarget(t, next, identity)
	testutil.NoError(t, db.SetToolRules(ctx, target.DeviceID, map[string]store.ToolRule{"read_file": {Mode: "auto", OnTimeout: "deny"}}))
	queue := NewHumanQueue(nil)
	defer queue.Close()
	reviewed := false
	gate := func(_ context.Context, review store.ModelRequest) (store.ModelReview, error) {
		reviewed = true
		// The active connection can differ from the persisted device row while
		// a replacement registration is being reconciled.
		next.records[0].Info.Ask = []string{review.Tool}
		return store.ModelReview{Model: "test", ModelDecision: "approve", ReasonCode: "within_policy"}, nil
	}
	r := NewRouter(db, next, queue, gate)
	result := r.Call(device.WithCallInfo(ctx, identity), target, device.ExecRequest{Name: "read_file"})
	requireCallFailure(t, result.Result, "denied")
	if !reviewed || len(next.calls()) != 0 {
		t.Fatalf("auto approval did not honor the Agent's current human-approval requirement: reviewed=%t, result=%+v", reviewed, result)
	}
}

func TestRouterApprovedOfflineCallUsesLiveDeviceScope(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner := createRouterOwner(t, db, "tester")
	next := &recordingCaller{records: []device.DeviceRecord{
		createRouterDevice(t, db, owner.ID, "pc"),
		createRouterDevice(t, db, owner.ID, "removed-pc"),
		createRouterDevice(t, db, owner.ID, "hidden-pc"),
		createRouterDevice(t, db, owner.ID, "kept-pc"),
	}}
	identity, tokenID := createRouterPAT(t, db, owner)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"read_file": "ask"}))
	target := resolveRouterTarget(t, next, identity)

	queue := NewHumanQueue(nil)
	defer queue.Close()
	r := NewRouter(db, next, queue, nil)
	done := callAsync(device.WithCallInfo(ctx, identity), r, target, device.ExecRequest{Name: "read_file"})
	pending := awaitPending(t, queue, 1)[0]

	// Narrow scope while awaiting approval: drop removed-pc and force pc + hidden-pc hidden.
	narrowed := device.DeviceScope{
		Mode: device.DeviceScopeSelected,
		Devices: map[string]device.DeviceScopeRule{
			"pc":        {Visibility: device.VisibilityHidden},
			"hidden-pc": {Visibility: device.VisibilityHidden},
			"kept-pc":   {Visibility: device.VisibilityInherit},
		},
	}
	_, changed, isNarrowed, err := db.SetAccessTokenDeviceScopeOwned(ctx, tokenID, owner.ID, narrowed)
	testutil.Requiref(t, err == nil && changed && isNarrowed, "SetAccessTokenDeviceScopeOwned = %v, %v, %v", changed, isNarrowed, err)

	// Take target device offline before granting approval.
	offlineAt := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	next.mu.Lock()
	next.records[0].Info.Online = false
	next.records[0].Info.OfflineSince = &offlineAt
	next.mu.Unlock()

	resolveHumanApproval(t, queue, pending, true)
	result := awaitCall(t, done)
	requireCallFailure(t, result, "offline")
	if len(next.calls()) != 0 {
		t.Fatalf("offline device reached dispatch: %+v", next.calls())
	}
	fields, ok := result.Value.(map[string]any)
	if !ok {
		t.Fatalf("unexpected failure payload type: %T (%+v)", result.Value, result.Value)
	}
	gotOffline, ok := fields["offline_since"].(*time.Time)
	if !ok || gotOffline == nil || !gotOffline.Equal(offlineAt) {
		t.Fatalf("offline_since = %v, want %v", fields["offline_since"], offlineAt)
	}
	wantCandidates := []device.RoutingCandidate{{ID: "kept-pc", Description: "Test host"}}
	if gotCandidates, ok := fields["candidates"].([]device.RoutingCandidate); !ok || !reflect.DeepEqual(gotCandidates, wantCandidates) {
		t.Fatalf("candidates = %+v, want %+v", fields["candidates"], wantCandidates)
	}
}
