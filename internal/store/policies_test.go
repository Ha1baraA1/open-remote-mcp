package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func policyTestDevice(t *testing.T, db *Store, owner, id string) device.ResolvedTarget {
	t.Helper()
	token, err := db.CreateDeviceOwned(t.Context(), id, "Policy test device", owner)
	testutil.NoError(t, err)
	return device.ResolvedTarget{DeviceID: id, OwnerUserID: owner, TokenHash: deviceTokenHash(token)}
}

func policyTestPAT(t *testing.T, db *Store, owner User, devices, tools []string) device.CallInfo {
	t.Helper()
	scope := device.AllDevicesScope()
	if devices != nil {
		scope = device.SelectedDevicesScope(devices...)
	}
	token, _, err := db.CreateAccessToken(t.Context(), CreateAccessTokenInput{
		Name: "policy-test", OwnerUserID: owner.ID, ExpectedUserEpoch: owner.TokenEpoch,
		DeviceScope: scope, AllowedTools: tools,
	})
	testutil.NoError(t, err)
	return device.CallInfo{ClientID: PATClientPrefix + token.ID, GrantID: token.GrantID, AuthType: "pat",
		OwnerUserID: owner.ID, UserEpoch: token.UserEpoch, TokenEpoch: token.Epoch,
		DeviceScope: token.DeviceScope, AllowedTools: token.AllowedTools}
}

func policyDecision(t *testing.T, db *Store, target device.ResolvedTarget, tool string, call device.CallInfo) device.PolicyDecision {
	t.Helper()
	decision, err := db.EvaluateToolCall(t.Context(), target, tool, call)
	testutil.NoError(t, err)
	return decision
}

func TestEvaluateToolCallRechecksDeviceCredential(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, db)
	call := policyTestPAT(t, db, admin, nil, nil)
	target := policyTestDevice(t, db, admin.ID, "pc")
	target.Generation = 1
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"write_file": "ask"}))
	inherited := device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceHubGlobal, HubMode: device.ModeAsk,
		SyncHumanTimeoutSeconds: 90, AsyncHumanTimeoutSeconds: 1800}
	if got := policyDecision(t, db, target, "write_file", call); got != inherited {
		t.Fatalf("enabled device decision = %+v, want %+v", got, inherited)
	}
	next, err := db.RotateDeviceToken(ctx, "pc")
	testutil.NoError(t, err)
	changed := device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourceAuthGate, HubMode: device.ModeAsk, DenyReason: "device_changed"}
	if got := policyDecision(t, db, target, "write_file", call); got != changed {
		t.Fatalf("rotated credential decision = %+v, want %+v", got, changed)
	}
	target.TokenHash = deviceTokenHash(next)
	testutil.NoError(t, db.SetDeviceEnabled(ctx, "pc", false))
	disabled := changed
	disabled.DenyReason = "device_disabled"
	if got := policyDecision(t, db, target, "write_file", call); got != disabled {
		t.Fatalf("disabled device decision = %+v, want %+v", got, disabled)
	}
	target.TokenHash = ""
	if got := policyDecision(t, db, target, "write_file", call); got != changed {
		t.Fatalf("empty credential decision = %+v, want %+v", got, changed)
	}
}

func TestEvaluateToolCallResolvesAgentPolicyAndPATScope(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, db)
	first := policyTestDevice(t, db, admin.ID, "pc-a")
	second := policyTestDevice(t, db, admin.ID, "pc-b")
	call := policyTestPAT(t, db, admin, []string{first.DeviceID}, []string{"read_file", "write_file", "session_start"})
	if _, err := db.db.ExecContext(ctx, `UPDATE devices SET disabled_tools_json = $1, ask_tools_json = $2 WHERE id = $3`,
		`["session_start"]`, `["write_file"]`, first.DeviceID); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, db.AuthenticateCall(ctx, call))
	localAsk := device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceAgentLocal, HubMode: device.ModeAllow, AgentLocalAsk: true,
		SyncHumanTimeoutSeconds: 90, AsyncHumanTimeoutSeconds: 1800}
	if got := policyDecision(t, db, first, "write_file", call); got != localAsk {
		t.Fatalf("persisted agent ask decision = %+v, want %+v", got, localAsk)
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"write_file": "ask"}))
	scopeDeny := device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourcePATScope, HubMode: device.ModeAllow, DenyReason: "pat_scope"}
	for _, tc := range []struct {
		target device.ResolvedTarget
		tool   string
		want   device.PolicyDecision
	}{
		{first, "read_file", device.PolicyDecision{Mode: device.ModeAllow, Source: device.SourceHubGlobal, HubMode: device.ModeAllow}},
		{first, "write_file", device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceHubGlobal, HubMode: device.ModeAsk, AgentLocalAsk: true}},
		{first, "session_start", device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourceAgentLocal, HubMode: device.ModeAllow, DenyReason: "agent_disabled"}},
		{first, "run_command", scopeDeny},
		{second, "read_file", scopeDeny},
	} {
		if tc.want != scopeDeny {
			tc.want.SyncHumanTimeoutSeconds, tc.want.AsyncHumanTimeoutSeconds = 90, 1800
		}
		if got := policyDecision(t, db, tc.target, tc.tool, call); got != tc.want {
			t.Fatalf("%s/%s decision = %+v, want %+v", tc.target.DeviceID, tc.tool, got, tc.want)
		}
	}
	testutil.NoError(t, db.SetPaused(ctx, true))
	if got := policyDecision(t, db, first, "read_file", call); got.Mode != device.ModeDeny || got.Source != device.SourceAuthGate || got.DenyReason != "paused" {
		t.Fatalf("paused decision = %+v", got)
	}
}

func TestEvaluateToolCallRechecksOAuthAuthorization(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	seedGrantTestStore(t, db)
	grant := grantTestIssue(t, db, "policy-grant", "")
	target := policyTestDevice(t, db, grant.UserID, "pc")
	call := device.CallInfo{OwnerUserID: grant.UserID, ClientID: grant.ClientID, GrantID: grant.GrantID,
		UserEpoch: grant.UserEpoch, TokenEpoch: grant.Epoch, AuthType: "oauth"}
	testutil.NoError(t, db.AuthenticateCall(ctx, call))
	if got := policyDecision(t, db, target, "read_file", call); got.Mode != device.ModeAllow {
		t.Fatalf("active OAuth decision = %+v", got)
	}
	reject := func(call device.CallInfo) {
		t.Helper()
		if err := db.AuthenticateCall(ctx, call); !errors.Is(err, ErrInvalid) {
			t.Fatalf("OAuth call auth = %v, want ErrInvalid", err)
		}
		if got := policyDecision(t, db, target, "read_file", call); got.Mode != device.ModeDeny || got.Source != device.SourceAuthGate || got.DenyReason != "revoked" {
			t.Fatalf("invalid OAuth decision = %+v", got)
		}
	}
	stale := call
	stale.TokenEpoch++
	reject(stale)
	stale = call
	stale.UserEpoch++
	reject(stale)
	stale = call
	stale.AuthType = "pat"
	reject(stale)
	if owner, revoked, err := db.RevokeOAuthGrantByID(ctx, grant.GrantID, grant.ClientID); err != nil || !revoked || owner != grant.UserID {
		t.Fatalf("revoke grant = %q, %t, %v", owner, revoked, err)
	}
	reject(call)
}

func TestEvaluateToolCallAndAuthenticateAfterConnectionWait(t *testing.T) {
	db := postgresTestStore(t)
	admin := bootstrapTestAdmin(t, db)
	target := policyTestDevice(t, db, admin.ID, "pc")
	call := policyTestPAT(t, db, admin, nil, nil)
	db.db.SetMaxOpenConns(1)

	type gateResult struct {
		decision device.PolicyDecision
		err      error
	}
	for _, tc := range []struct {
		name string
		read func(context.Context) gateResult
		want gateResult
	}{
		{"AuthenticateCall", func(ctx context.Context) gateResult {
			return gateResult{err: db.AuthenticateCall(ctx, call)}
		}, gateResult{err: ErrInvalid}},
		{"EvaluateToolCall", func(ctx context.Context) gateResult {
			decision, err := db.EvaluateToolCall(ctx, target, "read_file", call)
			return gateResult{decision, err}
		}, gateResult{decision: device.PolicyDecision{
			Mode: device.ModeDeny, Source: device.SourceAuthGate, HubMode: device.ModeAllow, DenyReason: "revoked",
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := db.db.Conn(ctx)
			testutil.NoError(t, err)
			defer conn.Close()
			if _, err := conn.ExecContext(ctx, `UPDATE access_tokens SET expires_at = NULL WHERE grant_id = $1`, call.GrantID); err != nil {
				t.Fatal(err)
			}
			waits := db.db.Stats().WaitCount
			result := make(chan gateResult, 1)
			go func() { result <- tc.read(ctx) }()
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for db.db.Stats().WaitCount == waits {
				select {
				case got := <-result:
					t.Fatalf("call finished before waiting for the connection: %+v", got)
				case <-ctx.Done():
					t.Fatal("call did not wait for the connection")
				case <-ticker.C:
				}
			}
			if _, err := conn.ExecContext(ctx, `UPDATE access_tokens SET expires_at = $1 WHERE grant_id = $2`,
				time.Now().UnixNano(), call.GrantID); err != nil {
				t.Fatal(err)
			}
			testutil.NoError(t, conn.Close())
			select {
			case got := <-result:
				if got.decision != tc.want.decision || !errors.Is(got.err, tc.want.err) {
					t.Fatalf("expired PAT outcome = %+v, want %+v", got, tc.want)
				}
			case <-ctx.Done():
				t.Fatal("call did not finish after releasing the connection")
			}
		})
	}
}

func TestToolPolicyInheritanceAndGroupUpdates(t *testing.T) {
	ctx := t.Context()
	db := postgresTestStore(t)
	admin := bootstrapTestAdmin(t, db)
	target := policyTestDevice(t, db, admin.ID, "nas")
	call := policyTestPAT(t, db, admin, nil, nil)
	count := 0
	groupRules := make(map[string]string)
	for _, group := range device.ToolGroups() {
		for _, tool := range group.Tools {
			count++
			if mode := policyDecision(t, db, target, tool, call).Mode; mode != device.ModeAllow {
				t.Fatalf("default mode for %s = %q, want allow", tool, mode)
			}
			if group.ID == "terminal" {
				groupRules[tool] = "ask"
			}
		}
	}
	if count != 15 || len(groupRules) != 6 {
		t.Fatalf("tools = %d, terminal tools = %d", count, len(groupRules))
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", groupRules))
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{"run_command": "deny", "session_read": "allow"}))
	for tool, want := range map[string]device.PolicyMode{"run_command": device.ModeDeny, "session_start": device.ModeAsk, "session_read": device.ModeAllow, "read_file": device.ModeAllow} {
		if mode := policyDecision(t, db, target, tool, call).Mode; mode != want {
			t.Fatalf("effective mode for %s = %q, want %q", tool, mode, want)
		}
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{"run_command": ""}))
	if mode := policyDecision(t, db, target, "run_command", call).Mode; mode != device.ModeAsk {
		t.Fatalf("removed override did not inherit: %q", mode)
	}
	if err := db.SetToolPolicies(ctx, "unknown", map[string]string{"read_file": "deny"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted unknown policy scope: %v", err)
	}
}

func TestToolPolicyValidationIsAtomic(t *testing.T) {
	ctx := t.Context()
	db := postgresTestStore(t)
	admin := bootstrapTestAdmin(t, db)
	target := policyTestDevice(t, db, admin.ID, "pc")
	call := policyTestPAT(t, db, admin, nil, nil)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"run_command": "ask"}))
	for _, update := range []map[string]string{
		{"run_command": "allow", "session_start": "invalid"},
		{"run_command": "allow", "ping": "deny"},
		{"run_command": "allow", "unknown": "deny"},
	} {
		if err := db.SetToolPolicies(ctx, "pc", update); !errors.Is(err, ErrInvalidToolRule) {
			t.Fatalf("accepted invalid batch: %v", err)
		}
		if mode := policyDecision(t, db, target, "run_command", call).Mode; mode != device.ModeAsk {
			t.Fatalf("invalid batch partially applied: %q", mode)
		}
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"write_file": "deny"}))
	if err := db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "allow"}); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted override of global deny: %v", err)
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"write_file": ""}))
	if mode := policyDecision(t, db, target, "write_file", call).Mode; mode != device.ModeAllow {
		t.Fatalf("removed global policy did not restore allow: %q", mode)
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"run_command": ""}))
	policies, err := db.ToolPolicies(ctx)
	testutil.Requiref(t, err == nil && len(policies) == 0, "unexpected explicit policy: %+v (%v)", policies, err)
}

func policyDraft(t *testing.T, db *Store, ref DeviceRef, actor Actor, rules map[string]ToolRule) map[string]ToolRuleChange {
	t.Helper()
	current, err := db.PolicySnapshot(t.Context(), actor.UserID)
	testutil.NoError(t, err)
	changes := make(map[string]ToolRuleChange, len(rules))
	for tool, rule := range rules {
		var override ToolRule
		if ref.ID != "*" {
			override = current.Rules[ref.ID][tool]
		}
		changes[tool] = ToolRuleChange{ToolRule: rule, ExpectedRevision: current.Defaults.PolicyRevision(ref, tool, current.Rules["*"][tool], override)}
	}
	return changes
}

func savePolicies(t *testing.T, db *Store, ref DeviceRef, actor Actor, rules map[string]ToolRule) error {
	t.Helper()
	_, err := db.SetToolRulesForActor(t.Context(), ref, policyDraft(t, db, ref, actor, rules), actor)
	return err
}

func TestToolPolicyRelaxationRequiresReauthAndRejectsBatch(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, db)
	foreign := policyTestDevice(t, db, admin.ID, "other-pc")
	testutil.NoError(t, db.SetToolPolicies(ctx, foreign.DeviceID, map[string]string{"write_file": "deny"}))
	owner, err := db.CreateUser(ctx, User{Username: "owner", DisplayName: "Owner"})
	testutil.NoError(t, err)
	target := policyTestDevice(t, db, owner.ID, "pc")
	call := policyTestPAT(t, db, owner, nil, nil)
	actor := Actor{UserID: owner.ID, SessionHash: "policy-actor", SessionEpoch: owner.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, owner.ID, "password", owner.SessionEpoch, time.Hour))
	if err := savePolicies(t, db, DeviceRef{ID: "*"}, actor, map[string]ToolRule{"write_file": {Mode: "deny"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-admin global write = %v, want ErrForbidden", err)
	}
	for _, tc := range []struct {
		global string
		want   device.PolicyMode
	}{{"", device.ModeAllow}, {"ask", device.ModeAsk}} {
		testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"write_file": tc.global}))
		if _, err := db.db.ExecContext(ctx, `UPDATE console_sessions SET reauthenticated_at = $1 WHERE session_hash = $2`,
			time.Now().Add(-11*time.Minute).UnixNano(), actor.SessionHash); err != nil {
			t.Fatal(err)
		}
		if err := savePolicies(t, db, testDeviceRef(t, db, foreign.DeviceID), actor, map[string]ToolRule{"write_file": {}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("clearing another owner's rule = %v, want ErrInvalid", err)
		}
		if err := savePolicies(t, db, testDeviceRef(t, db, target.DeviceID), actor, map[string]ToolRule{"write_file": {Mode: "deny"}}); err != nil {
			t.Fatalf("stale reauth could not tighten: %v", err)
		}
		before, err := db.ToolPolicies(ctx)
		testutil.NoError(t, err)
		batch := map[string]ToolRule{"read_file": {Mode: "deny"}, "write_file": {}}
		if err := savePolicies(t, db, testDeviceRef(t, db, target.DeviceID), actor, batch); !errors.Is(err, ErrReauthRequired) {
			t.Fatalf("clearing deny to inherited %s = %v, want ErrReauthRequired", tc.want, err)
		}
		after, err := db.ToolPolicies(ctx)
		testutil.Requiref(t, err == nil && slices.Equal(before, after), "rejected batch changed policies from %+v to %+v (%v)", before, after, err)
		if _, err := db.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, owner.ID, owner.SessionEpoch); err != nil {
			t.Fatal(err)
		}
		if err := savePolicies(t, db, testDeviceRef(t, db, target.DeviceID), actor, batch); err != nil {
			t.Fatalf("fresh reauth could not relax: %v", err)
		}
		if got := policyDecision(t, db, target, "write_file", call); got.Mode != tc.want || got.Source != device.SourceHubGlobal {
			t.Fatalf("removed deny decision = %+v, want inherited %s", got, tc.want)
		}
		if got := policyDecision(t, db, target, "read_file", call); got.Mode != device.ModeDeny || got.Source != device.SourceHubDevice {
			t.Fatalf("tightening in batch did not apply: %+v", got)
		}
		testutil.NoError(t, db.SetToolPolicies(ctx, target.DeviceID, map[string]string{"read_file": ""}))
	}
}

func TestSetToolPoliciesBatchBaselineConflictAtomicity(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, db)
	target := policyTestDevice(t, db, admin.ID, "pc-batch")
	actor := Actor{UserID: admin.ID, SessionHash: "batch-actor", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, admin.ID, "password", admin.SessionEpoch, time.Hour))
	ref := testDeviceRef(t, db, target.DeviceID)
	batch := map[string]ToolRule{"read_file": {Mode: "ask"}, "write_file": {Mode: "deny"}}
	testutil.NoError(t, db.SetToolRules(ctx, "*", map[string]ToolRule{"read_file": {Mode: "auto", OnTimeout: "deny"}}))
	for _, mutate := range []func(){
		func() {
			testutil.NoError(t, db.SetToolRules(ctx, ref.ID, map[string]ToolRule{"read_file": {SyncHumanTimeoutSeconds: new(5)}}))
		},
		func() {
			testutil.NoError(t, db.SetToolRules(ctx, "*", map[string]ToolRule{"read_file": {Mode: "auto", OnTimeout: "allow"}}))
		},
		func() {
			_, rev, err := db.ApprovalDefaults(ctx)
			testutil.NoError(t, err)
			testutil.NoError(t, db.SetApprovalDefaultsForActor(ctx, rev, ApprovalDefaults{45, 600}, actor))
		},
	} {
		changes := policyDraft(t, db, ref, actor, batch)
		mutate()
		if _, err := db.SetToolRulesForActor(ctx, ref, changes, actor); !errors.Is(err, ErrConflict) {
			t.Fatalf("stale batch = %v, want conflict", err)
		}
		got, err := db.PolicySnapshot(ctx, admin.ID)
		testutil.NoError(t, err)
		if got.Rules[ref.ID]["write_file"].Mode != "" || got.Rules[ref.ID]["read_file"].Mode != "" {
			t.Fatalf("stale batch changed policy: %+v", got.Rules)
		}
	}

	changes := policyDraft(t, db, ref, actor, batch)
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"search_files": "ask"}))
	_, err := db.SetToolRulesForActor(ctx, ref, changes, actor)
	testutil.NoError(t, err)
	got, err := db.PolicySnapshot(ctx, admin.ID)
	testutil.NoError(t, err)
	for tool, rule := range batch {
		if got.Rules[ref.ID][tool] != rule {
			t.Fatalf("%s not saved: %+v", tool, got.Rules)
		}
	}

	drafts := []map[string]ToolRuleChange{
		policyDraft(t, db, ref, actor, map[string]ToolRule{"read_file": {Mode: "deny"}}),
		policyDraft(t, db, ref, actor, map[string]ToolRule{"read_file": {Mode: "auto", OnTimeout: "deny"}}),
	}
	requireOneWinner(t, len(drafts), ErrConflict, func(i int) error {
		_, err := db.SetToolRulesForActor(ctx, ref, drafts[i], actor)
		return err
	})
}

func TestAutomaticPolicyInheritanceAndHostOverride(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, db)
	target := policyTestDevice(t, db, admin.ID, "pc")
	call := policyTestPAT(t, db, admin, nil, nil)
	testutil.NoError(t, db.SetToolRules(ctx, "*", map[string]ToolRule{
		"read_file": {Mode: "auto", OnTimeout: "allow", AsyncHumanTimeoutSeconds: new(600)},
	}))
	testutil.NoError(t, db.SetToolRules(ctx, target.DeviceID, map[string]ToolRule{
		"read_file": {SyncHumanTimeoutSeconds: new(30)},
	}))
	check := func(mode device.PolicyMode, action string, seconds int) {
		t.Helper()
		d := policyDecision(t, db, target, "read_file", call)
		if d.Mode != mode || d.OnTimeout != action || d.SyncHumanTimeoutSeconds != seconds || d.AsyncHumanTimeoutSeconds != 600 {
			t.Fatalf("approval rule = %+v, want %s/%s and %d/600 seconds", d, mode, action, seconds)
		}
	}
	check(device.ModeAuto, "allow", 30)
	target.Info.Ask = []string{"read_file"}
	check(device.ModeAsk, "", 30)
	target.Info.Ask = nil
	testutil.NoError(t, db.SetToolRules(ctx, target.DeviceID, map[string]ToolRule{"read_file": {}}))
	check(device.ModeAuto, "allow", 90)

	mustExec(t, db.db, `INSERT INTO system_state (key, value, updated_at) VALUES ('approval_defaults', '{"syncHumanTimeoutSeconds":200}', 1)`)
	if _, _, err := db.ApprovalDefaults(ctx); err == nil {
		t.Fatal("corrupt approval defaults treated as absent")
	}
	if _, err := db.EvaluateToolCall(ctx, target, "read_file", call); err == nil {
		t.Fatal("authorized with corrupt approval defaults")
	}
}

func TestAutomaticPolicyRelaxationsRequireReauth(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, db)
	target := policyTestDevice(t, db, admin.ID, "pc")
	ref := testDeviceRef(t, db, target.DeviceID)
	global := DeviceRef{ID: "*"}
	actor := Actor{UserID: admin.ID, SessionHash: "auto-actor", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, admin.ID, "oidc", admin.SessionEpoch, time.Hour))
	for _, tc := range []struct {
		name          string
		ref           DeviceRef
		before, after ToolRule
	}{
		{"human to model", ref, ToolRule{Mode: "ask"}, ToolRule{Mode: "auto", OnTimeout: "deny"}},
		{"timeout action", ref, ToolRule{Mode: "auto", OnTimeout: "deny"}, ToolRule{Mode: "auto", OnTimeout: "allow"}},
		{"shorter sync", ref, ToolRule{Mode: "auto", OnTimeout: "allow"}, ToolRule{Mode: "auto", OnTimeout: "allow", SyncHumanTimeoutSeconds: new(89)}},
		{"shorter async", ref, ToolRule{Mode: "auto", OnTimeout: "allow"}, ToolRule{Mode: "auto", OnTimeout: "allow", AsyncHumanTimeoutSeconds: new(100)}},
		{"inherited deadline", global, ToolRule{Mode: "ask"}, ToolRule{Mode: "ask", AsyncHumanTimeoutSeconds: new(50)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.ref == global {
				testutil.NoError(t, db.SetToolRules(ctx, ref.ID, map[string]ToolRule{"read_file": {Mode: "auto", OnTimeout: "allow"}}))
			}
			testutil.NoError(t, db.SetToolRules(ctx, tc.ref.ID, map[string]ToolRule{"read_file": tc.before}))
			err := savePolicies(t, db, tc.ref, actor, map[string]ToolRule{"read_file": tc.after})
			if !errors.Is(err, ErrReauthRequired) {
				t.Fatalf("relaxation result = %v", err)
			}
		})
	}
	testutil.NoError(t, savePolicies(t, db, ref, actor, map[string]ToolRule{"read_file": {Mode: "auto", OnTimeout: "deny", SyncHumanTimeoutSeconds: new(10)}}))
}

func TestCapabilityPoliciesDefaultsPATAndTierL1Reauth(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, db)
	target := policyTestDevice(t, db, admin.ID, "nas")
	ref := testDeviceRef(t, db, target.DeviceID)
	actor := Actor{UserID: admin.ID, SessionHash: "cap-actor", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, admin.ID, "oidc", admin.SessionEpoch, time.Hour))

	caps := []device.CapabilityManifest{
		{
			Name:              "k3s_logs",
			Summary:           "Read pod logs",
			ParamsSummary:     []string{"pod?"},
			InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":128}},"additionalProperties":false}`),
			MaxTimeoutSeconds: 30,
			ContractHash:      strings.Repeat("a", 64),
		},
		{
			Name:              "k3s_restart",
			Summary:           "Restart pod",
			ParamsSummary:     []string{"pod?"},
			InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":128}},"additionalProperties":false}`),
			MaxTimeoutSeconds: 30,
			RequireApproval:   true,
			ContractHash:      strings.Repeat("b", 64),
		},
	}
	capsJSON, err := json.Marshal(caps)
	testutil.NoError(t, err)
	mustExec(t, db.db, `UPDATE devices SET capabilities_json = $1 WHERE id = $2`, string(capsJSON), target.DeviceID)

	allPAT := policyTestPAT(t, db, admin, nil, nil)
	wildcardPAT := policyTestPAT(t, db, admin, nil, []string{device.ToolRunCapability})
	exactPAT := policyTestPAT(t, db, admin, nil, []string{"cap.k3s_logs"})
	readOnlyPAT := policyTestPAT(t, db, admin, nil, []string{"read_file"})

	// Default effective mode for capabilities is ModeAsk (SourceHubDevice).
	if got := policyDecision(t, db, target, "cap.k3s_logs", allPAT); got.Mode != device.ModeAsk || got.Source != device.SourceHubDevice {
		t.Fatalf("default cap decision = %+v, want ask/hub_device", got)
	}
	// Missing capability on device is denied as agent_disabled.
	if got := policyDecision(t, db, target, "cap.unknown_tool", allPAT); got.Mode != device.ModeDeny || got.Source != device.SourceAgentLocal || got.DenyReason != "agent_disabled" {
		t.Fatalf("missing cap decision = %+v, want deny/agent_disabled", got)
	}
	// PAT allowed_tools checks both "run_capability" and exact "cap.<name>".
	if got := policyDecision(t, db, target, "cap.k3s_logs", wildcardPAT); got.Mode != device.ModeAsk {
		t.Fatalf("wildcard PAT decision = %+v, want ask", got)
	}
	if got := policyDecision(t, db, target, "cap.k3s_logs", exactPAT); got.Mode != device.ModeAsk {
		t.Fatalf("exact PAT decision = %+v, want ask", got)
	}
	if got := policyDecision(t, db, target, "cap.k3s_restart", exactPAT); got.Mode != device.ModeDeny || got.Source != device.SourcePATScope {
		t.Fatalf("exact PAT mismatch = %+v, want pat_scope deny", got)
	}
	if got := policyDecision(t, db, target, "cap.k3s_logs", readOnlyPAT); got.Mode != device.ModeDeny || got.Source != device.SourcePATScope {
		t.Fatalf("readonly PAT = %+v, want pat_scope deny", got)
	}

	// Global "*" scope rejects cap.* rules.
	if err := db.SetToolRules(ctx, "*", map[string]ToolRule{"cap.k3s_logs": {Mode: "allow"}}); !errors.Is(err, ErrInvalidToolRule) {
		t.Fatalf("global cap rule error = %v, want ErrInvalidToolRule", err)
	}

	// First-time relaxation from implicit ask -> allow or auto MUST trigger TierL1 reauth.
	for _, next := range []ToolRule{{Mode: "allow"}, {Mode: "auto", OnTimeout: "deny"}} {
		err := savePolicies(t, db, ref, actor, map[string]ToolRule{"cap.k3s_logs": next})
		if !errors.Is(err, ErrReauthRequired) {
			t.Fatalf("first-time cap relaxation %+v = %v, want ErrReauthRequired", next, err)
		}
	}

	// Tightening implicit ask -> deny does not require reauth.
	testutil.NoError(t, savePolicies(t, db, ref, actor, map[string]ToolRule{"cap.k3s_logs": {Mode: "deny"}}))
	bound := target
	bound.Info.Online, bound.Info.CapabilityManifests = true, caps
	denied := policyDecision(t, db, bound, "cap.k3s_logs", allPAT)
	if denied.Mode != device.ModeDeny || denied.DenyReason != "policy_deny" {
		t.Fatalf("denied cap decision = %+v", denied)
	}
	// The request was resolved before the replacement report and the Hub deny.
	mustExec(t, db.db, `UPDATE devices SET capabilities_json = '[]' WHERE id = $1`, target.DeviceID)
	if got := policyDecision(t, db, bound, "cap.k3s_logs", allPAT); got != denied {
		t.Fatalf("withdrawn capability disclosed after Hub deny: got %+v, want %+v", got, denied)
	}
	if got := policyDecision(t, db, bound, "cap.k3s_logs", readOnlyPAT); got.DenyReason != "pat_scope" {
		t.Fatalf("Hub deny masked PAT restriction: %+v", got)
	}
	mustExec(t, db.db, `UPDATE devices SET capabilities_json = $1 WHERE id = $2`, string(capsJSON), target.DeviceID)

	// Reauthenticated actor can set allow; host require_approval still forces ModeAsk.
	_, err = db.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, admin.ID, admin.SessionEpoch)
	testutil.NoError(t, err)
	testutil.NoError(t, savePolicies(t, db, ref, actor, map[string]ToolRule{
		"cap.k3s_logs":    {Mode: "allow"},
		"cap.k3s_restart": {Mode: "allow"},
	}))
	if got := policyDecision(t, db, target, "cap.k3s_logs", allPAT); got.Mode != device.ModeAllow {
		t.Fatalf("allowed cap decision = %+v", got)
	}
	if got := policyDecision(t, db, target, "cap.k3s_restart", allPAT); got.Mode != device.ModeAsk || !got.AgentLocalAsk {
		t.Fatalf("require_approval cap decision = %+v, want ask with AgentLocalAsk", got)
	}
}
