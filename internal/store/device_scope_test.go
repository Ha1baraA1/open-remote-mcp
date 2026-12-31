package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func issueScopedOAuthGrant(t *testing.T, db *Store, user User, passHash, label string, scope device.DeviceScope) Grant {
	t.Helper()
	ctx := context.Background()
	f := newPasswordFlow(t, db, "scoped-flow-"+label)
	attempt, err := db.BeginPasswordAttempt(ctx, f, f.BindingHash)
	testutil.NoError(t, err)
	testutil.NoError(t, db.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, user.ID, passHash, "csrf", user.TokenEpoch, attempt))
	codeHash := "scoped-code-" + label
	_, err = db.Consent(ctx, f.ID, f.BindingHash, "csrf", codeHash, true, scope)
	testutil.NoError(t, err)
	req := testExchangeCodeRequest(f, codeHash, "scoped-grant-"+label, "scoped-refresh-"+label)
	req.RefreshTTL = refreshTTL
	g, err := db.ExchangeCode(ctx, req)
	testutil.NoError(t, err)
	return g
}

func TestDeviceScopeLifecyclePruningAndReauth(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	alice, bob := ownedUsers(t, db)
	client := Client{
		ID:           "client",
		Name:         "Test connector",
		AuthMethod:   "none",
		RedirectURIs: []string{"https://example.com/callback"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
	}
	testutil.NoError(t, db.Register(ctx, client, 10))

	tokA, err := db.CreateDeviceOwned(ctx, "dev-a", "Device A", alice.ID)
	testutil.NoError(t, err)
	tokB, err := db.CreateDeviceOwned(ctx, "dev-b", "Device B", alice.ID)
	testutil.NoError(t, err)
	testutil.NoError(t, db.SetDeviceMCPVisibilityOwned(ctx, "dev-b", false, alice.ID))
	_, err = db.CreateDeviceOwned(ctx, "bob-dev", "Bob Device", bob.ID)
	testutil.NoError(t, err)

	aliceSummaries, err := db.OwnedDeviceSummaries(ctx, alice.ID)
	testutil.NoError(t, err)
	if len(aliceSummaries) != 2 || aliceSummaries[0].ID != "dev-a" || aliceSummaries[1].ID != "dev-b" {
		t.Fatalf("unexpected Alice summaries: %+v", aliceSummaries)
	}
	bobSummaries, err := db.OwnedDeviceSummaries(ctx, bob.ID)
	testutil.NoError(t, err)
	if len(bobSummaries) != 1 || bobSummaries[0].ID != "bob-dev" {
		t.Fatalf("unexpected Bob summaries: %+v", bobSummaries)
	}

	// Cross-user or nonexistent device ID in OAuth Consent is rejected in both selected and all+inherit modes.
	badFlow := newPasswordFlow(t, db, "cross-user-consent")
	attempt, err := db.BeginPasswordAttempt(ctx, badFlow, badFlow.BindingHash)
	testutil.NoError(t, err)
	testutil.NoError(t, db.AuthenticatePasswordFlow(ctx, badFlow.ID, badFlow.BindingHash, alice.ID, alice.PasswordHash, "csrf", alice.TokenEpoch, attempt))
	for _, badScope := range []device.DeviceScope{
		device.SelectedDevicesScope("bob-dev"),
		{Mode: device.DeviceScopeAll, Devices: map[string]device.DeviceScopeRule{"bob-dev": {Visibility: device.VisibilityInherit}}},
		{Mode: device.DeviceScopeAll, Devices: map[string]device.DeviceScopeRule{"missing-dev": {Visibility: device.VisibilityInherit}}},
	} {
		if _, err := db.Consent(ctx, badFlow.ID, badFlow.BindingHash, "csrf", "bad-code", true, badScope); !errors.Is(err, ErrInvalid) {
			t.Fatalf("expected ErrInvalid for consent scope %+v, got %v", badScope, err)
		}
	}

	// Issue an OAuth grant with selected scope + visibility override, and verify refresh preserves it.
	initialScope := device.DeviceScope{
		Mode: device.DeviceScopeSelected,
		Devices: map[string]device.DeviceScopeRule{
			"dev-a": {Visibility: device.VisibilityHidden},
		},
	}
	grant := issueScopedOAuthGrant(t, db, alice, alice.PasswordHash, "g1", initialScope)
	if !reflect.DeepEqual(grant.DeviceScope, initialScope) {
		t.Fatalf("grant scope = %+v, want %+v", grant.DeviceScope, initialScope)
	}
	liveScope, err := db.AuthenticateOAuthAccess(ctx, grant.Epoch, grant.UserID, grant.UserEpoch, grant.ClientID, grant.GrantID)
	if err != nil || !reflect.DeepEqual(liveScope, initialScope) {
		t.Fatalf("AuthenticateOAuthAccess = %+v, %v", liveScope, err)
	}
	rot, err := db.RotateRefresh(ctx, "scoped-refresh-g1", "scoped-refresh-g1-next", grant.ClientID, grant.Resource, 10*time.Minute)
	if err != nil || !reflect.DeepEqual(rot.Grant.DeviceScope, initialScope) {
		t.Fatalf("RotateRefresh altered scope: %+v (%v)", rot, err)
	}

	// EvaluateToolCall parity between OAuth and PAT (including empty selected {}).
	oauthCall := device.CallInfo{
		OwnerUserID: alice.ID, ClientID: grant.ClientID, GrantID: grant.GrantID,
		UserEpoch: grant.UserEpoch, TokenEpoch: grant.Epoch, AuthType: "oauth", DeviceScope: grant.DeviceScope,
	}
	targetA := device.ResolvedTarget{DeviceID: "dev-a", OwnerUserID: alice.ID, TokenHash: deviceTokenHash(tokA)}
	targetB := device.ResolvedTarget{DeviceID: "dev-b", OwnerUserID: alice.ID, TokenHash: deviceTokenHash(tokB)}
	if dec := policyDecision(t, db, targetA, "read_file", oauthCall); dec.Mode != device.ModeAllow {
		t.Fatalf("OAuth in-scope decision = %+v", dec)
	}
	if dec := policyDecision(t, db, targetB, "read_file", oauthCall); dec.Mode != device.ModeDeny || dec.Source != device.SourcePATScope || dec.DenyReason != "pat_scope" {
		t.Fatalf("OAuth out-of-scope decision = %+v", dec)
	}

	emptyScope := device.SelectedDevicesScope()
	emptyPAT, _, err := db.CreateAccessToken(ctx, CreateAccessTokenInput{
		Name: "empty-pat", OwnerUserID: alice.ID, ExpectedUserEpoch: alice.TokenEpoch, DeviceScope: emptyScope,
	})
	testutil.NoError(t, err)
	emptyPATCall := device.CallInfo{
		OwnerUserID: alice.ID, ClientID: PATClientPrefix + emptyPAT.ID, GrantID: emptyPAT.GrantID,
		UserEpoch: emptyPAT.UserEpoch, TokenEpoch: emptyPAT.Epoch, AuthType: "pat", DeviceScope: emptyScope,
	}
	if dec := policyDecision(t, db, targetA, "read_file", emptyPATCall); dec.Mode != device.ModeDeny || dec.Source != device.SourcePATScope || dec.DenyReason != "pat_scope" {
		t.Fatalf("empty selected PAT must deny all devices, got %+v", dec)
	}

	// Dynamic scope updates & Reauth enforcement on both OAuth grants and PATs.
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, "scope-session", alice.ID, "password", alice.SessionEpoch, time.Hour))
	actor := Actor{UserID: alice.ID, SessionHash: "scope-session", SessionEpoch: alice.SessionEpoch}
	mustExec(t, db.db, `UPDATE console_sessions SET reauthenticated_at = $1 WHERE session_hash = $2`,
		time.Now().Add(-15*time.Minute).UnixNano(), actor.SessionHash)

	// Visibility-only update succeeds with stale reauth and reports narrowed=false.
	visOnly := device.DeviceScope{
		Mode:    device.DeviceScopeSelected,
		Devices: map[string]device.DeviceScopeRule{"dev-a": {Visibility: device.VisibilityVisible}},
	}
	grantRev0 := device.GrantScopeRevision(grant.GrantID, initialScope)
	patRev0 := device.AccessTokenScopeRevision(emptyPAT.ID, emptyPAT.GrantID, emptyScope)
	if _, _, _, err := db.SetOAuthGrantDeviceScopeForActor(ctx, grant.GrantID, "srev_stale", visOnly, actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale grant scope revision = %v, want ErrConflict", err)
	}
	grantRev1, changed, narrowed, err := db.SetOAuthGrantDeviceScopeForActor(ctx, grant.GrantID, grantRev0, visOnly, actor)
	if err != nil || !changed || narrowed {
		t.Fatalf("visibility-only grant update: changed=%v narrowed=%v err=%v", changed, narrowed, err)
	}
	// Expanding scope fails without fresh reauth.
	expanded := device.SelectedDevicesScope("dev-a", "dev-b")
	if _, _, _, err := db.SetOAuthGrantDeviceScopeForActor(ctx, grant.GrantID, grantRev1, expanded, actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("expanding grant without reauth = %v, want ErrReauthRequired", err)
	}
	if _, _, _, _, err := db.SetAccessTokenDeviceScopeForActor(ctx, emptyPAT.ID, patRev0, device.AllDevicesScope(), actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("expanding PAT without reauth = %v, want ErrReauthRequired", err)
	}
	// Fresh reauth allows expansion; mode:"all" rejects foreign/missing inherit entries and normalizes owned inherit entries.
	_, err = db.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, alice.ID, alice.SessionEpoch)
	testutil.NoError(t, err)
	for _, badInheritID := range []string{"bob-dev", "missing-dev"} {
		badAllInherit := device.DeviceScope{
			Mode:    device.DeviceScopeAll,
			Devices: map[string]device.DeviceScopeRule{badInheritID: {Visibility: device.VisibilityInherit}},
		}
		if _, _, err := db.CreateAccessTokenForActor(ctx, CreateAccessTokenInput{
			Name: "bad-all-inherit", OwnerUserID: alice.ID, ExpectedUserEpoch: alice.TokenEpoch, DeviceScope: badAllInherit,
		}, actor); !errors.Is(err, ErrInvalid) {
			t.Fatalf("CreateAccessTokenForActor(all+%s=inherit) = %v, want ErrInvalid", badInheritID, err)
		}
		if _, _, _, err := db.SetOAuthGrantDeviceScopeForActor(ctx, grant.GrantID, grantRev1, badAllInherit, actor); !errors.Is(err, ErrInvalid) {
			t.Fatalf("SetOAuthGrantDeviceScopeForActor(all+%s=inherit) = %v, want ErrInvalid", badInheritID, err)
		}
		if _, _, _, _, err := db.SetAccessTokenDeviceScopeForActor(ctx, emptyPAT.ID, patRev0, badAllInherit, actor); !errors.Is(err, ErrInvalid) {
			t.Fatalf("SetAccessTokenDeviceScopeForActor(all+%s=inherit) = %v, want ErrInvalid", badInheritID, err)
		}
	}
	allWithOverride := device.DeviceScope{
		Mode: device.DeviceScopeAll,
		Devices: map[string]device.DeviceScopeRule{
			"dev-a": {Visibility: device.VisibilityInherit},
			"dev-b": {Visibility: device.VisibilityVisible},
		},
	}
	_, changed, narrowed, err = db.SetOAuthGrantDeviceScopeForActor(ctx, grant.GrantID, grantRev1, allWithOverride, actor)
	if err != nil || !changed || narrowed {
		t.Fatalf("expand grant with reauth: changed=%v narrowed=%v err=%v", changed, narrowed, err)
	}
	patID, patRev1, changed, narrowed, err := db.SetAccessTokenDeviceScopeForActor(ctx, emptyPAT.ID, patRev0, device.SelectedDevicesScope("dev-a", "dev-b"), actor)
	if err != nil || patID != emptyPAT.GrantID || !changed || narrowed {
		t.Fatalf("expand PAT with reauth: grant=%s changed=%v narrowed=%v err=%v", patID, changed, narrowed, err)
	}

	mustExec(t, db.db, `UPDATE console_sessions SET reauthenticated_at = $1 WHERE session_hash = $2`,
		time.Now().Add(-15*time.Minute).UnixNano(), actor.SessionHash)
	_, patRev2, changed, narrowed, err := db.SetAccessTokenDeviceScopeForActor(ctx, emptyPAT.ID, patRev1, device.SelectedDevicesScope("dev-b"), actor)
	if err != nil || !changed || !narrowed {
		t.Fatalf("narrow PAT with stale reauth: changed=%v narrowed=%v err=%v", changed, narrowed, err)
	}

	// Expired PAT cannot have its device scope edited.
	// Also verify concurrent scope updates and PAT rotation invalidating stale expectedScopeRevision.
	_, err = db.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, alice.ID, alice.SessionEpoch)
	testutil.NoError(t, err)
	candidates := []device.DeviceScope{
		device.SelectedDevicesScope("dev-a"),
		device.SelectedDevicesScope(),
		device.AllDevicesScope(),
	}
	winner := requireOneWinner(t, len(candidates), ErrConflict, func(i int) error {
		_, _, _, _, raceErr := db.SetAccessTokenDeviceScopeForActor(ctx, emptyPAT.ID, patRev2, candidates[i], actor)
		return raceErr
	})
	preRotateRev := device.AccessTokenScopeRevision(emptyPAT.ID, emptyPAT.GrantID, candidates[winner])
	rotatedPAT, _, _, err := db.RotateAccessTokenForActor(ctx, emptyPAT.ID, alice.ID, alice.TokenEpoch, actor)
	testutil.NoError(t, err)
	if _, _, _, _, err := db.SetAccessTokenDeviceScopeForActor(ctx, emptyPAT.ID, preRotateRev, device.SelectedDevicesScope("dev-b"), actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("pre-rotation PAT scope revision after rotate = %v, want ErrConflict", err)
	}
	postRotateRev := device.AccessTokenScopeRevision(rotatedPAT.ID, rotatedPAT.GrantID, rotatedPAT.DeviceScope)
	if _, _, _, _, err := db.SetAccessTokenDeviceScopeForActor(ctx, emptyPAT.ID, postRotateRev, device.SelectedDevicesScope("dev-b"), actor); err != nil {
		t.Fatalf("post-rotation PAT scope update failed: %v", err)
	}
	expiredPAT, _, err := db.CreateAccessToken(ctx, CreateAccessTokenInput{
		Name: "expiring", OwnerUserID: alice.ID, ExpectedUserEpoch: alice.TokenEpoch,
		DeviceScope: device.SelectedDevicesScope("dev-a"), TTL: time.Minute,
	})
	testutil.NoError(t, err)
	mustExec(t, db.db, `UPDATE access_tokens SET expires_at = $1 WHERE token_id = $2`, time.Now().Add(-time.Second).UnixNano(), expiredPAT.ID)
	if _, _, _, err := db.SetAccessTokenDeviceScopeOwned(ctx, expiredPAT.ID, alice.ID, emptyScope); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired PAT scope update = %v, want ErrNotFound", err)
	}

	// DeleteDevice prunes oauth_grants (all override), access_tokens (selected), and unused oauth_auth_codes.
	pendingFlow := newPasswordFlow(t, db, "pending-delete-prune")
	attempt, err = db.BeginPasswordAttempt(ctx, pendingFlow, pendingFlow.BindingHash)
	testutil.NoError(t, err)
	testutil.NoError(t, db.AuthenticatePasswordFlow(ctx, pendingFlow.ID, pendingFlow.BindingHash, alice.ID, alice.PasswordHash, "csrf", alice.TokenEpoch, attempt))
	_, err = db.Consent(ctx, pendingFlow.ID, pendingFlow.BindingHash, "csrf", "code-prune", true, device.SelectedDevicesScope("dev-a", "dev-b"))
	testutil.NoError(t, err)

	testutil.NoError(t, db.DeleteDeviceOwned(ctx, "dev-b", alice.ID))

	// Recreate dev-b under Alice: neither old selected access nor old all-mode visibility override is inherited.
	_, err = db.CreateDeviceOwned(ctx, "dev-b", "Recreated B", alice.ID)
	testutil.NoError(t, err)
	testutil.NoError(t, db.SetDeviceMCPVisibilityOwned(ctx, "dev-b", false, alice.ID))

	grantScopeAfter, err := db.AuthenticateOAuthAccess(ctx, grant.Epoch, grant.UserID, grant.UserEpoch, grant.ClientID, grant.GrantID)
	if err != nil || len(grantScopeAfter.Devices) != 0 || grantScopeAfter.Visible("dev-b", true) {
		t.Fatalf("all-mode visibility override was not pruned on DeleteDevice: %+v (%v)", grantScopeAfter, err)
	}
	tokensAfter, err := db.AccessTokensOwned(ctx, alice.ID)
	testutil.NoError(t, err)
	for _, item := range tokensAfter {
		if item.ID == emptyPAT.ID && (len(item.DeviceScope.Devices) != 0 || item.DeviceScope.Allows("dev-b")) {
			t.Fatalf("selected PAT retained deleted device: %+v", item.DeviceScope)
		}
	}
	// PAT rotation still succeeds cleanly after its previously selected device was deleted.
	if _, _, _, err := db.RotateAccessTokenOwned(ctx, emptyPAT.ID, alice.ID, alice.TokenEpoch); err != nil {
		t.Fatalf("RotateAccessTokenOwned after device deletion failed: %v", err)
	}
	exchangedPruned, err := db.ExchangeCode(ctx, testExchangeCodeRequest(pendingFlow, "code-prune", "pruned-grant", ""))
	if err != nil || exchangedPruned.DeviceScope.Allows("dev-b") || !exchangedPruned.DeviceScope.Allows("dev-a") {
		t.Fatalf("unused auth code was not pruned on DeleteDevice: %+v (%v)", exchangedPruned.DeviceScope, err)
	}
}

func TestDeviceScopeMCPJobFilteringPaginationAndTermination(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	alice, _ := ownedUsers(t, db)
	tokA, err := db.CreateDeviceOwned(ctx, "dev-a", "A", alice.ID)
	testutil.NoError(t, err)
	tokB, err := db.CreateDeviceOwned(ctx, "dev-b", "B", alice.ID)
	testutil.NoError(t, err)
	tokC, err := db.CreateDeviceOwned(ctx, "dev-c", "C", alice.ID)
	testutil.NoError(t, err)

	pat, _, call := ownedPAT(t, db, alice, "dev-a", "dev-b", "dev-c")
	opt := jobOptions()
	createOn := func(idx int, devID, devTok string) Job {
		t.Helper()
		j, _, err := db.CreateJob(ctx, Job{
			ID:              fmt.Sprintf("job_scope_%d", idx),
			DeviceID:        devID,
			ToolName:        "run_command",
			ArgsJSON:        json.RawMessage(`{"command":"echo ok"}`),
			ArgsShapeJSON:   json.RawMessage(`{"fields":1,"string":1}`),
			GrantID:         call.GrantID,
			ClientID:        call.ClientID,
			AuthType:        call.AuthType,
			OwnerUserID:     call.OwnerUserID,
			UserEpoch:       call.UserEpoch,
			TokenEpoch:      call.TokenEpoch,
			RequestID:       fmt.Sprintf("req-%d", idx),
			DeviceTokenHash: deviceTokenHash(devTok),
			TimeoutSeconds:  60,
		}, opt)
		testutil.NoError(t, err)
		time.Sleep(time.Millisecond)
		return j
	}
	j1 := createOn(1, "dev-a", tokA)
	j2 := createOn(2, "dev-b", tokB)
	j3 := createOn(3, "dev-c", tokC)
	j4 := createOn(4, "dev-a", tokA)

	// Disable dev-b and remove dev-c from the PAT's device_scope.
	testutil.NoError(t, db.SetDeviceEnabled(ctx, "dev-b", false))
	_, _, _, err = db.SetAccessTokenDeviceScopeOwned(ctx, pat.ID, alice.ID, device.SelectedDevicesScope("dev-a", "dev-b"))
	testutil.NoError(t, err)

	// GetMCPJob allows dev-a, hides disabled dev-b and out-of-scope dev-c, and returns ErrUnauthorized on bad caller.
	if got, err := db.GetMCPJob(ctx, j1.ID, false, call); err != nil || got.ID != j1.ID {
		t.Fatalf("GetMCPJob in-scope enabled failed: %+v (%v)", got, err)
	}
	for _, blocked := range []string{j2.ID, j3.ID} {
		if _, err := db.GetMCPJob(ctx, blocked, false, call); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetMCPJob(%s) = %v, want ErrNotFound", blocked, err)
		}
		// Console owner GetJob remains unaffected.
		if _, err := db.GetJob(ctx, blocked, false); err != nil {
			t.Fatalf("owner GetJob(%s) failed: %v", blocked, err)
		}
	}
	badCall := call
	badCall.GrantID = "pat:nonexistent"
	if _, err := db.GetMCPJob(ctx, j1.ID, false, badCall); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("GetMCPJob bad caller = %v, want ErrUnauthorized", err)
	}

	// ListJobs with MCPCaller pushes SQL filtering down so Limit=1 paginates cleanly over [j4, j1] without empty pages.
	p1, err := db.ListJobs(ctx, JobFilter{MCPCaller: &call, Limit: 1})
	if err != nil || len(p1.Jobs) != 1 || p1.Jobs[0].ID != j4.ID || p1.NextCursor == "" {
		t.Fatalf("MCP page 1 = %+v (%v)", p1, err)
	}
	p2, err := db.ListJobs(ctx, JobFilter{MCPCaller: &call, Limit: 1, Cursor: p1.NextCursor})
	if err != nil || len(p2.Jobs) != 1 || p2.Jobs[0].ID != j1.ID || p2.NextCursor != "" {
		t.Fatalf("MCP page 2 = %+v (%v)", p2, err)
	}
	// Non-MCP owner ListJobs still sees all 4 jobs.
	ownerPage, err := db.ListJobs(ctx, JobFilter{OwnerUserID: alice.ID, Limit: 10})
	if err != nil || len(ownerPage.Jobs) != 4 {
		t.Fatalf("owner ListJobs = %d (%v), want 4", len(ownerPage.Jobs), err)
	}

	// TerminateJob with MCPCaller rejects disabled and out-of-scope jobs, and succeeds for in-scope enabled jobs.
	for _, blocked := range []Job{j2, j3} {
		term := terminationForJob(blocked, JobCancelled, "cancelled")
		term.MCPCaller = &call
		if _, changed, err := db.TerminateJob(ctx, blocked.ID, term); changed || !errors.Is(err, ErrNotFound) {
			t.Fatalf("MCP TerminateJob(%s) = changed=%v err=%v, want ErrNotFound", blocked.ID, changed, err)
		}
	}
	term := terminationForJob(j1, JobCancelled, "cancelled")
	term.MCPCaller = &call
	if terminated, changed, err := db.TerminateJob(ctx, j1.ID, term); err != nil || !changed || terminated.Status != JobCancelled {
		t.Fatalf("MCP TerminateJob(j1) = %+v changed=%v err=%v", terminated, changed, err)
	}
}
