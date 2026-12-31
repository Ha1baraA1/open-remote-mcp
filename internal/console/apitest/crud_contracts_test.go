package apitest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func requireProblemCode(t *testing.T, status int, wantStatus int, body []byte, wantCode string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", status, wantStatus, string(body))
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("unmarshal problem JSON: %v; body=%s", err, string(body))
	}
	if problem.Code != wantCode {
		t.Fatalf("problem code = %q, want %q; body=%s", problem.Code, wantCode, string(body))
	}
}

func TestA1PolicyWriteContractPreconditionsAndTiering(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc1", "Workstation 1")
	_, err := f.db.CreateDeviceOwned(t.Context(), "bob-box", "Bob host", f.bobID)
	testutil.NoError(t, err)
	const path = "/api/policies/pc1"
	gen := matchPolicyDevice(t, f, "pc1")
	input := func(mode string) policyBatch {
		t.Helper()
		return policyInput(t, f, "pc1", "read_file", mode)
	}

	for _, mode := range []string{"ask", "deny"} {
		requireStatus(t, f.json(http.MethodPut, path, input(mode), gen), http.StatusNoContent)
	}
	for _, mode := range []string{"ask", "auto", "allow", ""} {
		body := input(mode)
		if mode == "auto" {
			body.Changes[0].OnTimeout = "deny"
		}
		w := f.json(http.MethodPut, path, body, gen)
		requireProblemCode(t, w.Code, http.StatusForbidden, w.Body.Bytes(), "reauth_required")
	}
	requireStatus(t, f.json(http.MethodPut, path, input("ask"), gen, confirmReauth), http.StatusNoContent)

	deny := input("deny")
	missingMatch := f.json(http.MethodPut, path, deny)
	requireProblemCode(t, missingMatch.Code, http.StatusPreconditionFailed, missingMatch.Body.Bytes(), "device_changed")
	staleMatch := f.json(http.MethodPut, path, deny, matchDevice("stale-generation-token"))
	requireProblemCode(t, staleMatch.Code, http.StatusPreconditionFailed, staleMatch.Body.Bytes(), "device_changed")

	bobDev, err := f.db.Device(t.Context(), "bob-box")
	testutil.NoError(t, err)
	requireStatus(t, f.json(http.MethodPut, "/api/policies/bob-box", deny, matchDevice(bobDev.Generation), confirmReauth), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPut, "/api/policies/*", deny, confirmReauth), http.StatusNotFound)

	global := policyGroupInput(t, f, "*", "search", "ask")
	requireStatus(t, f.json(http.MethodPut, "/api/admin/policies", global, asBob, confirmReauth), http.StatusForbidden)
	requireStatus(t, f.json(http.MethodPut, "/api/admin/policies", global), http.StatusNoContent)
	clear := policyGroupInput(t, f, "*", "search", "")
	looseGlobal := f.json(http.MethodPut, "/api/admin/policies", clear)
	requireProblemCode(t, looseGlobal.Code, http.StatusForbidden, looseGlobal.Body.Bytes(), "reauth_required")
	requireStatus(t, f.json(http.MethodPut, "/api/admin/policies", clear, confirmReauth), http.StatusNoContent)
}

func TestA1SingleDeviceBatchPatchContract(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc1", "Workstation 1")
	_, err := f.db.CreateDeviceOwned(t.Context(), "bob-box", "Bob host", f.bobID)
	testutil.NoError(t, err)
	stub := &policyRecheckJobs{consoleJobsStub: &consoleJobsStub{}, queue: f.queue}
	attachJobs(t, f, stub)

	const path = "/api/policies/pc1"
	gen := matchPolicyDevice(t, f, "pc1")
	initial := readPolicies(t, f)
	read := initial.change(t, "pc1", "read_file", "ask")
	validTighten := policyBatch{[]policyChange{read, initial.change(t, "pc1", "run_command", "deny")}}
	wildcard := f.json(http.MethodPatch, "/api/policies/*", validTighten, confirmReauth)
	requireProblemCode(t, wildcard.Code, http.StatusNotFound, wildcard.Body.Bytes(), "not_found")
	bobDev, err := f.db.Device(t.Context(), "bob-box")
	testutil.NoError(t, err)
	foreignPatch := f.json(http.MethodPatch, "/api/policies/bob-box", validTighten, matchDevice(bobDev.Generation), confirmReauth)
	requireProblemCode(t, foreignPatch.Code, http.StatusNotFound, foreignPatch.Body.Bytes(), "not_found")

	// Omission must be distinguishable from a null timeout (inherit).
	for _, badBody := range []any{
		map[string]any{},
		map[string]any{"changes": nil},
		map[string]any{"changes": []any{}},
		map[string]any{"changes": []policyChange{read}, "extra": true},
		policyBatch{[]policyChange{read, read}},
		json.RawMessage(`{"changes":[{"tool":"read_file","mode":"ask","expectedExplicit":"","expectedGlobal":""}]}`),
		json.RawMessage(`{"changes":[{"tool":"read_file","mode":"ask","syncHumanTimeoutSeconds":null,"asyncHumanTimeoutSeconds":null}]}`),
		json.RawMessage(`{"changes":[{"tool":"read_file","mode":"ask","syncHumanTimeoutSeconds":null,"expectedRevision":"rev"}]}`),
		json.RawMessage(`{"changes":[{"tool":"read_file","mode":"ask","asyncHumanTimeoutSeconds":null,"expectedRevision":"rev"}]}`),
		json.RawMessage(`{"changes":[{"tool":"read_file","syncHumanTimeoutSeconds":null,"asyncHumanTimeoutSeconds":null,"expectedRevision":"rev"}]}`),
		json.RawMessage(`{"changes":[{"tool":"read_file","mode":null,"syncHumanTimeoutSeconds":null,"asyncHumanTimeoutSeconds":null,"expectedRevision":"rev"}]}`),
		json.RawMessage(`{"changes":[{"tool":"read_file","mode":"ask","syncHumanTimeoutSeconds":null,"asyncHumanTimeoutSeconds":null,"expectedRevision":"rev","extra":1}]}`),
		json.RawMessage(`{"changes":[{"tool":"read_file","mode":"ask","onTimeout":null,"syncHumanTimeoutSeconds":null,"asyncHumanTimeoutSeconds":null,"expectedRevision":"rev"}]}`),
	} {
		w := f.json(http.MethodPatch, path, badBody, gen, confirmReauth)
		requireProblemCode(t, w.Code, http.StatusBadRequest, w.Body.Bytes(), "invalid_request")
	}
	for _, mutate := range []func(*policyChange){
		func(c *policyChange) { c.Tool = "unknown_tool" },
		func(c *policyChange) { c.ExpectedRevision = "" },
		func(c *policyChange) { c.Mode = "invalid" },
		func(c *policyChange) { c.Mode = "auto" },
		func(c *policyChange) { c.Mode, c.OnTimeout = "auto", "ask" },
		func(c *policyChange) { c.OnTimeout = "allow" },
		func(c *policyChange) { c.SyncHumanTimeoutSeconds = new(0) },
		func(c *policyChange) { c.SyncHumanTimeoutSeconds = new(91) },
		func(c *policyChange) { c.AsyncHumanTimeoutSeconds = new(86401) },
		func(c *policyChange) { c.Mode, c.AsyncHumanTimeoutSeconds = "deny", new(1) },
	} {
		invalid := read
		mutate(&invalid)
		w := f.json(http.MethodPut, path, policyBatch{[]policyChange{invalid}}, gen, confirmReauth)
		requireProblemCode(t, w.Code, http.StatusBadRequest, w.Body.Bytes(), "invalid_request")
	}

	missingIfMatch := f.json(http.MethodPatch, path, validTighten)
	requireProblemCode(t, missingIfMatch.Code, http.StatusPreconditionFailed, missingIfMatch.Body.Bytes(), "device_changed")
	staleIfMatch := f.json(http.MethodPatch, path, validTighten, matchDevice("stale-gen"))
	requireProblemCode(t, staleIfMatch.Code, http.StatusPreconditionFailed, staleIfMatch.Body.Bytes(), "device_changed")

	// Unrelated changes do not block a cross-group batch.
	testutil.NoError(t, f.db.SetToolPolicies(t.Context(), "pc1", map[string]string{"list_directory": "ask"}))
	testutil.NoError(t, f.db.SetToolPolicies(t.Context(), "*", map[string]string{"session_list": "ask"}))
	requireStatus(t, f.json(http.MethodPatch, path, validTighten, gen), http.StatusNoContent)
	if stub.scope != "pc1" || stub.changes["read_file"] != "ask" || stub.changes["run_command"] != "deny" || len(stub.changes) != 2 {
		t.Fatalf("unexpected job recheck payload after PATCH: scope=%q changes=%v", stub.scope, stub.changes)
	}

	// A stale explicit rule or global baseline must reject the entire batch.
	testutil.NoError(t, f.db.SetToolPolicies(t.Context(), "*", map[string]string{"search_files": "ask"}))
	before, err := f.db.ToolPoliciesOwned(t.Context(), f.aliceID)
	testutil.NoError(t, err)
	write := initial.change(t, "pc1", "write_file", "deny")
	for _, stale := range []string{"read_file", "search_files"} {
		body := policyBatch{[]policyChange{write, initial.change(t, "pc1", stale, "deny")}}
		w := f.json(http.MethodPatch, path, body, gen, confirmReauth)
		requireProblemCode(t, w.Code, http.StatusConflict, w.Body.Bytes(), "policy_conflict")
		after, err := f.db.ToolPoliciesOwned(t.Context(), f.aliceID)
		testutil.NoError(t, err)
		if !slices.Equal(before, after) {
			t.Fatalf("conflict on %s partially applied batch: before=%+v after=%+v", stale, before, after)
		}
	}

	mixedLoosen := policyBatch{[]policyChange{write, readPolicies(t, f).change(t, "pc1", "run_command", "")}}
	unconfirmed := f.json(http.MethodPatch, path, mixedLoosen, gen)
	requireProblemCode(t, unconfirmed.Code, http.StatusForbidden, unconfirmed.Body.Bytes(), "reauth_required")
	afterUnconfirmed, err := f.db.ToolPoliciesOwned(t.Context(), f.aliceID)
	testutil.NoError(t, err)
	if !slices.Equal(before, afterUnconfirmed) {
		t.Fatalf("reauth-rejected PATCH must write zero rows: before=%+v after=%+v", before, afterUnconfirmed)
	}
	requireStatus(t, f.json(http.MethodPatch, path, mixedLoosen, gen, confirmReauth), http.StatusNoContent)

	stub.err = errors.New("recheck failed after commit")
	recheckErrResp := f.json(http.MethodPatch, path, policyInput(t, f, "pc1", "read_file", "deny"), gen)
	requireProblemCode(t, recheckErrResp.Code, http.StatusServiceUnavailable, recheckErrResp.Body.Bytes(), "policy_saved_recheck")
	committedPolicies, err := f.db.ToolPoliciesOwned(t.Context(), f.aliceID)
	testutil.NoError(t, err)
	if !slices.Contains(committedPolicies, store.ToolPolicy{DeviceID: "pc1", ToolName: "read_file", ToolRule: store.ToolRule{Mode: "deny"}}) {
		t.Fatalf("expected committed device policy before recheck failure, got %+v", committedPolicies)
	}
}

func requireStatusBool(t *testing.T, cond bool, detail string) {
	t.Helper()
	if !cond {
		t.Fatal(detail)
	}
}

// A2 baseline contract: PUT/DELETE /api/account/password enforce TierL1,
// strict JSON fields, 12..1024 UTF-8 byte password boundaries (including 4-rune
// 12-byte CJK), SessionEpoch rotation without TokenEpoch revocation, last-login
// protection, and SSR autofocus on password when username is echoed.
func TestA2AccountPasswordContractUTF8BoundariesAndAuthAutofocus(t *testing.T) {
	now := time.Now().UTC().Add(30 * time.Second)
	db, b, _ := authFixture(t, "builtin", func(cfg *console.Config) {
		cfg.Now = func() time.Time { return now }
	})
	b.ip = "10.52.1.1"
	setupAdmin(t, b, "contract-admin")

	// Failed SSR login echoes username and shifts autofocus onto #password.
	guest := &authBrowser{handler: b.handler, cookies: map[string]*http.Cookie{}, ip: "10.52.1.2"}
	loginPage := guest.request(http.MethodGet, "/auth/login", nil)
	if loginPage.Code != http.StatusOK || !strings.Contains(loginPage.Body.String(), `id="username" name="username" type="text" autocomplete="username" value="" required autofocus`) {
		t.Fatalf("fresh login page should autofocus empty #username: %s", loginPage.Body.String())
	}
	failedLogin := guest.request(http.MethodPost, "/auth/login/password", url.Values{
		"username":   {"contract-admin"},
		"password":   {"wrong-attempt-phrase"},
		"csrf_token": {authCSRF(t, loginPage)},
	})
	if failedLogin.Code != http.StatusUnauthorized {
		t.Fatalf("failed login status = %d, want 401", failedLogin.Code)
	}
	failedHTML := failedLogin.Body.String()
	if strings.Contains(failedHTML, `id="username" name="username" type="text" autocomplete="username" value="contract-admin" required autofocus`) ||
		!strings.Contains(failedHTML, `id="password" name="password" type="password" autocomplete="current-password" autofocus required`) {
		t.Fatalf("echoed username login page should autofocus #password instead of #username: %s", failedHTML)
	}

	// Reject unknown JSON fields and invalid UTF-8 byte lengths (< 12 bytes or > 1024 bytes).
	for _, badPayload := range []any{
		map[string]string{"password": "valid-twelve-bytes", "confirmPassword": "valid-twelve-bytes"},
		map[string]string{"password": "elevenbytes"},
		map[string]string{"password": "短密码"}, // 3 CJK runes = 9 UTF-8 bytes (< 12)
		map[string]string{"password": strings.Repeat("a", 1025)},
	} {
		w := b.json(http.MethodPut, "/api/account/password", badPayload)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid password payload, got %d (%s)", w.Code, w.Body.String())
		}
	}

	// Clearing the last sign-in method in builtin mode is blocked.
	clearLast := b.json(http.MethodDelete, "/api/account/password", nil)
	if clearLast.Code != http.StatusConflict && clearLast.Code != http.StatusBadRequest {
		t.Fatalf("clearing sole builtin login method must fail, got %d (%s)", clearLast.Code, clearLast.Body.String())
	}

	// Expire L1 window -> PUT /api/account/password fails closed with 403 reauth_required.
	before, err := db.UserByUsername(context.Background(), "contract-admin")
	testutil.NoError(t, err)
	now = now.Add(11 * time.Minute)
	stalePut := b.json(http.MethodPut, "/api/account/password", map[string]string{"password": "春眠不觉"})
	requireProblemCode(t, stalePut.Code, http.StatusForbidden, stalePut.Body.Bytes(), "reauth_required")

	// Reauthenticate, then accept a 4-rune CJK password whose UTF-8 byte length is exactly 12 bytes.
	now = time.Now().UTC().Add(30 * time.Second)
	reauthOK := b.json(http.MethodPost, "/api/account/reauth/password", map[string]string{"password": "correct horse battery staple"})
	if reauthOK.Code != http.StatusOK {
		t.Fatalf("reauth failed: %d %s", reauthOK.Code, reauthOK.Body.String())
	}
	cjk12Bytes := "春眠不觉"
	if len(cjk12Bytes) != 12 {
		t.Fatalf("expected 12 UTF-8 bytes, got %d", len(cjk12Bytes))
	}
	// Even inside the fresh 10-minute L1 window, omitting currentPassword on an account with an existing password must fail closed.
	missingCurrent := b.json(http.MethodPut, "/api/account/password", map[string]string{"password": cjk12Bytes})
	requireProblemCode(t, missingCurrent.Code, http.StatusBadRequest, missingCurrent.Body.Bytes(), "invalid_request")

	// Wrong currentPassword fails closed with 403 invalid_credentials without terminating the Console session.
	wrongCurrent := b.json(http.MethodPut, "/api/account/password", map[string]string{
		"currentPassword": "wrong-current-password",
		"password":        cjk12Bytes,
	})
	requireProblemCode(t, wrongCurrent.Code, http.StatusForbidden, wrongCurrent.Body.Bytes(), "invalid_credentials")

	// Issue a pending reset token and verify that password rotation invalidates it atomically.
	testutil.NoError(t, db.IssuePasswordResetToken(context.Background(), "a2-reset-token-hash", before.ID, "reset", before.ID, 20*time.Minute))

	putOK := b.json(http.MethodPut, "/api/account/password", map[string]string{
		"currentPassword": "correct horse battery staple",
		"password":        cjk12Bytes,
	})
	if putOK.Code != http.StatusOK {
		t.Fatalf("12-byte UTF-8 CJK password rejected: %d %s", putOK.Code, putOK.Body.String())
	}
	after, err := db.UserByID(context.Background(), before.ID)
	testutil.NoError(t, err)
	requireStatusBool(t, after.SessionEpoch == before.SessionEpoch+1 && after.TokenEpoch == before.TokenEpoch,
		"password update must increment SessionEpoch without revoking TokenEpoch")
	if resetErr := db.ConsumePasswordResetToken(context.Background(), "a2-reset-token-hash", "replacement-hash"); !errors.Is(resetErr, store.ErrInvalid) {
		t.Fatalf("password change must invalidate pending reset links, got %v", resetErr)
	}
}

func TestA2PasswordThreeStatesRateLimitAndSnapshotCAS(t *testing.T) {
	// 1. Proxy mode exercises all three server credential states:
	//    no local credentials -> {username, password}
	//    has password -> {currentPassword, password}
	//    has username without password (after clear) -> {password}
	f := newFixture(t)
	// Clear alice's initial credentials in test DB to start from pure proxy user without local credentials.
	_, err := f.db.SetUserPasswordForActor(t.Context(), "", store.Actor{
		UserID: f.aliceID, ProxyUsername: "alice", SessionEpoch: 1, ProxyReauthConfirmed: true,
	})
	testutil.NoError(t, err)

	// State 2 right now (username="alice", no password): must accept {password} ONLY, rejecting {username,password} and {currentPassword,password}.
	for _, badBranch2 := range []any{
		map[string]string{"username": "alice", "password": "first-valid-pass"},
		map[string]string{"currentPassword": "old-valid-pass", "password": "first-valid-pass"},
	} {
		w := f.json(http.MethodPut, "/api/account/password", badBranch2, confirmReauth)
		requireProblemCode(t, w.Code, http.StatusBadRequest, w.Body.Bytes(), "invalid_request")
	}
	requireStatus(t, f.json(http.MethodPut, "/api/account/password", map[string]string{
		"password": "first-valid-pass",
	}, confirmReauth), http.StatusOK)

	// State 1 now (username="alice", has password): must require currentPassword even with proxy L1 confirm.
	for _, badBranch1 := range []any{
		map[string]string{"password": "second-valid-pass"},
		map[string]string{"username": "alice", "currentPassword": "first-valid-pass", "password": "second-valid-pass"},
		map[string]string{"currentPassword": "", "password": "second-valid-pass"},
	} {
		w := f.json(http.MethodPut, "/api/account/password", badBranch1, confirmReauth)
		requireProblemCode(t, w.Code, http.StatusBadRequest, w.Body.Bytes(), "invalid_request")
	}
	requireStatus(t, f.json(http.MethodPut, "/api/account/password", map[string]string{
		"currentPassword": "first-valid-pass",
		"password":        "second-valid-pass",
	}, confirmReauth), http.StatusOK)

	// State 3: create a proxy-only user with NO local username and NO password.
	proxyNoLocal, err := f.db.CreateUser(t.Context(), store.User{
		DisplayName:   "Cara Proxy",
		ProxyUsername: "cara",
		Role:          "user",
		Status:        "active",
	})
	testutil.NoError(t, err)
	asCara := func(r *http.Request) { r.Header.Set("Remote-User", proxyNoLocal.ProxyUsername) }

	for _, badBranch3 := range []any{
		map[string]string{"password": "cara-valid-pass"},
		map[string]string{"username": "", "password": "cara-valid-pass"},
		map[string]string{"username": "cara_local", "currentPassword": "none", "password": "cara-valid-pass"},
	} {
		w := f.json(http.MethodPut, "/api/account/password", badBranch3, asCara, confirmReauth)
		requireProblemCode(t, w.Code, http.StatusBadRequest, w.Body.Bytes(), "invalid_request")
	}
	collision := f.json(http.MethodPut, "/api/account/password", map[string]string{
		"username": "ALICE",
		"password": "abundant-fake-fixture",
	}, asCara, confirmReauth)
	requireProblemCode(t, collision.Code, http.StatusConflict, collision.Body.Bytes(), "conflict")

	requireStatus(t, f.json(http.MethodPut, "/api/account/password", map[string]string{
		"username": "cara_local",
		"password": "cara-valid-pass",
	}, asCara, confirmReauth), http.StatusOK)

	// Transactional snapshot CAS: concurrent credential mutation returns store.ErrConflict.
	caraAfter, err := f.db.UserByID(t.Context(), proxyNoLocal.ID)
	testutil.NoError(t, err)
	staleSnapshot := store.LocalCredentialSnapshot{Username: "", PasswordHash: ""}
	_, casErr := f.db.SetUserLocalCredentialsForActor(
		t.Context(),
		staleSnapshot,
		"cara_local",
		caraAfter.PasswordHash,
		store.Actor{
			UserID:               caraAfter.ID,
			ProxyUsername:        caraAfter.ProxyUsername,
			SessionEpoch:         caraAfter.SessionEpoch,
			ProxyReauthConfirmed: true,
		},
	)
	if !errors.Is(casErr, store.ErrConflict) {
		t.Fatalf("stale credential snapshot CAS = %v, want store.ErrConflict", casErr)
	}

	// 2. Builtin mode: simulated OIDC reauth still cannot bypass currentPassword,
	//    and dual-verification (reauth/password + PUT /api/account/password) enforces 429 rate limiting before hashing.
	now := time.Now().UTC().Add(-2 * time.Minute)
	builtinDB, b, _ := authFixture(t, "builtin", func(cfg *console.Config) {
		cfg.Now = func() time.Time { return now }
	})
	b.ip = "10.52.9.9"
	setupAdmin(t, b, "rate-admin")

	adminUser, err := builtinDB.UserByUsername(context.Background(), "rate-admin")
	testutil.NoError(t, err)

	// Expire the initial login L1 window -> PUT fails closed at TierL1 guard with 403 reauth_required.
	now = time.Now().UTC().Add(11 * time.Minute)
	expiredPut := b.json(http.MethodPut, "/api/account/password", map[string]string{
		"currentPassword": "correct horse battery staple",
		"password":        "new-valid-password",
	})
	requireProblemCode(t, expiredPut.Code, http.StatusForbidden, expiredPut.Body.Bytes(), "reauth_required")

	// Burn 4 of 5 password limiter slots via wrong reauth attempts, then succeed on slot #5 and hit 429 on PUT (#6).
	now = time.Now().UTC().Add(30 * time.Second)
	for i := range 4 {
		w := b.json(http.MethodPost, "/api/account/reauth/password", map[string]string{"password": "wrong-attempt"})
		if w.Code != http.StatusForbidden {
			t.Fatalf("attempt %d status = %d, want 403", i+1, w.Code)
		}
	}
	reauth5 := b.json(http.MethodPost, "/api/account/reauth/password", map[string]string{"password": "correct horse battery staple"})
	if reauth5.Code != http.StatusOK {
		t.Fatalf("5th attempt (reauth) failed: %d %s", reauth5.Code, reauth5.Body.String())
	}
	// Session now has fresh L1 reauth, yet omitting currentPassword still fails with 400 (schema check before limiter).
	bypassAttempt := b.json(http.MethodPut, "/api/account/password", map[string]string{"password": "new-valid-password"})
	requireProblemCode(t, bypassAttempt.Code, http.StatusBadRequest, bypassAttempt.Body.Bytes(), "invalid_request")

	// Dual-verification 6th password check hits 429 rate_limited before Argon2id hashing and leaves password unchanged.
	rateLimitedPut := b.json(http.MethodPut, "/api/account/password", map[string]string{
		"currentPassword": "correct horse battery staple",
		"password":        "new-valid-password",
	})
	requireProblemCode(t, rateLimitedPut.Code, http.StatusTooManyRequests, rateLimitedPut.Body.Bytes(), "rate_limited")
	if rateLimitedPut.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 rate_limited")
	}
	unchangedAdmin, err := builtinDB.UserByID(context.Background(), adminUser.ID)
	testutil.NoError(t, err)
	if unchangedAdmin.PasswordHash != adminUser.PasswordHash || unchangedAdmin.SessionEpoch != adminUser.SessionEpoch {
		t.Fatal("rate-limited PUT must not modify password hash or session epoch")
	}
}

// A3 contract: grant & PAT device-scope updates, device output redaction, and
// admin settings enforce strict JSON schemas, transactional expectedScopeRevision /
// expectedRevision CAS preconditions (409 conflict on concurrent scope edits,
// PAT rotation, or global baseline drift), asymmetric TierPolicy/TierL1 reauth,
// If-Match generations (412), single-field PATCH invariants, and zero exposure
// of editing revisions on cross-account audit endpoints.
func TestA3DeviceScopeRedactionAndSettingsStrictContracts(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc1", "Host 1")
	f.create(t, "pc2", "Host 2")
	_, err := f.db.CreateDeviceOwned(t.Context(), "bob-only", "Bob machine", f.bobID)
	testutil.NoError(t, err)

	grant := f.issueGrant(t, "a3-grant", true)
	pat := createPAT(t, f, "a3-pat", nil)

	readGrantScope := func(id string) (device.DeviceScope, string) {
		t.Helper()
		payload := decodeJSON[struct {
			Grants []struct {
				ID            string             `json:"id"`
				DeviceScope   device.DeviceScope `json:"deviceScope"`
				ScopeRevision string             `json:"scopeRevision"`
			} `json:"grants"`
		}](t, f.request(http.MethodGet, "/api/grants", nil, acceptJSON), http.StatusOK)
		for _, item := range payload.Grants {
			if item.ID == id {
				if item.ScopeRevision == "" {
					t.Fatalf("grant %s returned empty scopeRevision", id)
				}
				return item.DeviceScope, item.ScopeRevision
			}
		}
		t.Fatalf("grant %s missing from /api/grants", id)
		return device.DeviceScope{}, ""
	}

	readPATScope := func(id string) (string, device.DeviceScope, string) {
		t.Helper()
		payload := decodeJSON[struct {
			Tokens []struct {
				ID            string             `json:"id"`
				GrantID       string             `json:"grantId"`
				DeviceScope   device.DeviceScope `json:"deviceScope"`
				ScopeRevision string             `json:"scopeRevision"`
			} `json:"tokens"`
		}](t, f.request(http.MethodGet, "/api/tokens", nil, acceptJSON), http.StatusOK)
		for _, item := range payload.Tokens {
			if item.ID == id {
				if item.ScopeRevision == "" {
					t.Fatalf("token %s returned empty scopeRevision", id)
				}
				return item.GrantID, item.DeviceScope, item.ScopeRevision
			}
		}
		t.Fatalf("token %s missing from /api/tokens", id)
		return "", device.DeviceScope{}, ""
	}

	_, grantInitRev := readGrantScope(grant.GrantID)
	_, _, patInitRev := readPATScope(pat.TokenID)

	for _, tc := range []struct {
		targetPath string
		readRev    func() string
		otherRev   string
	}{
		{
			targetPath: "/api/grants/" + grant.GrantID + "/device-scope",
			readRev:    func() string { _, rev := readGrantScope(grant.GrantID); return rev },
			otherRev:   patInitRev,
		},
		{
			targetPath: "/api/tokens/" + pat.TokenID + "/device-scope",
			readRev:    func() string { _, _, rev := readPATScope(pat.TokenID); return rev },
			otherRev:   grantInitRev,
		},
	} {
		curRev := tc.readRev()
		// Strict JSON rejects missing/empty/null expectedScopeRevision, unknown fields, and foreign/nonexistent devices.
		for _, badScope := range []any{
			map[string]any{},
			map[string]any{"deviceScope": device.SelectedDevicesScope("pc1")},
			map[string]any{"deviceScope": device.SelectedDevicesScope("pc1"), "expectedScopeRevision": ""},
			map[string]any{"deviceScope": device.SelectedDevicesScope("pc1"), "expectedScopeRevision": "   "},
			map[string]any{"deviceScope": device.SelectedDevicesScope("pc1"), "expectedScopeRevision": nil},
			map[string]any{"deviceScope": device.SelectedDevicesScope("pc1"), "expectedScopeRevision": curRev, "extra": 1},
			map[string]any{"deviceScope": device.SelectedDevicesScope("bob-only"), "expectedScopeRevision": curRev},
			map[string]any{"deviceScope": device.SelectedDevicesScope("nonexistent-host"), "expectedScopeRevision": curRev},
			map[string]any{"deviceScope": map[string]any{"mode": "selected", "devices": map[string]any{"pc1": map[string]any{"visibility": "invalid"}}}, "expectedScopeRevision": curRev},
		} {
			w := f.json(http.MethodPut, tc.targetPath, badScope, confirmReauth)
			requireProblemCode(t, w.Code, http.StatusBadRequest, w.Body.Bytes(), "invalid_request")
		}

		// Stale or cross-resource expectedScopeRevision fails closed with 409 device_scope_conflict and zero writes.
		for _, badRev := range []string{"srev_stale", tc.otherRev} {
			conflictW := f.json(http.MethodPut, tc.targetPath, map[string]any{
				"deviceScope":           device.SelectedDevicesScope("pc1"),
				"expectedScopeRevision": badRev,
			}, confirmReauth)
			requireProblemCode(t, conflictW.Code, http.StatusConflict, conflictW.Body.Bytes(), "device_scope_conflict")
		}

		// Narrowing (all -> selected pc1) succeeds without L1 reauth confirmation and advances scopeRevision.
		narrow := f.json(http.MethodPut, tc.targetPath, map[string]any{
			"deviceScope":           device.SelectedDevicesScope("pc1"),
			"expectedScopeRevision": curRev,
		})
		if narrow.Code != http.StatusOK {
			t.Fatalf("%s narrowing without L1 reauth failed: %d %s", tc.targetPath, narrow.Code, narrow.Body.String())
		}
		narrowedRev := tc.readRev()
		if narrowedRev == curRev {
			t.Fatalf("%s scopeRevision did not advance after narrowing", tc.targetPath)
		}

		// Replaying old curRev fails with 409 device_scope_conflict even before L1 reauth widening check.
		staleReplay := f.json(http.MethodPut, tc.targetPath, map[string]any{
			"deviceScope":           device.SelectedDevicesScope("pc1", "pc2"),
			"expectedScopeRevision": curRev,
		})
		requireProblemCode(t, staleReplay.Code, http.StatusConflict, staleReplay.Body.Bytes(), "device_scope_conflict")

		// Widening (selected pc1 -> selected pc1,pc2) with matching narrowedRev requires L1 reauth confirmation.
		widenUnconfirmed := f.json(http.MethodPut, tc.targetPath, map[string]any{
			"deviceScope":           device.SelectedDevicesScope("pc1", "pc2"),
			"expectedScopeRevision": narrowedRev,
		})
		requireProblemCode(t, widenUnconfirmed.Code, http.StatusForbidden, widenUnconfirmed.Body.Bytes(), "reauth_required")

		widenConfirmed := f.json(http.MethodPut, tc.targetPath, map[string]any{
			"deviceScope":           device.SelectedDevicesScope("pc1", "pc2"),
			"expectedScopeRevision": narrowedRev,
		}, confirmReauth)
		if widenConfirmed.Code != http.StatusOK {
			t.Fatalf("%s widening with L1 reauth failed: %d %s", tc.targetPath, widenConfirmed.Code, widenConfirmed.Body.String())
		}
	}

	// PAT rotation changes grantId and invalidates pre-rotation scopeRevision with 409 and zero writes.
	oldGrantID, preRotateScope, preRotatePATRev := readPATScope(pat.TokenID)
	requireStatus(t, f.json(http.MethodPost, "/api/tokens/"+pat.TokenID+"/rotate", struct{}{}, confirmReauth), http.StatusOK)
	newGrantID, rotatedScope, postRotatePATRev := readPATScope(pat.TokenID)
	if newGrantID == oldGrantID || postRotatePATRev == preRotatePATRev || !rotatedScope.Equal(preRotateScope) {
		t.Fatalf("PAT rotation did not advance grantId/scopeRevision while preserving scope: oldGrant=%s newGrant=%s oldRev=%s newRev=%s",
			oldGrantID, newGrantID, preRotatePATRev, postRotatePATRev)
	}
	staleAfterRotate := f.json(http.MethodPut, "/api/tokens/"+pat.TokenID+"/device-scope", map[string]any{
		"deviceScope":           device.SelectedDevicesScope("pc1"),
		"expectedScopeRevision": preRotatePATRev,
	}, confirmReauth)
	requireProblemCode(t, staleAfterRotate.Code, http.StatusConflict, staleAfterRotate.Body.Bytes(), "device_scope_conflict")
	_, scopeAfterConflict, _ := readPATScope(pat.TokenID)
	if !scopeAfterConflict.Equal(preRotateScope) {
		t.Fatalf("409 after PAT rotation mutated scope: got %+v, want %+v", scopeAfterConflict, preRotateScope)
	}
	requireStatus(t, f.json(http.MethodPut, "/api/tokens/"+pat.TokenID+"/device-scope", map[string]any{
		"deviceScope":           device.SelectedDevicesScope("pc1"),
		"expectedScopeRevision": postRotatePATRev,
	}), http.StatusOK)

	// Concurrent grant scope updates racing on the same expectedScopeRevision allow exactly 1 winner and N-1 409 conflicts.
	_, raceGrantRev := readGrantScope(grant.GrantID)
	const racers = 4
	raceResults := make([]*httptest.ResponseRecorder, racers)
	var wg sync.WaitGroup
	wg.Add(racers)
	for i := range racers {
		go func(idx int) {
			defer wg.Done()
			target := device.SelectedDevicesScope("pc1")
			if idx%2 == 1 {
				target = device.SelectedDevicesScope("pc2")
			}
			raceResults[idx] = f.json(http.MethodPut, "/api/grants/"+grant.GrantID+"/device-scope", map[string]any{
				"deviceScope":           target,
				"expectedScopeRevision": raceGrantRev,
			}, confirmReauth)
		}(i)
	}
	wg.Wait()
	okCount, conflictCount := 0, 0
	for _, res := range raceResults {
		switch res.Code {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			requireProblemCode(t, res.Code, http.StatusConflict, res.Body.Bytes(), "device_scope_conflict")
			conflictCount++
		default:
			t.Fatalf("unexpected concurrent grant scope status %d: %s", res.Code, res.Body.String())
		}
	}
	if okCount != 1 || conflictCount != racers-1 {
		t.Fatalf("concurrent grant scope outcomes: ok=%d conflict=%d, want 1 and %d", okCount, conflictCount, racers-1)
	}

	// Revoked PAT rejects subsequent scope updates with 404.
	requireStatus(t, f.json(http.MethodDelete, "/api/tokens/"+pat.TokenID, nil, confirmReauth), http.StatusOK)
	revokedScope := f.json(http.MethodPut, "/api/tokens/"+pat.TokenID+"/device-scope", map[string]any{
		"deviceScope":           device.SelectedDevicesScope("pc1"),
		"expectedScopeRevision": postRotatePATRev,
	}, confirmReauth)
	requireProblemCode(t, revokedScope.Code, http.StatusNotFound, revokedScope.Body.Bytes(), "not_found")

	// The output redaction editor uses its own revision.
	type adminSettingsPayload struct {
		OutputRedaction         config.OutputRedactionConfig `json:"outputRedaction"`
		OutputRedactionRevision string                       `json:"outputRedactionRevision"`
	}
	readAdminSettings := func() adminSettingsPayload {
		t.Helper()
		out := decodeJSON[adminSettingsPayload](t, f.request(http.MethodGet, "/api/admin/settings", nil, acceptJSON), http.StatusOK)
		if out.OutputRedactionRevision == "" {
			t.Fatal("GET /api/admin/settings returned empty outputRedactionRevision")
		}
		return out
	}

	adminInit := readAdminSettings()
	adminBaseline := adminInit.OutputRedaction
	adminBaseline.Enabled = true
	adminBaseline.Rules = []config.OutputRule{{Name: "internal-tag", Pattern: `CORP-[0-9]{6}`, Exceptions: []string{}}}

	missingAdminRev := f.json(http.MethodPatch, "/api/admin/settings", map[string]any{
		"outputRedaction": adminBaseline,
	}, confirmReauth)
	requireProblemCode(t, missingAdminRev.Code, http.StatusBadRequest, missingAdminRev.Body.Bytes(), "invalid_request")

	staleAdminRev := f.json(http.MethodPatch, "/api/admin/settings", map[string]any{
		"outputRedaction":  adminBaseline,
		"expectedRevision": "rrev_stale",
	}, confirmReauth)
	requireProblemCode(t, staleAdminRev.Code, http.StatusConflict, staleAdminRev.Body.Bytes(), "output_redaction_conflict")

	savedAdmin := decodeJSON[adminSettingsPayload](t, f.json(http.MethodPatch, "/api/admin/settings", map[string]any{
		"outputRedaction":  adminBaseline,
		"expectedRevision": adminInit.OutputRedactionRevision,
	}, confirmReauth), http.StatusOK)
	if savedAdmin.OutputRedactionRevision == "" || savedAdmin.OutputRedactionRevision == adminInit.OutputRedactionRevision {
		t.Fatalf("admin outputRedactionRevision did not advance: before=%q after=%q", adminInit.OutputRedactionRevision, savedAdmin.OutputRedactionRevision)
	}

	// Device output-redaction GET & preview share single-snapshot revision, enforce TierL1 + If-Match (412) + expectedRevision (409),
	// and global admin baseline changes invalidate open device revisions without leaking admin rule details.
	pc1, err := f.db.Device(t.Context(), "pc1")
	testutil.NoError(t, err)

	type deviceRedactionPayload struct {
		OutputRedaction config.OutputRedactionConfig `json:"outputRedaction"`
		Revision        string                       `json:"revision"`
	}
	readPC1Redaction := func() deviceRedactionPayload {
		t.Helper()
		w := f.request(http.MethodGet, "/api/devices/pc1/output-redaction", nil, acceptJSON)
		if strings.Contains(w.Body.String(), "internal-tag") || strings.Contains(w.Body.String(), "CORP-") {
			t.Fatalf("device redaction GET leaked admin baseline details: %s", w.Body.String())
		}
		out := decodeJSON[deviceRedactionPayload](t, w, http.StatusOK)
		if out.Revision == "" {
			t.Fatal("device output-redaction GET returned empty revision")
		}
		return out
	}

	pc1Init := readPC1Redaction()
	devRedaction := pc1Init.OutputRedaction
	devRedaction.Enabled = true
	devRedaction.Rules = []config.OutputRule{{Name: "dev-rule", Pattern: `DEV-[0-9]{4}`, Exceptions: []string{}}}

	previewOut := decodeJSON[struct {
		BaselinePreview string `json:"baselinePreview"`
		Preview         string `json:"preview"`
		Revision        string `json:"revision"`
	}](t, f.json(http.MethodPost, "/api/devices/pc1/output-redaction/preview", map[string]any{
		"outputRedaction": devRedaction,
		"sample":          "CORP-123456 DEV-0001",
	}), http.StatusOK)
	if previewOut.Revision != pc1Init.Revision {
		t.Fatalf("device preview revision = %q, want %q", previewOut.Revision, pc1Init.Revision)
	}

	missingDevRev := f.json(http.MethodPut, "/api/devices/pc1/output-redaction", map[string]any{
		"outputRedaction": devRedaction,
	}, matchDevice(pc1.Generation), confirmReauth)
	requireProblemCode(t, missingDevRev.Code, http.StatusBadRequest, missingDevRev.Body.Bytes(), "invalid_request")

	noReauthRedaction := f.json(http.MethodPut, "/api/devices/pc1/output-redaction", map[string]any{
		"outputRedaction":  devRedaction,
		"expectedRevision": pc1Init.Revision,
	}, matchDevice(pc1.Generation))
	requireProblemCode(t, noReauthRedaction.Code, http.StatusForbidden, noReauthRedaction.Body.Bytes(), "reauth_required")

	staleGenRedaction := f.json(http.MethodPut, "/api/devices/pc1/output-redaction", map[string]any{
		"outputRedaction":  devRedaction,
		"expectedRevision": pc1Init.Revision,
	}, matchDevice("stale-gen"), confirmReauth)
	requireProblemCode(t, staleGenRedaction.Code, http.StatusPreconditionFailed, staleGenRedaction.Body.Bytes(), "device_changed")

	// Admin changes global output redaction baseline while pc1 editor holds pc1Init.Revision -> PUT fails with 409 and zero writes!
	adminBaseline2 := adminBaseline
	adminBaseline2.PrivateIPs = true
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", map[string]any{
		"outputRedaction":  adminBaseline2,
		"expectedRevision": savedAdmin.OutputRedactionRevision,
	}, confirmReauth), http.StatusOK)

	baselineDriftedSave := f.json(http.MethodPut, "/api/devices/pc1/output-redaction", map[string]any{
		"outputRedaction":  devRedaction,
		"expectedRevision": pc1Init.Revision,
	}, matchDevice(pc1.Generation), confirmReauth)
	requireProblemCode(t, baselineDriftedSave.Code, http.StatusConflict, baselineDriftedSave.Body.Bytes(), "output_redaction_conflict")
	if readPC1Redaction().OutputRedaction.Enabled {
		t.Fatal("device redaction save that failed 409 after global baseline drift must not write")
	}

	pc1Reloaded := readPC1Redaction()
	savedRedaction := f.json(http.MethodPut, "/api/devices/pc1/output-redaction", map[string]any{
		"outputRedaction":  devRedaction,
		"expectedRevision": pc1Reloaded.Revision,
	}, matchDevice(pc1.Generation), confirmReauth)
	if savedRedaction.Code != http.StatusOK {
		t.Fatalf("save device output redaction after reload: %d %s", savedRedaction.Code, savedRedaction.Body.String())
	}
	if strings.Contains(savedRedaction.Body.String(), "internal-tag") || strings.Contains(savedRedaction.Body.String(), "CORP-") {
		t.Fatalf("device redaction response leaked admin baseline details: %s", savedRedaction.Body.String())
	}

	// Registration and release settings do not accept another editor's revision.
	latestAdminRev := readAdminSettings().OutputRedactionRevision
	for _, badSettings := range []any{
		map[string]any{},
		map[string]any{"expectedRevision": latestAdminRev},
		map[string]any{"allowSelfRegistration": nil},
		map[string]any{"agentReleaseUrl": nil},
		map[string]any{"outputRedaction": nil},
		map[string]any{"outputRedaction": adminBaseline2, "expectedRevision": nil},
		map[string]any{"outputRedaction": adminBaseline2, "expectedRevision": ""},
		map[string]any{"allowSelfRegistration": false, "expectedRevision": latestAdminRev},
		map[string]any{"agentReleaseUrl": "", "expectedRevision": latestAdminRev},
		map[string]any{"outputRedaction": adminBaseline2, "expectedRevision": latestAdminRev, "agentReleaseUrl": ""},
		map[string]any{"outputRedaction": adminBaseline2, "expectedRevision": latestAdminRev, "unknownField": 1},
	} {
		w := f.json(http.MethodPatch, "/api/admin/settings", badSettings, confirmReauth)
		requireProblemCode(t, w.Code, http.StatusBadRequest, w.Body.Bytes(), "invalid_request")
	}

	// Cross-user audit endpoints must never expose editing revision tokens.
	_ = createPAT(t, f, "audit-check-pat", nil)
	for _, auditPath := range []string{
		"/api/admin/audit/devices",
		"/api/admin/audit/grants",
		"/api/admin/audit/tokens",
		"/api/admin/audit/approvals",
		"/api/admin/audit/jobs",
	} {
		w := f.request(http.MethodGet, auditPath, nil, acceptJSON)
		requireStatus(t, w, http.StatusOK)
		raw := w.Body.String()
		for _, forbiddenKey := range []string{`"scopeRevision"`, `"outputRedactionRevision"`, `"revision"`} {
			if strings.Contains(raw, forbiddenKey) {
				t.Fatalf("%s exposed editing identifier %s: %s", auditPath, forbiddenKey, raw)
			}
		}
	}
}
