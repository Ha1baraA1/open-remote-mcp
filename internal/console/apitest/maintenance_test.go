package apitest

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestMaintenanceInstanceHostUsesConfiguredOrigin(t *testing.T) {
	for _, tc := range []struct{ origin, host string }{
		{"https://Console.Example.TEST:443", "console.example.test"},
		{"https://Console.Example.TEST:08443", "console.example.test:8443"},
		{"http://localhost:80", "localhost"},
		{"http://[0:0:0:0:0:0:0:1]:8083", "[::1]:8083"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			f := newFixture(t, func(cfg *console.Config) {
				cfg.Origin = tc.origin
				cfg.PublicURL = "https://public.example.test"
			})
			const path = "/api/admin/maintenance"
			res := f.request(http.MethodGet, path, nil, func(r *http.Request) {
				r.Host = "alias.example.test"
				r.Header.Set("Host", "header.example.test")
				r.Header.Set("Origin", "https://other.example.test")
				r.Header.Set("X-Forwarded-Host", "forwarded.example.test")
				r.Header.Set("Forwarded", "host=proxy.example.test")
			})
			view := decodeJSON[struct{ InstanceHost string }](t, res, http.StatusOK)
			if view.InstanceHost != tc.host || res.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("maintenance identity = %q, cache = %q", view.InstanceHost, res.Header().Get("Cache-Control"))
			}
			requireStatus(t, f.request(http.MethodGet, path, nil, asBob), http.StatusForbidden)
		})
	}
}

func TestMaintenanceRevokeAllReauthenticationScope(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	const path = "/api/admin/maintenance/revoke-all"
	before, err := f.db.Epoch(ctx)
	testutil.NoError(t, err)
	first := decodeJSON[scopedSession](t, f.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	request := f.json(http.MethodPost, path, struct{}{}, expectScope(first.AuthScope))
	assertConsoleProblem(t, request, http.StatusForbidden, "reauth_required")
	// A new Console serving the same URL and account must reject the old tab's retry.
	attachJobs(t, f, &consoleJobsStub{})
	retry := f.json(http.MethodPost, path, struct{}{}, expectScope(first.AuthScope), confirmReauth)
	assertConsoleProblem(t, retry, http.StatusConflict, "auth_scope_changed")
	current := decodeJSON[scopedSession](t, f.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	scope := expectScope(current.AuthScope)
	assertConsoleProblem(t, f.json(http.MethodPost, path, struct{}{}, scope, confirmReauth, func(r *http.Request) {
		r.Header.Set("Origin", "https://console.example.test:9443")
	}), http.StatusForbidden, "forbidden_origin")
	requireStatus(t, f.json(http.MethodPost, path, map[string]string{"confirmation": "private-input"}, scope, confirmReauth), http.StatusBadRequest)
	assertConsoleProblem(t, f.json(http.MethodPost, path, struct{}{}, scope), http.StatusForbidden, "reauth_required")
	testutil.NoError(t, f.db.SetUserRole(ctx, f.bobID, "admin"))
	testutil.NoError(t, f.db.SetUserRole(ctx, f.aliceID, "user"))
	assertConsoleProblem(t, f.json(http.MethodPost, path, struct{}{}, scope, confirmReauth), http.StatusConflict, "auth_scope_changed")
	requireStatus(t, f.json(http.MethodPost, path, struct{}{}, confirmReauth), http.StatusForbidden)
	after, err := f.db.Epoch(ctx)
	testutil.NoError(t, err)
	testutil.Require(t, before == after, "a rejected confirmation revoked authorization")
	testutil.Require(t, !strings.Contains(f.logs.String(), "private-input"), "confirmation value appeared in logs")
}

func TestBulkRevocationsUseCurrentAuthorizationsAndPreserveConsoleSession(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	deferred := &failingInvalidateJobs{}
	attachJobs(t, f, deferred)
	const own = "/api/account/tokens/revoke-all"
	const all = "/api/admin/maintenance/revoke-all"
	alice := decodeJSON[scopedSession](t, f.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	scope := expectScope(alice.AuthScope)
	mine := f.issueGrant(t, "mine", true)
	other := f.issueGrantFor(t, "other", true, f.bobID)
	assertConsoleProblem(t, f.json(http.MethodPost, own, struct{}{}, scope), http.StatusForbidden, "reauth_required")
	assertConsoleProblem(t, f.json(http.MethodPost, own, struct{}{}, scope, asBob, confirmReauth), http.StatusConflict, "auth_scope_changed")
	requireStatus(t, f.json(http.MethodPost, own, map[string]string{"userId": f.bobID}, scope, confirmReauth), http.StatusBadRequest)
	auth := func(grant store.Grant) error {
		_, err := f.db.AuthenticateOAuthAccess(ctx, grant.Epoch, grant.UserID, grant.UserEpoch, grant.ClientID, grant.GrantID)
		return err
	}
	testutil.NoError(t, auth(mine))
	testutil.NoError(t, auth(other))
	result := decodeJSON[console.ActionResult](t, f.json(http.MethodPost, own, struct{}{}, scope, confirmReauth), http.StatusOK)
	if !result.OK || result.NoticeCode != "tokens_revoked" || !slices.Equal(result.Warnings, []string{"job_invalidation_deferred"}) ||
		!errors.Is(auth(mine), store.ErrInvalid) {
		t.Fatal("account revocation did not revoke the current owner's grant")
	}
	testutil.NoError(t, auth(other))
	requireStatus(t, f.request(http.MethodGet, "/api/admin/maintenance", nil, scope), http.StatusOK)
	assertConsoleProblem(t, f.json(http.MethodPost, all, struct{}{}, scope), http.StatusForbidden, "reauth_required")
	// These authorizations did not exist when the operator opened the review.
	late := f.issueGrant(t, "late-grant", true)
	pat := claimPAT(t, f, createPAT(t, f, "late-pat", nil, asBob).SecretKey, asBob)
	testutil.NoError(t, auth(late))
	_, err := f.db.AuthenticateAccessToken(ctx, store.HashPAT(pat.Token))
	testutil.NoError(t, err)
	result = decodeJSON[console.ActionResult](t, f.json(http.MethodPost, all, struct{}{}, scope, confirmReauth), http.StatusOK)
	if !result.OK || result.NoticeCode != "revoke_all" || !slices.Equal(result.Warnings, []string{"job_invalidation_deferred"}) ||
		deferred.wakes != 2 || !errors.Is(auth(late), store.ErrInvalid) || !errors.Is(auth(other), store.ErrInvalid) {
		t.Fatal("global revocation missed an account or a grant issued after review")
	}
	if _, err := f.db.RotateRefresh(ctx, "refresh-hash-late-grant", "unused", late.ClientID, late.Resource, time.Minute); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("revoked grant allowed refresh: %v", err)
	}
	if _, err := f.db.AuthenticateAccessToken(ctx, store.HashPAT(pat.Token)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("late PAT still accepted: %v", err)
	}
	requireStatus(t, f.request(http.MethodGet, "/api/session", nil, scope), http.StatusOK)
	logs := f.logs.String()
	for _, marker := range []string{`"audit_type":"console.account.tokens.revoke"`, `"owner_user_id":"` + f.aliceID + `"`, `"user_id":"` + f.aliceID + `"`,
		`"audit_type":"console.maintenance.revoke_all"`, `"scope":"instance"`} {
		testutil.Requiref(t, strings.Contains(logs, marker), "missing audit field %q", marker)
	}
	for _, secret := range []string{alice.AuthScope, pat.Token, "refresh-hash-late-grant", "injected DB failure"} {
		testutil.Require(t, !strings.Contains(logs, secret), "bulk revocation logged private data")
	}
}

func TestBuiltinBulkReauthenticationRetry(t *testing.T) {
	now := time.Now().UTC().Add(30 * time.Second)
	db, browser, _ := authFixture(t, "builtin", func(cfg *console.Config) { cfg.Now = func() time.Time { return now } })
	setupAdmin(t, browser, "review-admin")
	session := decodeJSON[scopedSession](t, browser.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	scope := expectScope(session.AuthScope)
	ctx := t.Context()
	before, err := db.Epoch(ctx)
	testutil.NoError(t, err)
	now = now.Add(store.ConsoleReauthTTL)
	const path = "/api/admin/maintenance/revoke-all"
	assertConsoleProblem(t, browser.json(http.MethodPost, path, struct{}{}, scope, confirmReauth), http.StatusForbidden, "reauth_required")
	now = time.Now().UTC().Add(30 * time.Second)
	password := map[string]string{"password": "correct horse battery staple"}
	requireStatus(t, browser.json(http.MethodPost, "/api/account/reauth/password", password, scope), http.StatusOK)
	requireStatus(t, browser.json(http.MethodPost, path, struct{}{}, scope), http.StatusOK)
	after, err := db.Epoch(ctx)
	testutil.NoError(t, err)
	testutil.Require(t, after == before+1, "challenge and retry did not commit exactly one revocation")
	requireStatus(t, browser.request(http.MethodGet, "/api/session", nil, scope), http.StatusOK)
}
