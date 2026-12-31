package apitest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type credentialIssued struct {
	TokenID, DeviceID, SecretKey, SecretPath, NoticeCode string
	Warnings                                             []string
}

type patReveal struct {
	TokenID, Name, GrantID, Token, MCPURL, EnvSnippet, CurlExample, MCPClientConfig string
}

func patScopeFor(devices []string) device.DeviceScope {
	if len(devices) == 0 {
		return device.AllDevicesScope()
	}
	return device.SelectedDevicesScope(devices...)
}

func createPAT(t *testing.T, f *fixture, name string, allowedDevices []string, changes ...func(*http.Request)) credentialIssued {
	t.Helper()
	w := f.json(http.MethodPost, "/api/tokens", map[string]any{
		"name": name, "deviceScope": patScopeFor(allowedDevices), "allowedTools": []string{},
	}, append([]func(*http.Request){confirmReauth}, changes...)...)
	return decodeJSON[credentialIssued](t, w, http.StatusCreated)
}

func patClaimPath(key string) string { return "/api/token-secrets/" + key + "/claim" }

func claimPAT(t *testing.T, f *fixture, key string, changes ...func(*http.Request)) patReveal {
	t.Helper()
	return decodeJSON[patReveal](t, f.json(http.MethodPost, patClaimPath(key), struct{}{}, changes...), http.StatusOK)
}

func TestConsoleAccessTokensLifecycleAndSecurity(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	input := map[string]any{
		"name": "local-cli", "expiresInDays": 30, "deviceScope": device.SelectedDevicesScope("pc"),
		"allowedTools": []string{"read_file", "search_files"},
	}
	badOrigin := f.json(http.MethodPost, "/api/tokens", input, func(r *http.Request) {
		r.Header.Set("Origin", "https://foreign.example.test")
	})
	requireStatus(t, badOrigin, http.StatusForbidden)
	createResponse := f.json(http.MethodPost, "/api/tokens", input, confirmReauth)
	created := decodeJSON[credentialIssued](t, createResponse, http.StatusCreated)
	if created.SecretKey == "" || created.SecretPath != "/tokens/secret/"+created.SecretKey ||
		!store.ValidAccessTokenID(created.TokenID) || created.NoticeCode != "access_token_created" {
		t.Fatalf("unexpected create response: %+v", created)
	}
	revealed := claimPAT(t, f, created.SecretKey)
	if !store.ValidPATFormat(revealed.Token) || revealed.Name != "local-cli" || revealed.TokenID != created.TokenID ||
		!strings.HasPrefix(revealed.GrantID, store.PATGrantPrefix) || strings.Contains(createResponse.Body.String(), revealed.Token) {
		t.Fatal("PAT issuance or claim returned incorrect fields")
	}
	if revealed.EnvSnippet != "export REMOTE_MCP_TOKEN="+strconv.Quote(revealed.Token) {
		t.Fatalf("unexpected PAT env snippet: %q", revealed.EnvSnippet)
	}
	if strings.Contains(revealed.CurlExample, revealed.Token) || !strings.Contains(revealed.CurlExample, "${REMOTE_MCP_TOKEN}") {
		t.Fatalf("curl example must reference REMOTE_MCP_TOKEN without embedding plaintext: %q", revealed.CurlExample)
	}
	if strings.Contains(revealed.MCPClientConfig, revealed.Token) {
		t.Fatalf("MCP client config leaked plaintext PAT: %s", revealed.MCPClientConfig)
	}
	var clientConfig struct {
		MCPServers map[string]struct {
			Type    string            `json:"type"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
		} `json:"mcpServers"`
	}
	testutil.NoError(t, json.Unmarshal([]byte(revealed.MCPClientConfig), &clientConfig))
	server, ok := clientConfig.MCPServers["ha1bara-remote-mcp"]
	if !ok || server.Type != "http" || server.URL != revealed.MCPURL ||
		server.Headers["Authorization"] != "Bearer ${REMOTE_MCP_TOKEN}" {
		t.Fatalf("unexpected MCP client config: %s", revealed.MCPClientConfig)
	}
	requireStatus(t, f.json(http.MethodPost, patClaimPath(created.SecretKey), struct{}{}), http.StatusNotFound)
	list := f.request(http.MethodGet, "/api/tokens", nil)
	requireStatus(t, list, http.StatusOK)
	if strings.Contains(list.Body.String(), revealed.Token) || strings.Contains(list.Body.String(), `"subject"`) {
		t.Fatal("PAT list leaked a credential or obsolete fields")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	testutil.NoError(t, f.db.SetToolPolicies(ctx, "pc", map[string]string{"read_file": "ask"}))
	auth, err := f.db.AuthenticateAccessToken(ctx, store.HashPAT(revealed.Token))
	testutil.NoError(t, err)
	target, ok, err := f.next.GetDevice(ctx, auth.OwnerUserID, "pc")
	testutil.Requiref(t, err == nil && ok, "PAT device fixture unavailable: %v", err)
	resolved := device.ResolvedTarget{DeviceID: "pc", OwnerUserID: auth.OwnerUserID,
		TokenHash: target.TokenHash, Generation: target.Epoch, Info: target.Info}
	callCtx := device.WithCallInfo(ctx, device.CallInfo{
		RequestID: "pat-request", GrantID: auth.GrantID, ClientID: store.PATClientPrefix + auth.ID,
		OwnerUserID: auth.OwnerUserID, TokenEpoch: auth.Epoch, UserEpoch: auth.UserEpoch, AuthType: "pat",
		DeviceScope: auth.DeviceScope, AllowedTools: auth.AllowedTools,
	})
	done := make(chan device.Result, 1)
	go func() {
		done <- f.guarded.Call(callCtx, resolved, device.ExecRequest{Name: "read_file", Args: json.RawMessage(`{"path":"a.txt"}`)}).Result
	}()
	waitPending(t, f.queue, 1)
	rotated := decodeJSON[credentialIssued](t, f.json(http.MethodPost, "/api/tokens/"+created.TokenID+"/rotate", struct{}{}, confirmReauth), http.StatusOK)
	awaitCall(t, runningCall{cancel: cancel, done: done}, true)
	newSecret := claimPAT(t, f, rotated.SecretKey)
	if newSecret.Token == revealed.Token || newSecret.GrantID == revealed.GrantID || rotated.NoticeCode != "access_token_rotated" {
		t.Fatal("rotation did not replace the secret and grant")
	}
	noConfirm := func(r *http.Request) { r.Header.Del("X-Console-Reauth-Confirm") }
	requireStatus(t, f.json(http.MethodDelete, "/api/tokens/"+revealed.TokenID, nil, noConfirm), http.StatusOK)
	if _, err := f.db.AuthenticateAccessToken(ctx, store.HashPAT(newSecret.Token)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("L2 revoke left the token active: %v", err)
	}
	logs := f.logs.String()
	testutil.Require(t, !strings.Contains(logs, revealed.Token) && !strings.Contains(logs, newSecret.Token), "plaintext PAT leaked in Console audit logs")
	for _, action := range []string{"create", "rotate", "revoke"} {
		testutil.Requiref(t, strings.Contains(logs, `"audit_type":"console.token.`+action+`"`), "missing %s audit entry", action)
	}
}

func TestPATPersonalIsolationAndReauthentication(t *testing.T) {
	f := newFixture(t)
	f.create(t, "alice-pc", "Alice device")
	if _, err := f.db.CreateDeviceOwned(t.Context(), "bob-pc", "Bob device", f.bobID); err != nil {
		t.Fatal(err)
	}
	noConfirm := func(r *http.Request) { r.Header.Del("X-Console-Reauth-Confirm") }
	aliceToken := createPAT(t, f, "alice-cli", []string{"alice-pc"})
	bobToken := createPAT(t, f, "bob-cli", []string{"bob-pc"}, asBob)
	type scopeChoice struct {
		ID, Description     string
		Enabled, MCPVisible bool
	}
	type patList struct {
		Tokens []struct {
			ID, Name, OwnerUserID, OwnerDisplayName string
			DeviceScope                             device.DeviceScope
		}
		Devices []scopeChoice
	}
	aliceList := decodeJSON[patList](t, f.request(http.MethodGet, "/api/tokens", nil), http.StatusOK)
	bobList := decodeJSON[patList](t, f.request(http.MethodGet, "/api/tokens", nil, asBob), http.StatusOK)
	if len(aliceList.Tokens) != 1 || aliceList.Tokens[0].ID != aliceToken.TokenID || aliceList.Tokens[0].OwnerUserID != f.aliceID ||
		aliceList.Tokens[0].OwnerDisplayName != "alice" || !aliceList.Tokens[0].DeviceScope.Equal(device.SelectedDevicesScope("alice-pc")) ||
		len(bobList.Tokens) != 1 || bobList.Tokens[0].ID != bobToken.TokenID ||
		bobList.Tokens[0].OwnerUserID != f.bobID || bobList.Tokens[0].OwnerDisplayName != "bob" || !bobList.Tokens[0].DeviceScope.Equal(device.SelectedDevicesScope("bob-pc")) {
		t.Fatalf("incorrect token ownership or scope: alice=%+v bob=%+v", aliceList.Tokens, bobList.Tokens)
	}
	deviceIDs := func(items []scopeChoice) []string {
		ids := make([]string, 0, len(items))
		for _, item := range items {
			ids = append(ids, item.ID)
		}
		return ids
	}
	if !slices.Equal(deviceIDs(aliceList.Devices), []string{"alice-pc"}) || !slices.Equal(deviceIDs(bobList.Devices), []string{"bob-pc"}) {
		t.Fatalf("incorrect token device choices: alice=%+v bob=%+v", aliceList.Devices, bobList.Devices)
	}
	requireStatus(t, f.json(http.MethodPost, patClaimPath(aliceToken.SecretKey), struct{}{}, asBob), http.StatusNotFound)
	for _, tc := range []struct {
		method, suffix string
		body           any
	}{
		{http.MethodPost, "/rotate", struct{}{}},
		{http.MethodPut, "/device-scope", map[string]any{"deviceScope": device.AllDevicesScope(), "expectedScopeRevision": "srev_placeholder"}},
		{http.MethodDelete, "", nil},
	} {
		foreign := f.json(tc.method, "/api/tokens/"+aliceToken.TokenID+tc.suffix, tc.body, confirmReauth, asBob)
		missing := f.json(tc.method, "/api/tokens/pat_missing"+tc.suffix, tc.body, confirmReauth, asBob)
		requireStatus(t, foreign, http.StatusNotFound)
		requireStatus(t, missing, http.StatusNotFound)
		if foreign.Body.String() != missing.Body.String() {
			t.Fatalf("%s revealed whether a token belongs to someone else", tc.method)
		}
		requireStatus(t, f.json(tc.method, "/api/tokens/"+bobToken.TokenID+tc.suffix, tc.body, confirmReauth), http.StatusNotFound)
	}
	var invalidBody string
	for _, id := range []string{"alice-pc", "missing-pc", "invalid!", "bob-pc,"} {
		resp := f.json(http.MethodPost, "/api/tokens", map[string]any{
			"name": "bad-scope", "deviceScope": device.SelectedDevicesScope(id),
		}, confirmReauth, asBob)
		requireStatus(t, resp, http.StatusBadRequest)
		testutil.Requiref(t, invalidBody == "" || resp.Body.String() == invalidBody, "deviceScope validation disclosed ownership for %q", id)
		invalidBody = resp.Body.String()
	}
	for _, input := range []json.RawMessage{
		json.RawMessage(`{"name":"cli","deviceScope":{"mode":"all","devices":{}},"allowedTools":"read_file,search_files"}`),
		json.RawMessage(`{"name":"cli","deviceScope":null}`),
		json.RawMessage(`{"name":"cli","allowedDevices":["alice-pc"]}`),
		json.RawMessage(`{"name":"cli","deviceScope":{"mode":"all","devices":{}},"reauthConfirm":true}`),
	} {
		requireStatus(t, f.json(http.MethodPost, "/api/tokens", input, confirmReauth), http.StatusBadRequest)
	}
	requireStatus(t, f.json(http.MethodPost, "/api/tokens", map[string]any{"name": "unconfirmed", "deviceScope": device.AllDevicesScope()}, noConfirm), http.StatusForbidden)
	requireStatus(t, f.json(http.MethodPost, "/api/tokens/"+aliceToken.TokenID+"/rotate", struct{}{}, noConfirm), http.StatusForbidden)
	for _, secret := range []patReveal{claimPAT(t, f, aliceToken.SecretKey), claimPAT(t, f, bobToken.SecretKey, asBob)} {
		if _, err := f.db.AuthenticateAccessToken(t.Context(), store.HashPAT(secret.Token)); err != nil {
			t.Fatalf("owner's PAT was changed by cross-account request: %v", err)
		}
	}
}

type failingInvalidateJobs struct {
	consoleJobsStub
	wakes int
}

func (s *failingInvalidateJobs) Invalidate(context.Context, string, string) error {
	return errors.New("injected DB failure")
}
func (s *failingInvalidateJobs) InvalidateGrantDevices(context.Context, string, func(string) bool) error {
	return errors.New("injected DB failure")
}
func (s *failingInvalidateJobs) InvalidateSnapshots(context.Context, []store.Job) error {
	return errors.New("injected DB failure")
}
func (s *failingInvalidateJobs) Wake() { s.wakes++ }

func TestCredentialWritesReturnSuccessWhenJobInvalidationIsDeferred(t *testing.T) {
	f := newFixture(t)
	stub := &failingInvalidateJobs{}
	attachJobs(t, f, stub)
	created := createPAT(t, f, "rotate-test", []string{})
	patPath := "/api/tokens/" + created.TokenID
	rotated := decodeJSON[credentialIssued](t, f.json(http.MethodPost, patPath+"/rotate", struct{}{}, confirmReauth), http.StatusOK)
	wantWarnings := []string{"job_invalidation_deferred"}
	testutil.Requiref(t, rotated.SecretKey != "" && slices.Equal(rotated.Warnings, wantWarnings), "missing rotated credential reveal or warning: %+v", rotated)
	revealed := claimPAT(t, f, rotated.SecretKey)
	grant := f.issueGrant(t, "grant-warning", true)
	patRev := device.AccessTokenScopeRevision(revealed.TokenID, revealed.GrantID, device.AllDevicesScope())
	grantRev := device.GrantScopeRevision(grant.GrantID, device.AllDevicesScope())
	for _, tc := range []struct {
		path string
		rev  string
	}{
		{patPath + "/device-scope", patRev},
		{"/api/grants/" + grant.GrantID + "/device-scope", grantRev},
	} {
		narrow := map[string]any{"deviceScope": device.SelectedDevicesScope(), "expectedScopeRevision": tc.rev}
		out := decodeJSON[console.ActionResult](t, f.json(http.MethodPut, tc.path, narrow), http.StatusOK)
		testutil.Requiref(t, out.OK && slices.Equal(out.Warnings, wantWarnings), "scope narrowing omitted the deferred invalidation warning: %+v", out)
	}
	for _, path := range []string{patPath, "/api/grants/" + grant.GrantID} {
		out := decodeJSON[console.ActionResult](t, f.json(http.MethodDelete, path, nil), http.StatusOK)
		testutil.Requiref(t, out.OK && slices.Equal(out.Warnings, wantWarnings), "revocation omitted the deferred invalidation warning: %+v", out)
	}
	if _, err := f.db.AuthenticateAccessToken(t.Context(), store.HashPAT(revealed.Token)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("revoked PAT remained usable: %v", err)
	}
	if _, err := f.db.AuthenticateOAuthAccess(t.Context(), grant.Epoch, grant.UserID, grant.UserEpoch, grant.ClientID, grant.GrantID); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("OAuth grant remained usable: %v", err)
	}
	if stub.wakes != 5 || strings.Count(f.logs.String(), `"error_code":"job_invalidation_deferred"`) != 5 ||
		strings.Contains(f.logs.String(), "injected DB failure") {
		t.Fatal("job reconciliation was not requested or the audit disclosed diagnostic data")
	}
}

func TestConsoleRevokeAllClearsPendingPATSecrets(t *testing.T) {
	f := newFixture(t)
	first := createPAT(t, f, "cli-1", []string{})
	requireStatus(t, f.json(http.MethodPost, "/api/admin/maintenance/revoke-all", struct{}{}, confirmReauth), http.StatusOK)
	requireStatus(t, f.json(http.MethodPost, patClaimPath(first.SecretKey), struct{}{}), http.StatusNotFound)

	second := createPAT(t, f, "cli-2", []string{})
	impact, err := f.db.RevokeAllWithImpact(t.Context())
	testutil.NoError(t, err)
	third := createPAT(t, f, "cli-3", []string{})
	f.handler.ClearPATSecrets(impact)
	requireStatus(t, f.json(http.MethodPost, patClaimPath(second.SecretKey), struct{}{}), http.StatusNotFound)
	secret := claimPAT(t, f, third.SecretKey)
	if _, err := f.db.AuthenticateAccessToken(t.Context(), store.HashPAT(secret.Token)); err != nil {
		t.Fatalf("new PAT lost its authorization: %v", err)
	}
}

func TestRevokeOwnTokensClearsOnlyOwnPATSecrets(t *testing.T) {
	f := newFixture(t)
	aliceToken := createPAT(t, f, "alice-unclaimed", []string{})
	bobToken := createPAT(t, f, "bob-unclaimed", []string{}, asBob)
	requireStatus(t, f.json(http.MethodPost, "/api/account/tokens/revoke-all", struct{}{}, confirmReauth), http.StatusOK)
	requireStatus(t, f.json(http.MethodPost, patClaimPath(aliceToken.SecretKey), struct{}{}), http.StatusNotFound)
	bobSecret := claimPAT(t, f, bobToken.SecretKey, asBob)
	if _, err := f.db.AuthenticateAccessToken(t.Context(), store.HashPAT(bobSecret.Token)); err != nil {
		t.Fatalf("another user's credential was revoked: %v", err)
	}
}

func TestPATRevealPageAndConcurrentClaims(t *testing.T) {
	f := newFixture(t)
	created := createPAT(t, f, "reveal-test", []string{})
	api := patClaimPath(created.SecretKey)
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		requireStatus(t, f.request(method, api, nil), http.StatusMethodNotAllowed)
		requireStatus(t, f.request(method, "/api/tokens/secret/"+created.SecretKey, nil), http.StatusNotFound)
	}
	requireStatus(t, f.json(http.MethodPost, api, struct{}{}, func(r *http.Request) {
		r.Header.Set("Sec-Purpose", "navigate, prefetch;prerender")
	}), http.StatusBadRequest)
	requireStatus(t, f.json(http.MethodPost, api, map[string]bool{"unexpected": true}), http.StatusBadRequest)
	page := f.request(http.MethodGet, created.SecretPath, nil)
	requireStatus(t, page, http.StatusOK)
	if page.Header().Get("Referrer-Policy") != "no-referrer" || page.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unsafe reveal page headers: %v", page.Header())
	}
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { responses <- f.json(http.MethodPost, api, struct{}{}) }()
	}
	a, b := <-responses, <-responses
	if a.Code != http.StatusOK {
		a, b = b, a
	}
	secret := decodeJSON[patReveal](t, a, http.StatusOK)
	requireStatus(t, b, http.StatusNotFound)
	if secret.Token == "" || strings.Contains(page.Body.String(), secret.Token) ||
		a.Header().Get("Referrer-Policy") != "no-referrer" || a.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("PAT was missing or disclosed outside its one-time response")
	}
}

func TestRevealClocksShareConfiguredTime(t *testing.T) {
	clock := time.Unix(100, 0)
	f := newFixture(t, func(cfg *console.Config) { cfg.Now = func() time.Time { return clock } })
	issue := func(suffix string) []string {
		t.Helper()
		dev := decodeJSON[credentialIssued](t, f.json(http.MethodPost, "/api/devices",
			map[string]string{"id": "clock-" + suffix, "description": "test"}), http.StatusCreated)
		pat := createPAT(t, f, "clock-"+suffix, []string{})
		return []string{"/api/device-secrets/" + dev.SecretKey + "/claim", patClaimPath(pat.SecretKey)}
	}
	valid, expired := issue("valid"), issue("expired")
	clock = clock.Add(5*time.Minute - time.Second)
	for _, path := range valid {
		requireStatus(t, f.json(http.MethodPost, path, struct{}{}), http.StatusOK)
	}
	clock = clock.Add(time.Second)
	for _, path := range expired {
		requireStatus(t, f.json(http.MethodPost, path, struct{}{}), http.StatusNotFound)
	}
}

type trackingScopeJobs struct {
	consoleJobsStub
	kept []string
}

func (s *trackingScopeJobs) InvalidateGrantDevices(_ context.Context, grant string, keep func(string) bool) error {
	s.invalidated = append(s.invalidated, [2]string{grant, "scoped"})
	s.kept = nil
	for _, id := range []string{"keep-pc", "drop-pc"} {
		if keep(id) {
			s.kept = append(s.kept, id)
		}
	}
	return nil
}

func TestDynamicDeviceScopeReauthCancellationAndEvents(t *testing.T) {
	f := newFixture(t)
	stub := &trackingScopeJobs{}
	attachJobs(t, f, stub)
	f.create(t, "keep-pc", "Kept host")
	f.create(t, "drop-pc", "Dropped host")
	if _, err := f.db.CreateDeviceOwned(t.Context(), "bob-pc", "Bob host", f.bobID); err != nil {
		t.Fatal(err)
	}
	noConfirm := func(r *http.Request) { r.Header.Del("X-Console-Reauth-Confirm") }

	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	streamCtx, cancelStream := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancelStream()
	stream := readyEventStream(t, requestEventStream(t, streamCtx, srv, "alice"))

	grant := f.issueGrant(t, "dynamic-scope", true)
	grantScopePath := "/api/grants/" + grant.GrantID + "/device-scope"
	pat := createPAT(t, f, "dynamic-pat", []string{"keep-pc", "drop-pc"})
	readConsoleEvent(t, stream, "tokens")
	patScopePath := "/api/tokens/" + pat.TokenID + "/device-scope"

	grantScopeRev := func(id string) string {
		t.Helper()
		payload := decodeJSON[struct {
			Grants []struct {
				ID            string `json:"id"`
				ScopeRevision string `json:"scopeRevision"`
			} `json:"grants"`
		}](t, f.request(http.MethodGet, "/api/grants", nil), http.StatusOK)
		for _, item := range payload.Grants {
			if item.ID == id {
				return item.ScopeRevision
			}
		}
		t.Fatalf("grant %s not found in /api/grants", id)
		return ""
	}
	patScopeRev := func(id string) string {
		t.Helper()
		payload := decodeJSON[struct {
			Tokens []struct {
				ID            string `json:"id"`
				ScopeRevision string `json:"scopeRevision"`
			} `json:"tokens"`
		}](t, f.request(http.MethodGet, "/api/tokens", nil), http.StatusOK)
		for _, item := range payload.Tokens {
			if item.ID == id {
				return item.ScopeRevision
			}
		}
		t.Fatalf("token %s not found in /api/tokens", id)
		return ""
	}

	// Visibility-only update on OAuth grant requires no Reauth and emits scope_updated SSE.
	visOnly := device.DeviceScope{
		Mode:    device.DeviceScopeAll,
		Devices: map[string]device.DeviceScopeRule{"keep-pc": {Visibility: device.VisibilityHidden}},
	}
	requireStatus(t, f.json(http.MethodPut, grantScopePath, map[string]any{
		"deviceScope":           visOnly,
		"expectedScopeRevision": grantScopeRev(grant.GrantID),
	}, noConfirm), http.StatusOK)
	ev := readConsoleEvent(t, stream, "grants")
	if !strings.Contains(ev, `"reason":"scope_updated"`) || !strings.Contains(ev, grant.GrantID) {
		t.Fatalf("unexpected grant scope SSE payload: %s", ev)
	}
	if len(stub.invalidated) != 0 {
		t.Fatalf("visibility-only update invalidated jobs: %+v", stub.invalidated)
	}

	// Narrowing OAuth grant cancels pending approvals only on removed devices without Reauth.
	testutil.NoError(t, f.db.SetToolPolicies(t.Context(), "keep-pc", map[string]string{"run_command": "ask"}))
	testutil.NoError(t, f.db.SetToolPolicies(t.Context(), "drop-pc", map[string]string{"run_command": "ask"}))
	callKeep := f.beginToolCall(t, grant, "keep-pc", "run_command", "echo keep")
	callDrop := f.beginToolCall(t, grant, "drop-pc", "run_command", "echo drop")
	waitPending(t, f.queue, 2)

	keepOnly := device.SelectedDevicesScope("keep-pc")
	requireStatus(t, f.json(http.MethodPut, grantScopePath, map[string]any{
		"deviceScope":           keepOnly,
		"expectedScopeRevision": grantScopeRev(grant.GrantID),
	}, noConfirm), http.StatusOK)
	readConsoleEvent(t, stream, "grants")
	awaitCall(t, callDrop, true)
	remaining := waitPending(t, f.queue, 1)
	if remaining[0].DeviceID != "keep-pc" || !slices.Equal(stub.kept, []string{"keep-pc"}) {
		t.Fatalf("narrowing cancelled wrong device: pending=%+v kept=%v", remaining, stub.kept)
	}
	callKeep.cancel()
	awaitCall(t, callKeep, true)

	// Narrowing PAT also requires no Reauth, emits tokens SSE, and invalidates removed devices.
	requireStatus(t, f.json(http.MethodPut, patScopePath, map[string]any{
		"deviceScope":           keepOnly,
		"expectedScopeRevision": patScopeRev(pat.TokenID),
	}, noConfirm), http.StatusOK)
	readConsoleEvent(t, stream, "tokens")

	// Expanding OAuth grant or PAT requires Reauth confirmation.
	both := device.SelectedDevicesScope("keep-pc", "drop-pc")
	for _, tc := range []struct {
		path string
		rev  func() string
	}{
		{grantScopePath, func() string { return grantScopeRev(grant.GrantID) }},
		{patScopePath, func() string { return patScopeRev(pat.TokenID) }},
	} {
		currentRev := tc.rev()
		for _, target := range []device.DeviceScope{both, device.AllDevicesScope()} {
			requireStatus(t, f.json(http.MethodPut, tc.path, map[string]any{
				"deviceScope":           target,
				"expectedScopeRevision": currentRev,
			}, noConfirm), http.StatusForbidden)
		}
		requireStatus(t, f.json(http.MethodPut, tc.path, map[string]any{
			"deviceScope":           both,
			"expectedScopeRevision": currentRev,
		}, confirmReauth), http.StatusOK)
	}
	readConsoleEvent(t, stream, "grants")
	readConsoleEvent(t, stream, "tokens")

	// Foreign/missing grants and tokens return identical 404 not_found bodies; foreign/missing devices return identical 400 bodies (including mode:"all" + inherit).
	foreignGrant := f.json(http.MethodPut, grantScopePath, map[string]any{"deviceScope": keepOnly, "expectedScopeRevision": "srev_placeholder"}, confirmReauth, asBob)
	missingGrant := f.json(http.MethodPut, "/api/grants/missing-grant/device-scope", map[string]any{"deviceScope": keepOnly, "expectedScopeRevision": "srev_placeholder"}, confirmReauth, asBob)
	requireStatus(t, foreignGrant, http.StatusNotFound)
	requireStatus(t, missingGrant, http.StatusNotFound)
	if foreignGrant.Body.String() != missingGrant.Body.String() || !strings.Contains(foreignGrant.Body.String(), `"code":"not_found"`) {
		t.Fatalf("grant scope endpoint disclosed foreign grant existence or wrong code: %s vs %s", foreignGrant.Body.String(), missingGrant.Body.String())
	}
	foreignPAT := f.json(http.MethodPut, patScopePath, map[string]any{"deviceScope": keepOnly, "expectedScopeRevision": "srev_placeholder"}, confirmReauth, asBob)
	missingPAT := f.json(http.MethodPut, "/api/tokens/pat_00000000000000000000000000/device-scope", map[string]any{"deviceScope": keepOnly, "expectedScopeRevision": "srev_placeholder"}, confirmReauth, asBob)
	invalidIDPAT := f.json(http.MethodPut, "/api/tokens/invalid!id/device-scope", map[string]any{"deviceScope": keepOnly, "expectedScopeRevision": "srev_placeholder"}, confirmReauth, asBob)
	requireStatus(t, foreignPAT, http.StatusNotFound)
	requireStatus(t, missingPAT, http.StatusNotFound)
	requireStatus(t, invalidIDPAT, http.StatusNotFound)
	if foreignPAT.Body.String() != missingPAT.Body.String() || foreignPAT.Body.String() != invalidIDPAT.Body.String() ||
		!strings.Contains(foreignPAT.Body.String(), `"code":"not_found"`) {
		t.Fatalf("PAT scope endpoint disclosed foreign token existence or reused token_unavailable: foreign=%s missing=%s invalid=%s",
			foreignPAT.Body.String(), missingPAT.Body.String(), invalidIDPAT.Body.String())
	}
	var badDeviceBody string
	curGrantRev := grantScopeRev(grant.GrantID)
	curPATRev := patScopeRev(pat.TokenID)
	for _, badID := range []string{"bob-pc", "missing-pc", "bad!id"} {
		badScopes := []device.DeviceScope{
			device.SelectedDevicesScope(badID),
			{Mode: device.DeviceScopeAll, Devices: map[string]device.DeviceScopeRule{badID: {Visibility: device.VisibilityInherit}}},
		}
		for _, badScope := range badScopes {
			for _, tc := range []struct {
				path string
				rev  string
			}{
				{grantScopePath, curGrantRev},
				{patScopePath, curPATRev},
			} {
				resp := f.json(http.MethodPut, tc.path, map[string]any{"deviceScope": badScope, "expectedScopeRevision": tc.rev}, confirmReauth)
				requireStatus(t, resp, http.StatusBadRequest)
				if badDeviceBody != "" && resp.Body.String() != badDeviceBody {
					t.Fatalf("scope update device validation disclosed ownership for %q on %s: %s vs %s", badID, tc.path, resp.Body.String(), badDeviceBody)
				}
				badDeviceBody = resp.Body.String()
			}
			createResp := f.json(http.MethodPost, "/api/tokens", map[string]any{
				"name":        "bad-scope-pat",
				"deviceScope": badScope,
			}, confirmReauth)
			requireStatus(t, createResp, http.StatusBadRequest)
			if createResp.Body.String() != badDeviceBody {
				t.Fatalf("PAT create device validation disclosed ownership for %q: %s vs %s", badID, createResp.Body.String(), badDeviceBody)
			}
		}
	}

	// Deleting drop-pc removes it from both OAuth grant and PAT selected scopes; deleting keep-pc leaves selected: {}.
	devs := decodeJSON[deviceResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK)
	genByID := map[string]string{}
	for _, d := range devs.Devices {
		genByID[d.ID] = d.Generation
	}
	for _, id := range []string{"drop-pc", "keep-pc"} {
		requireStatus(t, f.json(http.MethodDelete, "/api/devices/"+id, nil, confirmReauth, matchDevice(genByID[id])), http.StatusOK)
	}
	grantsOut := decodeJSON[struct {
		Grants []struct {
			ID          string
			DeviceScope device.DeviceScope
		}
	}](t, f.request(http.MethodGet, "/api/grants", nil), http.StatusOK)
	tokensOut := decodeJSON[struct {
		Tokens []struct {
			ID          string
			DeviceScope device.DeviceScope
		}
	}](t, f.request(http.MethodGet, "/api/tokens", nil), http.StatusOK)
	emptySelected := device.SelectedDevicesScope()
	if len(grantsOut.Grants) != 1 || !grantsOut.Grants[0].DeviceScope.Equal(emptySelected) ||
		len(tokensOut.Tokens) != 1 || !tokensOut.Tokens[0].DeviceScope.Equal(emptySelected) {
		t.Fatalf("deleted devices left stale entries or flipped mode: grants=%+v tokens=%+v", grantsOut.Grants, tokensOut.Tokens)
	}
}
