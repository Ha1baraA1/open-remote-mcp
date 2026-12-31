package oauth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestCIMDAuthorizationAndTokenLifecycle(t *testing.T) {
	s := revocationTestServer(t, true)
	s.cfg.AllowLoopbackRedirects = true
	const callback = "http://127.0.0.1:32123/callback"
	clientID := "https://client.example/" + strings.Repeat("a", 256) + "/client.json"
	metadata, err := json.Marshal(map[string]any{
		"client_id": clientID, "client_name": "CIMD client", "redirect_uris": []string{"http://127.0.0.1/callback"},
		"grant_types": []string{"authorization_code", "refresh_token"}, "token_endpoint_auth_methods_supported": []string{"none"},
	})
	testutil.NoError(t, err)
	var fetches int
	var unavailable bool
	s.cimdHTTP = &http.Client{Transport: cimdMetadataTrip(func(r *http.Request) (*http.Response, error) {
		fetches++
		if r.URL.String() != clientID {
			t.Fatalf("metadata requested at %q, want %q", r.URL, clientID)
		}
		if unavailable {
			return nil, errors.New("metadata network failure")
		}
		return cimdTestResponse(string(metadata)), nil
	})}
	token := func(values url.Values) *httptest.ResponseRecorder {
		values.Set("client_id", clientID)
		return tokenRequest(s, values)
	}

	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {strings.Repeat("a", 43)}}
	assertOAuthError(t, token(refresh), http.StatusUnauthorized, "invalid_client")
	testutil.Require(t, fetches == 0, "token endpoint discovered a new CIMD client")

	params := authorizeValues(s)
	params.Set("client_id", clientID)
	params.Set("redirect_uri", callback)
	f := loginFromResponse(t, s, authorizeRequest(s, params))
	testutil.Requiref(t, fetches == 1, "authorization made %d metadata requests", fetches)
	w := f.login(testPassword)
	if page := w.Body.String(); !strings.Contains(page, "CIMD client") || !strings.Contains(page, "client.example") ||
		!strings.Contains(page, callback) || !strings.Contains(page, "an app on this device") {
		t.Fatalf("consent page did not show the client and redirect: %d %s", w.Code, page)
	}
	location := f.approve(t, w)
	if location.Scheme+"://"+location.Host+location.Path != callback || location.Query().Get("iss") != s.cfg.BaseURL ||
		location.Query().Get("state") != params.Get("state") || location.Query().Get("code") == "" {
		t.Fatalf("unexpected consent return target: %q", location)
	}
	codeExchange := url.Values{
		"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")},
		"code_verifier": {strings.Repeat("v", 43)}, "redirect_uri": {callback},
	}
	codeExchange.Set("client_assertion", "unexpected credential")
	assertOAuthError(t, token(codeExchange), http.StatusUnauthorized, "invalid_client")
	codeExchange.Del("client_assertion")
	first := assertRevocationTokenResponse(t, token(codeExchange), http.StatusOK)
	if identity, err := s.Authenticate(t.Context(), first.Access); err != nil || identity.ClientID != clientID || first.Refresh == "" || fetches != 1 {
		t.Fatalf("initial token: identity=%+v, fetches=%d, error=%v", identity, fetches, err)
	}

	expire := func() {
		t.Helper()
		client, cached, err := s.db.ClientForResolution(t.Context(), clientID)
		testutil.NoError(t, err)
		testutil.NoError(t, s.db.SaveCIMDClient(t.Context(), client, time.Time{}, cached.Revision))
	}
	expire()
	unavailable = true
	refresh.Set("refresh_token", first.Refresh)
	assertOAuthError(t, token(refresh), http.StatusServiceUnavailable, "temporarily_unavailable")
	if _, err := s.Authenticate(t.Context(), first.Access); err != nil {
		t.Fatalf("temporary metadata failure revoked an existing token: %v", err)
	}
	unavailable = false
	second := assertRevocationTokenResponse(t, token(refresh), http.StatusOK)
	if second.Refresh == "" || second.Refresh == first.Refresh || fetches != 3 {
		t.Fatalf("refresh did not recover after metadata outage: fetches=%d", fetches)
	}

	expire()
	unavailable = true
	w = revokeRequest(s, url.Values{"client_id": {clientID}, "token": {second.Refresh}})
	if w.Code != http.StatusOK || fetches != 3 {
		t.Fatalf("revoke: status=%d, fetches=%d, body=%s", w.Code, fetches, w.Body)
	}
	if _, err := s.Authenticate(t.Context(), second.Access); err == nil {
		t.Fatal("revoked access token was accepted")
	}
}

func TestCIMDRejectsUntrustedMetadataBeforeRedirecting(t *testing.T) {
	const id = "https://client.example/client.json"
	for _, tc := range []struct {
		name, documentID, callback, wantError string
	}{
		{"different client ID", id + "?other=1", testRedirect, "invalid_client"},
		{"unregistered callback", id, testRedirect + "/other", "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := revocationTestServer(t, true)
			s.cimdHTTP = &http.Client{Transport: cimdMetadataTrip(func(*http.Request) (*http.Response, error) {
				return cimdTestResponse(`{"client_id":"` + tc.documentID + `","client_name":"CIMD","redirect_uris":["` + tc.callback + `"]}`), nil
			})}
			params := authorizeValues(s)
			params.Set("client_id", id)
			w := authorizeRequest(s, params)
			assertOAuthError(t, w, http.StatusBadRequest, tc.wantError)
			testutil.Require(t, w.Header().Get("Location") == "", "redirected before validating the client and its callback")
			if _, _, err := s.db.ClientForResolution(t.Context(), id); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("invalid authorization saved a CIMD client: %v", err)
			}
		})
	}
}

func TestCIMDInvalidAuthorizationDoesNotSaveClient(t *testing.T) {
	s := revocationTestServer(t, true)
	const id = "https://client.example/client.json"
	s.cimdHTTP = &http.Client{Transport: cimdMetadataTrip(func(*http.Request) (*http.Response, error) {
		return cimdTestResponse(`{"client_id":"` + id + `","client_name":"CIMD","redirect_uris":["` + testRedirect + `"]}`), nil
	})}
	params := authorizeValues(s)
	params.Set("client_id", id)
	params.Set("code_challenge_method", "plain")
	w := authorizeRequest(s, params)
	location, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || err != nil || location.Query().Get("error") != "invalid_request" {
		t.Fatalf("unexpected PKCE rejection: status=%d, location=%q", w.Code, w.Header().Get("Location"))
	}
	if _, _, err := s.db.ClientForResolution(t.Context(), id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("invalid authorization saved a CIMD client: %v", err)
	}
}

func cimdTestResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"max-age=3600"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}
