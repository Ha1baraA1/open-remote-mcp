package oauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	provider "github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/net/html"
)

func testHTMLAttribute(t *testing.T, body, tag, name, value, attribute string) string {
	t.Helper()
	z := html.NewTokenizer(strings.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			t.Fatalf("missing %s attribute on %s", attribute, tag)
		case html.StartTagToken, html.SelfClosingTagToken:
			token := z.Token()
			if token.Data != tag {
				continue
			}
			attrs := make(map[string]string, len(token.Attr))
			for _, attr := range token.Attr {
				attrs[attr.Key] = attr.Val
			}
			if name == "" || attrs[name] == value {
				return attrs[attribute]
			}
		}
	}
}

type loginFixture struct {
	server *Server
	flow   store.Flow
	cookie *http.Cookie
	csrf   string
}

func serveOAuth(s *Server, r *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	s.Routes(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func authorizeRequest(s *Server, params url.Values) *httptest.ResponseRecorder {
	return serveOAuth(s, httptest.NewRequest(http.MethodGet, s.cfg.BaseURL+"/oauth/authorize?"+params.Encode(), nil))
}

func formRequest(target string, values url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func newLoginFixture(t *testing.T, s *Server) *loginFixture {
	t.Helper()
	return loginFromResponse(t, s, authorizeRequest(s, authorizeValues(s)))
}

func loginFromResponse(t *testing.T, s *Server, w *httptest.ResponseRecorder) *loginFixture {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("authorize: status=%d body=%s", w.Code, w.Body.String())
	}
	id := testHTMLAttribute(t, w.Body.String(), "input", "name", "flow_id", "value")
	csrf := testHTMLAttribute(t, w.Body.String(), "input", "name", "csrf_token", "value")
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("authorize returned %d cookies", len(cookies))
	}
	f := &loginFixture{server: s, cookie: cookies[0], csrf: csrf}
	f.flow.ID = id
	f.flow = f.observedFlow(t)
	return f
}

func (f *loginFixture) observedFlow(t *testing.T) store.Flow {
	t.Helper()
	flow, err := f.server.db.FlowByID(t.Context(), f.flow.ID, hashValue(f.cookie.Value))
	testutil.NoError(t, err)
	return flow
}

func (f *loginFixture) reservePasswordAttempts(t *testing.T, count int) {
	t.Helper()
	for want := 1; want <= count; want++ {
		attempt, err := f.server.db.BeginPasswordAttempt(t.Context(), f.observedFlow(t), hashValue(f.cookie.Value))
		testutil.Requiref(t, err == nil && attempt == want, "attempt %d: got %d, %v", want, attempt, err)
	}
}

func (f *loginFixture) post(path string, values url.Values, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	headers := make(http.Header)
	if origin != "" {
		headers.Set("Origin", origin)
	}
	return f.postWithHeaders(path, values, cookie, headers)
}

func (f *loginFixture) postWithHeaders(path string, values url.Values, cookie *http.Cookie, headers http.Header) *httptest.ResponseRecorder {
	r := formRequest(f.server.cfg.BaseURL+path, values)
	maps.Copy(r.Header, headers)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return serveOAuth(f.server, r)
}

func (f *loginFixture) login(password string) *httptest.ResponseRecorder {
	return f.post("/oauth/login", url.Values{"flow_id": {f.flow.ID}, "csrf_token": {f.csrf}, "username": {"subject"}, "password": {password}}, f.cookie, f.server.cfg.BaseURL)
}

func (f *loginFixture) approve(t *testing.T, login *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	if login.Code != http.StatusOK {
		t.Fatalf("login: %d %s", login.Code, login.Body)
	}
	csrf := testHTMLAttribute(t, login.Body.String(), "input", "name", "csrf_token", "value")
	values := url.Values{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"all"}}
	w := f.post("/oauth/consent", values, f.cookie, f.server.cfg.BaseURL)
	target, err := url.Parse(testHTMLAttribute(t, w.Body.String(), "a", "", "", "href"))
	if err != nil || w.Code != http.StatusOK {
		t.Fatalf("consent: %d %s (%v)", w.Code, w.Body, err)
	}
	return target
}

func TestLoopbackLoginPageUsesLocalizedTitleAndBrowserPolicy(t *testing.T) {
	s := revocationTestServer(t, true)
	cfg := s.cfg
	cfg.BaseURL = "http://127.0.0.1:8080"
	cfg.AllowInsecureHTTP = true
	loopback, err := New(context.Background(), cfg, s.db, s.log)
	testutil.NoError(t, err)
	r := httptest.NewRequest(http.MethodGet, cfg.BaseURL+"/oauth/authorize?"+authorizeValues(loopback).Encode(), nil)
	r.Header.Set("Accept-Language", "zh-CN")
	w := serveOAuth(loopback, r)
	if w.Code != http.StatusOK || w.Header().Get("Referrer-Policy") != "strict-origin" || strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action") {
		t.Fatalf("unexpected login page response: status=%d headers=%v", w.Code, w.Header())
	}
	testutil.Require(t, strings.Contains(w.Body.String(), "<title>登录 Remote MCP</title>"), "login page title did not use the requested language")
	id := testHTMLAttribute(t, w.Body.String(), "input", "name", "flow_id", "value")
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "rmcp_oauth_bind_"+id || cookies[0].Secure || cookies[0].Domain != "" ||
		!cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].MaxAge != 600 {
		t.Fatalf("unexpected loopback binding cookie: %+v", cookies)
	}
}

func TestLocalLoginBindingOriginAndAttemptLimit(t *testing.T) {
	s := revocationTestServer(t, true)
	f := newLoginFixture(t, s)
	values := url.Values{"flow_id": {f.flow.ID}, "csrf_token": {f.csrf}, "username": {"subject"}, "password": {testPassword}}
	assertOAuthError(t, f.post("/oauth/login", values, nil, s.cfg.BaseURL), http.StatusForbidden, "access_denied")
	assertOAuthError(t, f.post("/oauth/login", values, &http.Cookie{Name: f.cookie.Name, Value: strings.Repeat("A", 43)}, s.cfg.BaseURL), http.StatusForbidden, "access_denied")
	for _, tc := range []struct {
		name    string
		headers http.Header
	}{
		{"missing origin", http.Header{}},
		{"referer only", http.Header{"Referer": {s.cfg.BaseURL + "/oauth/authorize"}}},
		{"other origin", http.Header{"Origin": {"https://other.example"}}},
		{"opaque origin", http.Header{"Origin": {"null"}}},
		{"origin has path", http.Header{"Origin": {s.cfg.BaseURL + "/"}}},
		{"origin has nondefault port", http.Header{"Origin": {s.cfg.BaseURL + ":444"}}},
		{"joined origins", http.Header{"Origin": {s.cfg.BaseURL + ", " + s.cfg.BaseURL}}},
		{"duplicate origin", http.Header{"Origin": {s.cfg.BaseURL, s.cfg.BaseURL}}},
		{"same site", http.Header{"Origin": {s.cfg.BaseURL}, "Sec-Fetch-Site": {"same-site"}}},
		{"cross site", http.Header{"Origin": {s.cfg.BaseURL}, "Sec-Fetch-Site": {"cross-site"}}},
		{"duplicate fetch site", http.Header{"Origin": {s.cfg.BaseURL}, "Sec-Fetch-Site": {"same-origin", "same-origin"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertOAuthError(t, f.postWithHeaders("/oauth/login", values, f.cookie, tc.headers), http.StatusForbidden, "access_denied")
		})
	}
	wrongCSRF := url.Values{"flow_id": {f.flow.ID}, "csrf_token": {strings.Repeat("A", 43)}, "username": {"subject"}, "password": {testPassword}}
	assertOAuthError(t, f.post("/oauth/login", wrongCSRF, f.cookie, s.cfg.BaseURL), http.StatusForbidden, "access_denied")

	for attempt := 1; attempt <= 5; attempt++ {
		w := f.login("wrong-password-long-enough")
		if attempt < 5 && w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d body=%s", attempt, w.Code, w.Body.String())
		}
		if attempt == 5 {
			assertOAuthError(t, w, http.StatusForbidden, "access_denied")
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != f.cookie.Name || cookies[0].MaxAge >= 0 ||
				cookies[0].Path != f.cookie.Path || cookies[0].Secure != f.cookie.Secure ||
				cookies[0].HttpOnly != f.cookie.HttpOnly || cookies[0].SameSite != f.cookie.SameSite {
				t.Fatalf("fifth failure did not clear the binding cookie: %+v", cookies)
			}
		}
	}
	if _, err := s.db.FlowByID(context.Background(), f.flow.ID, hashValue(f.cookie.Value)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("five failed attempts did not invalidate the flow: %v", err)
	}
	assertOAuthError(t, f.login(testPassword), http.StatusForbidden, "access_denied")
}

func TestOAuthFormsAcceptBrowserSerializedOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, configured, origin string
		insecure                 bool
	}{
		{"HTTPS", "https://MCP.Example.Com:443", "https://mcp.example.com", false},
		{"HTTP loopback", "http://LOCALHOST:80", "http://localhost", true},
		{"IPv6", "http://[0:0:0:0:0:0:0:1]:80", "http://[::1]", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := revocationTestServer(t, true)
			cfg := seed.cfg
			cfg.BaseURL, cfg.AllowInsecureHTTP = tc.configured, tc.insecure
			s, err := New(t.Context(), cfg, seed.db, seed.log)
			testutil.NoError(t, err)
			f := newLoginFixture(t, s)
			headers := http.Header{"Origin": {tc.origin}, "Sec-Fetch-Site": {"same-origin"}}
			w := f.postWithHeaders("/oauth/login", url.Values{
				"flow_id": {f.flow.ID}, "csrf_token": {f.csrf}, "username": {"subject"}, "password": {testPassword},
			}, f.cookie, headers)
			if w.Code != http.StatusOK {
				t.Fatalf("password login with browser origin: %d %s", w.Code, w.Body.String())
			}
			csrf := testHTMLAttribute(t, w.Body.String(), "input", "name", "csrf_token", "value")
			w = f.postWithHeaders("/oauth/consent", url.Values{
				"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"deny"},
			}, f.cookie, headers)
			if w.Code != http.StatusOK {
				t.Fatalf("consent with browser origin: %d %s", w.Code, w.Body.String())
			}
			target, err := url.Parse(testHTMLAttribute(t, w.Body.String(), "a", "", "", "href"))
			if err != nil || target.Query().Get("iss") != tc.configured || target.Query().Get("error") != "access_denied" {
				t.Fatalf("unexpected consent return: %v (%v)", target, err)
			}
		})
	}
}

func TestLoginCSRFRejectsDifferentFlowWithSameBinding(t *testing.T) {
	s := revocationTestServer(t, true)
	f := newLoginFixture(t, s)
	other := f.flow
	id, err := randomValue()
	testutil.NoError(t, err)
	other.ID = id
	testutil.NoError(t, s.db.SaveFlow(context.Background(), other))
	values := url.Values{"flow_id": {other.ID}, "csrf_token": {f.csrf}, "username": {"subject"}, "password": {testPassword}}
	cookie := &http.Cookie{Name: s.bindingCookieName(other.ID), Value: f.cookie.Value}
	assertOAuthError(t, f.post("/oauth/login", values, cookie, s.cfg.BaseURL), http.StatusForbidden, "access_denied")
}

func TestFifthPasswordAttemptCanSucceed(t *testing.T) {
	s := revocationTestServer(t, true)
	f := newLoginFixture(t, s)
	for attempt := 1; attempt < 5; attempt++ {
		if w := f.login("wrong-password-long-enough"); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d body=%s", attempt, w.Code, w.Body.String())
		}
	}
	w := f.login(testPassword)
	if w.Code != http.StatusOK || len(w.Result().Cookies()) != 0 {
		t.Fatalf("valid fifth attempt did not preserve binding: status=%d cookies=%+v body=%s", w.Code, w.Result().Cookies(), w.Body.String())
	}
	if flow := f.observedFlow(t); flow.UserID != testUser(t, s).ID || flow.Phase != store.FlowConsent {
		t.Fatalf("valid fifth attempt did not authenticate: %+v", flow)
	}
}

func TestSupersededPasswordAttemptDoesNotDisturbCurrentAttempt(t *testing.T) {
	s := revocationTestServer(t, true)
	f := newLoginFixture(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	observed := f.observedFlow(t)
	bindingHash := hashValue(f.cookie.Value)
	type result struct {
		attempt int
		err     error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			attempt, err := s.db.BeginPasswordAttempt(ctx, observed, bindingHash)
			results <- result{attempt, err}
		}()
	}
	close(start)
	accepted, denied := 0, 0
	for range 2 {
		r := <-results
		switch {
		case r.err == nil && r.attempt == 1:
			accepted++
		case errors.Is(r.err, store.ErrInvalid):
			denied++
		default:
			t.Fatalf("unexpected password reservation: %d, %v", r.attempt, r.err)
		}
	}
	reserved := f.observedFlow(t)
	if accepted != 1 || denied != 1 || reserved.Revision != observed.Revision+1 || reserved.PasswordAttempts != 1 {
		t.Fatalf("expected one current reservation, got %d successes and %d conflicts at revision %d with %d attempts", accepted, denied, reserved.Revision, reserved.PasswordAttempts)
	}
	second, err := s.db.BeginPasswordAttempt(ctx, reserved, bindingHash)
	testutil.NoError(t, err)
	values := url.Values{"username": {"subject"}, "password": {testPassword}}
	request := httptest.NewRequest(http.MethodPost, s.cfg.BaseURL+"/oauth/login", nil)
	w := httptest.NewRecorder()
	s.completePasswordLogin(w, request, f.flow, f.cookie.Value, values, 1)
	assertOAuthError(t, w, http.StatusForbidden, "access_denied")
	testutil.Require(t, len(w.Result().Cookies()) == 0, "superseded attempt cleared the current attempt's binding")
	w = httptest.NewRecorder()
	s.completePasswordLogin(w, request, f.flow, f.cookie.Value, values, second)
	if w.Code != http.StatusOK {
		t.Fatalf("current password attempt failed: %d %s", w.Code, w.Body.String())
	}
}

type failingRandomReader struct{}

func (failingRandomReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type cancelAtPasswordCheckContext struct {
	context.Context
	checking chan struct{}
	once     sync.Once
}

func (c *cancelAtPasswordCheckContext) Err() error {
	c.once.Do(func() { close(c.checking) })
	<-c.Context.Done()
	return c.Context.Err()
}

func TestFifthPasswordAttemptCancelledDuringVerification(t *testing.T) {
	s := revocationTestServer(t, true)
	f := newLoginFixture(t, s)
	f.reservePasswordAttempts(t, 5)
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &cancelAtPasswordCheckContext{Context: base, checking: make(chan struct{})}
	r := httptest.NewRequest(http.MethodPost, s.cfg.BaseURL+"/oauth/login", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		// An invalid username avoids a database lookup, so Err is reached by
		// VerifyContext as it begins acquiring a password slot.
		s.completePasswordLogin(w, r, f.flow, f.cookie.Value, url.Values{"username": {""}, "password": {testPassword}}, 5)
	}()
	select {
	case <-ctx.checking:
	case <-time.After(5 * time.Second):
		cancel()
		<-done
		t.Fatal("password verification did not start")
	}
	cancel()
	<-done
	assertOAuthError(t, w, http.StatusInternalServerError, "server_error")
	if _, err := s.db.FlowByID(context.Background(), f.flow.ID, hashValue(f.cookie.Value)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("cancelled verification retained its flow: %v", err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != f.cookie.Name || cookies[0].MaxAge >= 0 {
		t.Fatalf("cancelled verification did not clear binding: %+v", cookies)
	}
}

func TestInterruptedPasswordAttemptCleansUpOnlyFifth(t *testing.T) {
	for _, tc := range []struct {
		name     string
		attempts int
		failure  string
	}{
		{"cancel fourth attempt", 4, "cancel"},
		{"cancel fifth attempt", 5, "cancel"},
		{"fifth attempt random failure", 5, "random"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := revocationTestServer(t, true)
			f := newLoginFixture(t, s)
			f.reservePasswordAttempts(t, tc.attempts)
			ctx := context.Background()
			if tc.failure == "cancel" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			} else {
				original := rand.Reader
				rand.Reader = failingRandomReader{}
				defer func() { rand.Reader = original }()
			}
			r := httptest.NewRequest(http.MethodPost, s.cfg.BaseURL+"/oauth/login", nil).WithContext(ctx)
			w := httptest.NewRecorder()
			s.completePasswordLogin(w, r, f.flow, f.cookie.Value, url.Values{"username": {"subject"}, "password": {testPassword}}, tc.attempts)
			assertOAuthError(t, w, http.StatusInternalServerError, "server_error")
			flow, err := s.db.FlowByID(context.Background(), f.flow.ID, hashValue(f.cookie.Value))
			if tc.attempts == 5 {
				testutil.Requiref(t, errors.Is(err, store.ErrInvalid), "interrupted fifth attempt did not delete flow: %+v, %v", flow, err)
				cookies := w.Result().Cookies()
				if len(cookies) != 1 || cookies[0].Name != f.cookie.Name || cookies[0].MaxAge >= 0 {
					t.Fatalf("interrupted fifth attempt did not clear binding: %+v", cookies)
				}
			} else if err != nil || flow.PasswordAttempts != tc.attempts {
				t.Fatalf("interrupted fourth attempt invalidated flow: %+v, %v", flow, err)
			} else if len(w.Result().Cookies()) != 0 {
				t.Fatal("interrupted fourth attempt cleared binding")
			}
		})
	}
}

func TestPasswordLoginAuditOmitsCredentials(t *testing.T) {
	s := revocationTestServer(t, true)
	var logs bytes.Buffer
	s.log = slog.New(slog.NewJSONHandler(&logs, nil))
	f := newLoginFixture(t, s)
	wrong := "wrong-password-long-enough"
	if w := f.login(wrong); w.Code != http.StatusUnauthorized {
		t.Fatalf("failed login: %d", w.Code)
	}
	if w := f.login(testPassword); w.Code != http.StatusOK {
		t.Fatalf("successful login: %d", w.Code)
	}
	assertLoginAudit(t, logs.String(), "password", testUser(t, s).ID, "", "denied", "ok")
	for _, secret := range []string{wrong, testPassword, f.flow.ID, f.cookie.Value, f.csrf} {
		testutil.Require(t, !strings.Contains(logs.String(), secret), "login credentials or binding appeared in audit log")
	}
}

func assertLoginAudit(t *testing.T, logs, method, userID, providerID string, outcomes ...string) {
	t.Helper()
	seen := make(map[string]bool)
	decoder := json.NewDecoder(strings.NewReader(logs))
	for decoder.More() {
		var record map[string]string
		testutil.NoError(t, decoder.Decode(&record))
		if record["audit_type"] != "oauth.login" {
			continue
		}
		if record["event"] != "audit" || record["method"] != method || record["status"] != "" || record["user_sub"] != "" || record["outcome"] == "" {
			t.Fatalf("unexpected login audit schema: %v", record)
		}
		outcome := record["outcome"]
		if outcome == "ok" && (record["user_id"] != userID || record["auth_type"] != "oauth" || record["provider_id"] != providerID || record["client_id"] != "connector") {
			t.Fatalf("login audit missing successful principal: %v", record)
		}
		seen[outcome] = true
	}
	for _, outcome := range outcomes {
		testutil.Requiref(t, seen[outcome], "missing %s login audit outcome %q", method, outcome)
	}
}

func TestLocalConsentBindingSingleUseAndJWT(t *testing.T) {
	for _, decision := range []string{"allow", "deny"} {
		t.Run(decision, func(t *testing.T) {
			s := revocationTestServer(t, true)
			f := newLoginFixture(t, s)
			w := f.login(testPassword)
			if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "strict-origin" ||
				!strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self'") {
				t.Fatalf("login: status=%d body=%s", w.Code, w.Body.String())
			}
			csrf := testHTMLAttribute(t, w.Body.String(), "input", "name", "csrf_token", "value")
			values := url.Values{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {decision}, "scope_mode": {"all"}}
			assertOAuthError(t, f.post("/oauth/consent", values, nil, s.cfg.BaseURL), http.StatusForbidden, "access_denied")
			assertOAuthError(t, f.post("/oauth/consent", values, f.cookie, ""), http.StatusForbidden, "access_denied")
			assertOAuthError(t, f.postWithHeaders("/oauth/consent", values, f.cookie, http.Header{"Origin": {s.cfg.BaseURL}, "Sec-Fetch-Site": {"same-site"}}), http.StatusForbidden, "access_denied")
			wrong := url.Values{"flow_id": {f.flow.ID}, "csrf_token": {strings.Repeat("A", 43)}, "decision": {decision}, "scope_mode": {"all"}}
			assertOAuthError(t, f.post("/oauth/consent", wrong, f.cookie, s.cfg.BaseURL), http.StatusForbidden, "access_denied")
			w = f.postWithHeaders("/oauth/consent", values, f.cookie, http.Header{"Origin": {s.cfg.BaseURL}, "Sec-Fetch-Site": {"same-origin"}})
			if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("consent: status=%d body=%s", w.Code, w.Body.String())
			}
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != f.cookie.Name || cookies[0].MaxAge >= 0 {
				t.Fatalf("consent did not clear binding cookie: %+v", cookies)
			}
			target, err := url.Parse(testHTMLAttribute(t, w.Body.String(), "a", "", "", "href"))
			if err != nil || target.Scheme+"://"+target.Host+target.Path != testRedirect || target.Query().Get("state") != f.flow.State || target.Query().Get("iss") != s.cfg.BaseURL {
				t.Fatalf("consent return target: %v", err)
			}
			if decision == "deny" {
				testutil.Requiref(t, target.Query().Get("error") == "access_denied" && !target.Query().Has("code"), "unexpected denial return: %s", target)
			} else {
				code := target.Query().Get("code")
				testutil.Require(t, validRandom(code) && !target.Query().Has("error"), "consent did not return an authorization code")
				exchange := url.Values{"client_id": {"connector"}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {strings.Repeat("v", 43)}, "redirect_uri": {testRedirect}}
				tokens := assertRevocationTokenResponse(t, tokenRequest(s, exchange), http.StatusOK)
				user := testUser(t, s)
				claims := revocationClaims(t, tokens.Access)
				identity, err := s.Authenticate(context.Background(), tokens.Access)
				if err != nil || identity.UserID != user.ID || identity.UserEpoch != user.TokenEpoch || claims.UserID != user.ID || claims.UserEpoch != user.TokenEpoch {
					t.Fatalf("JWT subject/epoch mismatch: identity=%+v claims=%+v err=%v", identity, claims, err)
				}
				assertOAuthError(t, tokenRequest(s, exchange), http.StatusBadRequest, "invalid_grant")
			}
			assertOAuthError(t, f.post("/oauth/consent", values, f.cookie, s.cfg.BaseURL), http.StatusForbidden, "access_denied")
		})
	}
}

func TestUserTokenRevocationStopsEachOAuthStage(t *testing.T) {
	for _, stage := range []string{"consent", "code", "access and refresh"} {
		t.Run(stage, func(t *testing.T) {
			s := revocationTestServer(t, true)
			ctx := context.Background()
			user := testUser(t, s)
			if stage == "consent" {
				f := newLoginFixture(t, s)
				w := f.login(testPassword)
				if w.Code != http.StatusOK {
					t.Fatalf("login: %d %s", w.Code, w.Body.String())
				}
				csrf := testHTMLAttribute(t, w.Body.String(), "input", "name", "csrf_token", "value")
				testutil.NoError(t, s.db.RevokeUserTokens(ctx, user.ID))
				values := url.Values{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"all"}}
				assertOAuthError(t, f.post("/oauth/consent", values, f.cookie, s.cfg.BaseURL), http.StatusForbidden, "access_denied")
				return
			}
			if stage == "code" {
				values := codeExchange(t, s, "connector")
				testutil.NoError(t, s.db.RevokeUserTokens(ctx, user.ID))
				values.Set("client_id", "connector")
				assertOAuthError(t, tokenRequest(s, values), http.StatusBadRequest, "invalid_grant")
				return
			}
			tokens := revocationIssue(t, s)
			testutil.NoError(t, s.db.RevokeUserTokens(ctx, user.ID))
			if _, err := s.Authenticate(ctx, tokens.Access); err == nil {
				t.Fatal("JWT survived user token revocation")
			}
			values := url.Values{"client_id": {"connector"}, "grant_type": {"refresh_token"}, "refresh_token": {tokens.Refresh}}
			assertOAuthError(t, tokenRequest(s, values), http.StatusBadRequest, "invalid_grant")
		})
	}
}

type fakeOAuthOIDC struct {
	provider                        store.OIDCProvider
	result                          provider.OAuthResult
	completeErr                     error
	nonce, verifier, redirect, code string
	starts, completions             int
	mu                              sync.Mutex
}

func (f *fakeOAuthOIDC) ListForOAuth(context.Context) ([]store.OIDCProvider, error) {
	return []store.OIDCProvider{f.provider}, nil
}

func (f *fakeOAuthOIDC) StartOAuth(_ context.Context, id, state, nonce, verifier, redirect string) (string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	if id != f.provider.ID {
		return "", 0, store.ErrNotFound
	}
	f.nonce, f.verifier, f.redirect = nonce, verifier, redirect
	return "https://idp.example/authorize?" + url.Values{"state": {state}}.Encode(), f.provider.ConfigVersion, nil
}

func (f *fakeOAuthOIDC) CompleteOAuth(_ context.Context, id, code, nonce, verifier, redirect string, version int64) (provider.OAuthResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completions++
	f.code = code
	if id != f.provider.ID || nonce != f.nonce || verifier != f.verifier || redirect != f.redirect || version != f.provider.ConfigVersion {
		return provider.OAuthResult{}, errors.New("mismatched upstream exchange")
	}
	return f.result, f.completeErr
}

func oidcTestServer(t *testing.T) (*Server, store.OIDCProvider, *fakeOAuthOIDC) {
	t.Helper()
	s := revocationTestServer(t, true)
	p, err := s.db.SaveOIDCProvider(context.Background(), store.OIDCProvider{
		ID: "first", DisplayName: "First", Issuer: "https://idp.example", ClientID: "upstream",
		ClientSecretEnv: "REMOTE_MCP_OIDC_SECRET_TEST", Scopes: []string{"openid"}, GroupsClaim: "groups", UsernameClaim: "preferred_username",
		Enabled: true, EnabledForConsole: true, EnabledForOAuth: true,
	}, 0, nil, store.SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	upstream := &fakeOAuthOIDC{provider: p}
	s.SetOIDCService(upstream)
	return s, p, upstream
}

func (f *loginFixture) startOIDC(t *testing.T, providerID string) string {
	t.Helper()
	values := url.Values{"flow_id": {f.flow.ID}, "csrf_token": {f.csrf}}
	w := f.post("/oauth/login/oidc/"+providerID, values, f.cookie, f.server.cfg.BaseURL)
	location, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusSeeOther || err != nil || location.Query().Get("state") == "" {
		t.Fatalf("start upstream login: %d %v %s", w.Code, err, w.Body)
	}
	return location.Query().Get("state")
}

func (f *loginFixture) callback(id string, q url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, f.server.cfg.BaseURL+"/oidc/"+id+"/callback?"+q.Encode(), nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return serveOAuth(f.server, r)
}

func (f *loginFixture) codeCallback(id, state string, cookie *http.Cookie) *httptest.ResponseRecorder {
	return f.callback(id, url.Values{"state": {state}, "code": {"upstream-code"}}, cookie)
}

func raceCallbacks(t *testing.T, want int, send func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	responses := make(chan *httptest.ResponseRecorder, 2)
	ready := make(chan struct{})
	for range 2 {
		go func() {
			<-ready
			responses <- send()
		}()
	}
	close(ready)
	first, second := <-responses, <-responses
	if first.Code != want {
		first, second = second, first
	}
	if first.Code != want {
		t.Fatalf("concurrent callbacks returned %d and %d, want one %d", first.Code, second.Code, want)
	}
	assertOAuthError(t, second, http.StatusForbidden, "access_denied")
	return first
}

func TestDynamicOIDCStateBindingAndLinkedIdentity(t *testing.T) {
	s, p, upstream := oidcTestServer(t)
	var logs bytes.Buffer
	s.log = slog.New(slog.NewJSONHandler(&logs, nil))
	ctx := context.Background()
	user := testUser(t, s)
	testutil.NoError(t, s.db.CreateConsoleSessionForEpoch(ctx, "test-session", user.ID, "password", user.SessionEpoch, time.Hour))
	if _, err := s.db.ResolveOIDC(ctx, store.OIDCResolve{Purpose: "bind", ProviderID: p.ID, ProviderVersion: p.ConfigVersion, Issuer: p.Issuer, Subject: "upstream-sub", UserID: user.ID, SessionHash: "test-session", SessionEpoch: user.SessionEpoch}); err != nil {
		t.Fatal(err)
	}
	upstream.result = provider.OAuthResult{Issuer: p.Issuer, Subject: "upstream-sub", UserID: user.ID, UserEpoch: user.TokenEpoch}
	f := newLoginFixture(t, s)
	oldState := f.startOIDC(t, p.ID)
	oldVerifier := upstream.verifier
	state := f.startOIDC(t, p.ID)
	verifier := upstream.verifier
	if oldState == state || oldVerifier == verifier || verifier != upstreamVerifier(f.cookie.Value, state) {
		t.Fatal("OIDC attempts reused state or the bound PKCE verifier")
	}
	assertOAuthError(t, f.codeCallback(p.ID, oldState, f.cookie), http.StatusForbidden, "access_denied")
	assertOAuthError(t, f.codeCallback("other", state, f.cookie), http.StatusForbidden, "access_denied")
	assertOAuthError(t, f.codeCallback(p.ID, state, nil), http.StatusForbidden, "access_denied")
	testutil.Require(t, upstream.completions == 0, "unbound or superseded callback contacted the provider")
	upstream.result.Subject = "unbound-sub"
	assertOAuthError(t, f.codeCallback(p.ID, state, f.cookie), http.StatusForbidden, "access_denied")
	upstream.result.Subject = "upstream-sub"
	state = f.startOIDC(t, p.ID)
	verifier = upstream.verifier
	priorCompletions := upstream.completions
	raceCallbacks(t, http.StatusOK, func() *httptest.ResponseRecorder {
		return f.codeCallback(p.ID, state, f.cookie)
	})
	if upstream.completions != priorCompletions+1 || upstream.code != "upstream-code" {
		t.Fatalf("concurrent callbacks triggered %d provider exchanges", upstream.completions-priorCompletions)
	}
	if flow := f.observedFlow(t); flow.UserID != user.ID || flow.UserEpoch != user.TokenEpoch || flow.Phase != store.FlowConsent {
		t.Fatalf("linked identity not recorded: %+v", flow)
	}
	assertOAuthError(t, f.codeCallback(p.ID, state, f.cookie), http.StatusForbidden, "access_denied")
	assertLoginAudit(t, logs.String(), "oidc", user.ID, p.ID, "started", "denied", "ok")
	for _, secret := range []string{f.flow.ID, f.cookie.Value, f.csrf, oldState, oldVerifier, state, verifier, upstream.nonce, upstream.code} {
		testutil.Require(t, !strings.Contains(logs.String(), secret), "OIDC credentials or binding appeared in audit log")
	}
}

func TestOIDCCallbackDenialTerminatesBoundAuthorization(t *testing.T) {
	s, p, upstream := oidcTestServer(t)
	f := newLoginFixture(t, s)
	state := f.startOIDC(t, p.ID)
	query := url.Values{
		"state": {state}, "error": {"access_denied"},
		"error_description": {"private provider detail"}, "error_uri": {"https://idp.example/help"},
	}
	for _, tc := range []struct {
		name       string
		providerID string
		cookie     *http.Cookie
	}{
		{"missing binding", p.ID, nil},
		{"other browser", p.ID, &http.Cookie{Name: f.cookie.Name, Value: strings.Repeat("A", 43)}},
		{"other provider", "other", f.cookie},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := f.callback(tc.providerID, query, tc.cookie)
			assertOAuthError(t, w, http.StatusForbidden, "access_denied")
			if w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
				t.Fatalf("unbound denial changed browser state: %v", w.Header())
			}
		})
	}
	assertOAuthError(t, f.callback(p.ID, url.Values{"state": {state}, "error": {"access_denied"}, "code": {"upstream-code"}}, f.cookie), http.StatusBadRequest, "invalid_request")
	assertOAuthError(t, f.callback(p.ID, url.Values{"state": {state, state}, "error": {"access_denied"}}, f.cookie), http.StatusBadRequest, "invalid_request")

	first := raceCallbacks(t, http.StatusFound, func() *httptest.ResponseRecorder {
		return f.callback(p.ID, query, f.cookie)
	})
	want := testRedirect + "?" + (url.Values{
		"error": {"access_denied"}, "state": {authorizeValues(s).Get("state")}, "iss": {s.cfg.BaseURL},
	}).Encode()
	if got := first.Header().Get("Location"); got != want || first.Header().Get("Referrer-Policy") != "no-referrer" || first.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected denial redirect or headers: %v", first.Header())
	}
	cookies := first.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != f.cookie.Name || cookies[0].MaxAge >= 0 {
		t.Fatalf("terminal denial did not clear the binding: %v", cookies)
	}
	assertOAuthError(t, f.login(testPassword), http.StatusForbidden, "access_denied")
	if upstream.completions != 0 {
		t.Fatalf("denial attempted %d token exchanges", upstream.completions)
	}
}

func TestOIDCCallbackMapsErrorsWithoutLeakingDetails(t *testing.T) {
	s, p, upstream := oidcTestServer(t)
	var logs bytes.Buffer
	s.log = slog.New(slog.NewJSONHandler(&logs, nil))
	f := newLoginFixture(t, s)
	const detail = "private provider error detail"
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"invalid", store.ErrInvalid, http.StatusForbidden, "access_denied"},
		{"forbidden", store.ErrForbidden, http.StatusForbidden, "access_denied"},
		{"not found", store.ErrNotFound, http.StatusForbidden, "access_denied"},
		{"reauth required", store.ErrReauthRequired, http.StatusForbidden, "reauth_required"},
		{"unavailable", provider.ErrUnavailable, http.StatusBadGateway, "server_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream.completeErr = fmt.Errorf("%s: %w", detail, tc.err)
			state := f.startOIDC(t, p.ID)
			w := f.codeCallback(p.ID, state, f.cookie)
			assertOAuthError(t, w, tc.status, tc.code)
			testutil.Require(t, !strings.Contains(w.Body.String(), detail) && !strings.Contains(logs.String(), detail), "provider error exposed private details")
		})
	}
}

func TestAuthenticatePATProjectsScopeAndEnforcesRevocation(t *testing.T) {
	s := revocationTestServer(t, true)
	ctx := context.Background()
	user := testUser(t, s)
	for _, id := range []string{"device-a", "device-b"} {
		if _, err := s.db.CreateDeviceOwned(ctx, id, id, user.ID); err != nil {
			t.Fatal(err)
		}
	}
	token, raw, err := s.db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name: "scoped", OwnerUserID: user.ID, ExpectedUserEpoch: user.TokenEpoch, DeviceScope: device.SelectedDevicesScope("device-b", "device-a"), AllowedTools: []string{"read_file"}, TTL: time.Hour,
	})
	testutil.NoError(t, err)
	want := Identity{UserID: user.ID, ClientID: store.PATClientPrefix + token.ID, GrantID: token.GrantID, Version: token.Epoch, UserEpoch: token.UserEpoch,
		AuthType: "pat", TokenID: token.ID, DeviceScope: device.SelectedDevicesScope("device-a", "device-b"), AllowedTools: []string{"read_file"}}
	for _, authenticate := range []func(context.Context, string) (Identity, error){s.authenticatePAT, s.Authenticate, NewPATOnly(s.db).Authenticate} {
		got, err := authenticate(ctx, raw)
		testutil.Requiref(t, err == nil && reflect.DeepEqual(got, want), "PAT identity=%+v, want %+v (%v)", got, want, err)
	}
	for _, invalid := range []string{"", store.PATPrefix + "short", store.PATPrefix + strings.Repeat("A", 43)} {
		if _, err := s.authenticatePAT(ctx, invalid); err == nil {
			t.Fatal("invalid PAT accepted")
		}
	}
	other, otherRaw, err := s.db.CreateAccessToken(ctx, store.CreateAccessTokenInput{Name: "other", OwnerUserID: user.ID, ExpectedUserEpoch: user.TokenEpoch, DeviceScope: device.AllDevicesScope()})
	testutil.NoError(t, err)
	grant, err := s.db.RevokeAccessTokenOwned(ctx, token.ID, user.ID)
	testutil.Requiref(t, err == nil && grant == token.GrantID, "revoke PAT: grant=%q err=%v", grant, err)
	if _, err := s.Authenticate(ctx, raw); err == nil {
		t.Fatal("revoked PAT accepted")
	}
	if got, err := s.Authenticate(ctx, otherRaw); err != nil || got.TokenID != other.ID {
		t.Fatalf("independent PAT identity=%+v (%v)", got, err)
	}
	testutil.NoError(t, s.db.RevokeUserTokens(ctx, user.ID))
	if _, err := NewPATOnly(s.db).Authenticate(ctx, otherRaw); err == nil {
		t.Fatal("PAT accepted after user revocation")
	}
}

func TestAuthenticatePATFailsClosedWhenStoreUnavailable(t *testing.T) {
	s := revocationTestServer(t, true)
	user := testUser(t, s)
	_, raw, err := s.db.CreateAccessToken(context.Background(), store.CreateAccessTokenInput{Name: "cli", OwnerUserID: user.ID, ExpectedUserEpoch: user.TokenEpoch, DeviceScope: device.AllDevicesScope()})
	testutil.NoError(t, err)
	testutil.NoError(t, s.db.Close())
	if _, err := s.authenticatePAT(context.Background(), raw); err == nil {
		t.Fatal("PAT accepted while store unavailable")
	}
}
