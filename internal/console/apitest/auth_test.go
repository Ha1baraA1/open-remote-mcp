package apitest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/net/html"
)

type authBrowser struct {
	handler *console.Server
	cookies map[string]*http.Cookie
	ip      string
	header  string
}

func (b *authBrowser) request(method, path string, form url.Values, change ...func(*http.Request)) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, origin+path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if method != http.MethodGet && method != http.MethodHead {
		r.Header.Set("Origin", origin)
	}
	return b.serve(r, change...)
}

func (b *authBrowser) json(method, path string, body any, change ...func(*http.Request)) *httptest.ResponseRecorder {
	return b.serve(newJSONRequest(method, path, body), change...)
}

func (b *authBrowser) serve(r *http.Request, change ...func(*http.Request)) *httptest.ResponseRecorder {
	r.RemoteAddr = b.ip + ":12345"
	if b.header != "" {
		r.Header.Set("Remote-User", b.header)
	}
	for _, c := range b.cookies {
		r.AddCookie(c)
	}
	for _, fn := range change {
		fn(r)
	}
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, r)
	if b.cookies == nil {
		return w
	}
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return w
}
func authFixture(t *testing.T, mode string, options ...func(*console.Config)) (*store.Store, *authBrowser, *lockedLog) {
	t.Helper()
	db := storetest.Open(t)
	testutil.NoError(t, db.SetConsoleAuthMode(mode))
	logs := &lockedLog{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	manager, queue := consoleTestServices(t, db, log)
	cfg := console.Config{
		Origin: origin, Assets: fstest.MapFS{}, AuthMode: mode, SessionKey: bytes.Repeat([]byte{3}, 32),
		Events: eventstream.NewBroker(eventstream.Hooks{}), PasswordLimiter: testPasswordLimiter(),
	}
	for _, option := range options {
		option(&cfg)
	}
	t.Cleanup(cfg.Events.Close)
	h, err := console.New(cfg, db, asConsoleServices(manager, queue), log)
	testutil.NoError(t, err)
	return db, &authBrowser{handler: h, cookies: map[string]*http.Cookie{}, ip: "10.50.1.1"}, logs
}

func TestBuiltinReauthenticationAndPasswordSessionEpoch(t *testing.T) {
	now := time.Now().UTC().Add(30 * time.Second)
	db, b, _ := authFixture(t, "builtin", func(cfg *console.Config) { cfg.Now = func() time.Time { return now } })
	b.ip = "10.50.3.1"
	setupAdmin(t, b, "reauth-admin")
	before, err := db.UserByUsername(context.Background(), "reauth-admin")
	testutil.NoError(t, err)
	now = now.Add(11 * time.Minute)
	data := map[string]string{"currentPassword": "correct horse battery staple", "password": "a new long password"}
	if w := b.json(http.MethodPut, "/api/account/password", data); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "reauth_required") {
		t.Fatalf("stale session: %d %s", w.Code, w.Body.String())
	}
	now = time.Now().UTC().Add(30 * time.Second)
	if w := b.json(http.MethodPost, "/api/account/reauth/password", map[string]string{"password": "wrong password value"}); w.Code != http.StatusForbidden {
		t.Fatalf("incorrect password: %d", w.Code)
	}
	if w := b.json(http.MethodPost, "/api/account/reauth/password", map[string]string{"password": "correct horse battery staple"}); w.Code != http.StatusOK {
		t.Fatalf("reauth: %d %s", w.Code, w.Body.String())
	}
	if w := b.json(http.MethodPut, "/api/account/password", data); w.Code != http.StatusOK {
		t.Fatalf("change password: %d %s", w.Code, w.Body.String())
	}
	after, err := db.UserByID(context.Background(), before.ID)
	if err != nil || after.SessionEpoch != before.SessionEpoch+1 || after.TokenEpoch != before.TokenEpoch {
		t.Fatalf("epochs before=%+v after=%+v err=%v", before, after, err)
	}
	if w := b.request(http.MethodGet, "/api/session", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("old session remains active: %d", w.Code)
	}
}

func TestSessionStoreFailureDoesNotClearCookie(t *testing.T) {
	db, b, _ := authFixture(t, "builtin")
	b.ip = "10.50.4.1"
	setupAdmin(t, b, "storage-admin")
	testutil.NoError(t, db.Close())
	w := b.request(http.MethodGet, "/api/session", nil)
	if w.Code != http.StatusServiceUnavailable || len(w.Header().Values("Set-Cookie")) != 0 || !strings.Contains(w.Body.String(), "action_unconfirmed") {
		t.Fatalf("storage failure: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	if w.Header().Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
		t.Fatalf("security headers: %v", w.Header())
	}
}

func TestExpiredSetupCSRFIsRejected(t *testing.T) {
	now := time.Now().UTC()
	db, b, _ := authFixture(t, "builtin", func(cfg *console.Config) { cfg.Now = func() time.Time { return now } })
	b.ip = "10.50.5.1"
	csrf := authCSRF(t, b.request(http.MethodGet, "/auth/setup", nil))
	now = now.Add(11 * time.Minute)
	w := b.request(http.MethodPost, "/auth/setup", url.Values{"username": {"expired-admin"}, "password": {"a long test password"}, "csrf_token": {csrf}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("expired CSRF accepted: %d %s", w.Code, w.Body.String())
	}
	has, err := db.HasUsers(context.Background())
	testutil.Requiref(t, err == nil && !has, "expired setup changed database: users=%v err=%v", has, err)
}

func TestProxyCustomHeaderAndPeerTrust(t *testing.T) {
	db, b, _ := authFixture(t, "proxy_header", func(cfg *console.Config) {
		cfg.ProxyHeader = "X-Verified-User"
		cfg.TrustedProxyCIDRs = []string{"10.50.0.0/16"}
	})
	_, err := db.BootstrapAdmin(context.Background(), store.User{Username: "custom-admin", DisplayName: "Custom", ProxyUsername: "mapped", Role: "admin", Status: "active"})
	testutil.NoError(t, err)
	b.ip = "10.50.6.1"
	add := func(r *http.Request) { r.Header.Set("X-Verified-User", "MAPPED") }
	if w := b.request(http.MethodGet, "/api/session", nil, add); w.Code != http.StatusOK {
		t.Fatalf("trusted proxy: %d %s", w.Code, w.Body.String())
	}
	if w := b.request(http.MethodGet, "/api/session", nil, add, func(r *http.Request) { r.Header.Add("X-Verified-User", "other") }); w.Code != http.StatusForbidden {
		t.Fatalf("duplicate proxy headers: %d", w.Code)
	}
	b.ip = "10.51.6.1"
	if w := b.request(http.MethodGet, "/api/session", nil, add); w.Code != http.StatusForbidden {
		t.Fatalf("untrusted peer: %d", w.Code)
	}
}

var csrfPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func authCSRF(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	match := csrfPattern.FindStringSubmatch(w.Body.String())
	if len(match) != 2 {
		t.Fatalf("missing CSRF token: status=%d body=%s", w.Code, w.Body.String())
	}
	return match[1]
}
func setupAdmin(t *testing.T, b *authBrowser, username string) {
	t.Helper()
	csrf := authCSRF(t, b.request(http.MethodGet, "/auth/setup", nil))
	w := b.request(http.MethodPost, "/auth/setup", url.Values{"username": {username}, "display_name": {"Administrator"}, "password": {"correct horse battery staple"}, "csrf_token": {csrf}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/devices" {
		t.Fatalf("setup: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
}

func TestConsoleWritesAcceptBrowserSerializedOrigin(t *testing.T) {
	_, b, _ := authFixture(t, "builtin", func(cfg *console.Config) {
		cfg.Origin = "https://Console.Example.Test:443"
	})
	setupAdmin(t, b, "origin-admin")
	assertConsoleProblem(t, b.json(http.MethodPost, "/api/auth/logout", struct{}{}, func(r *http.Request) {
		r.Header.Set("Origin", origin+":444")
	}), http.StatusForbidden, "forbidden_origin")
	requireStatus(t, b.json(http.MethodPost, "/api/auth/logout", struct{}{}), http.StatusOK)
}

func TestBuiltinSetupLoginAndSessionSecurity(t *testing.T) {
	db, b, _ := authFixture(t, "builtin")
	if w := b.request(http.MethodGet, "/devices", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/auth/setup" {
		t.Fatalf("empty database: %d %v", w.Code, w.Header())
	}
	if w := b.request(http.MethodPost, "/auth/setup", url.Values{"username": {"setup-admin"}}, func(r *http.Request) { r.Header.Del("Origin") }); w.Code != http.StatusForbidden {
		t.Fatalf("missing origin: %d", w.Code)
	}
	setupAdmin(t, b, "setup-admin")
	u, err := db.UserByUsername(context.Background(), "SETUP-ADMIN")
	testutil.Requiref(t, err == nil && u.Role == "admin", "first admin: %+v %v", u, err)
	if w := b.request(http.MethodGet, "/auth/setup", nil); w.Code != http.StatusNotFound {
		t.Fatalf("setup reopened: %d", w.Code)
	}
	if w := b.request(http.MethodGet, "/auth/register", nil); w.Code != http.StatusNotFound {
		t.Fatalf("registration opened by default: %d", w.Code)
	}
	var session struct {
		UserID, Role, AuthMethod string
		CanLogout, HasPassword   bool
	}
	w := b.request(http.MethodGet, "/api/session", nil)
	if err := json.Unmarshal(w.Body.Bytes(), &session); err != nil || w.Code != http.StatusOK || session.UserID != u.ID || session.Role != "admin" || session.AuthMethod != "password" || !session.CanLogout || !session.HasPassword {
		t.Fatalf("session: %d %s %v", w.Code, w.Body.String(), err)
	}
	if w := b.json(http.MethodPost, "/api/auth/logout", struct{}{}, func(r *http.Request) { r.Header.Del("Origin") }); w.Code != http.StatusForbidden {
		t.Fatalf("logout origin: %d", w.Code)
	}
	if w := b.json(http.MethodPost, "/api/auth/logout", struct{}{}); w.Code != http.StatusOK {
		t.Fatalf("logout: %d", w.Code)
	}
	if w := b.request(http.MethodGet, "/api/session", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session: %d", w.Code)
	}
	csrf := authCSRF(t, b.request(http.MethodGet, "/auth/login?next=https://evil.test", nil))
	bad := url.Values{"username": {"setup-admin"}, "password": {"correct horse battery staple"}, "csrf_token": {"wrong"}}
	if w := b.request(http.MethodPost, "/auth/login/password", bad); w.Code != http.StatusForbidden {
		t.Fatalf("bad csrf: %d", w.Code)
	}
	form := url.Values{"username": {"setup-admin"}, "password": {"correct horse battery staple"}, "csrf_token": {csrf}, "next": {"//evil.test/path"}}
	w = b.request(http.MethodPost, "/auth/login/password", form)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/devices" {
		t.Fatalf("login redirect: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
}

func TestActivationResetAndEpochIsolation(t *testing.T) {
	db, b, logs := authFixture(t, "builtin")
	b.ip = "10.50.2.1"
	setupAdmin(t, b, "reset-admin")
	w := b.json(http.MethodPost, "/api/admin/users", map[string]string{"username": "reset-user", "displayName": "Reset User"})
	var created struct {
		User      struct{ UserID string }
		ResetLink string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || w.Code != http.StatusCreated || created.User.UserID == "" || created.ResetLink == "" {
		t.Fatalf("create: %d %s %v", w.Code, w.Body.String(), err)
	}
	before, err := db.UserByID(context.Background(), created.User.UserID)
	testutil.NoError(t, err)
	old, err := url.Parse(created.ResetLink)
	testutil.NoError(t, err)
	w = b.json(http.MethodPost, "/api/admin/users/"+created.User.UserID+"/reset-link", struct{}{})
	var reissued struct{ ResetLink string }
	if err := json.Unmarshal(w.Body.Bytes(), &reissued); err != nil || reissued.ResetLink == "" {
		t.Fatalf("reset issue: %d %s", w.Code, w.Body.String())
	}
	newLink, err := url.Parse(reissued.ResetLink)
	testutil.NoError(t, err)
	guest := &authBrowser{handler: b.handler, cookies: map[string]*http.Cookie{}, ip: "10.50.2.2"}
	if w := guest.request(http.MethodGet, old.RequestURI(), nil); w.Code != http.StatusBadRequest {
		t.Fatalf("superseded link accepted: %d", w.Code)
	}
	w = guest.request(http.MethodGet, newLink.RequestURI(), nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/auth/reset-password" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("reset first hop: %d %v", w.Code, w.Header())
	}
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "reset") && (!c.HttpOnly || !c.Secure || c.Path != "/auth/reset-password") {
			t.Fatalf("insecure reset cookie: %+v", c)
		}
	}
	csrf := authCSRF(t, guest.request(http.MethodGet, "/auth/reset-password", nil))
	w = guest.request(http.MethodPost, "/auth/reset-password", url.Values{"password": {"a long replacement password"}, "csrf_token": {csrf}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/auth/login" {
		t.Fatalf("reset submit: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	after, err := db.UserByID(context.Background(), created.User.UserID)
	if err != nil || after.SessionEpoch != before.SessionEpoch+1 || after.TokenEpoch != before.TokenEpoch {
		t.Fatalf("epochs before=%+v after=%+v err=%v", before, after, err)
	}
	if w := guest.request(http.MethodGet, newLink.RequestURI(), nil); w.Code != http.StatusBadRequest {
		t.Fatalf("reused reset accepted: %d", w.Code)
	}
	if strings.Contains(logs.String(), old.Query().Get("token")) || strings.Contains(logs.String(), newLink.Query().Get("token")) {
		t.Fatal("reset token leaked to audit log")
	}
}

func TestProxyMappingAdminAndExplicitConfirmation(t *testing.T) {
	db, b, logs := authFixture(t, "proxy_header")
	ctx := context.Background()
	admin, err := db.BootstrapAdmin(ctx, store.User{Username: "proxy-admin", DisplayName: "Proxy Admin", ProxyUsername: "admin", Role: "admin", Status: "active"})
	testutil.NoError(t, err)
	user, err := db.CreateUser(ctx, store.User{Username: "proxy-user", DisplayName: "Proxy User", ProxyUsername: "user", Role: "user", Status: "active"})
	testutil.NoError(t, err)
	b.ip = "127.0.0.1"
	for _, header := range []string{"", "missing"} {
		b.header = header
		if w := b.request(http.MethodGet, "/api/session", nil); w.Code != http.StatusForbidden {
			t.Fatalf("proxy header %q: %d", header, w.Code)
		}
	}
	b.header = "admin"
	b.ip = "10.20.30.40"
	if w := b.request(http.MethodGet, "/api/session", nil); w.Code != http.StatusForbidden {
		t.Fatalf("untrusted proxy: %d", w.Code)
	}
	b.ip = "127.0.0.1"
	b.header = "user"
	if w := b.request(http.MethodGet, "/api/admin/users", nil); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin: %d", w.Code)
	}
	b.header = "admin"
	if w := b.request(http.MethodGet, "/auth/login", nil); w.Code != http.StatusNotFound {
		t.Fatalf("proxy login: %d", w.Code)
	}
	path := "/api/admin/users/" + user.ID + "/status"
	if w := b.json(http.MethodPut, path, map[string]string{"status": "disabled"}); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "reauth_required") {
		t.Fatalf("proxy confirmation: %d %s", w.Code, w.Body.String())
	}
	if w := b.json(http.MethodPut, path, map[string]string{"status": "disabled"}, confirmReauth); w.Code != http.StatusOK {
		t.Fatalf("disable user: %d %s", w.Code, w.Body.String())
	}
	b.header = "user"
	if w := b.request(http.MethodGet, "/api/session", nil); w.Code != http.StatusForbidden {
		t.Fatalf("disabled user: %d", w.Code)
	}
	if !strings.Contains(logs.String(), `"user_id":"`+admin.ID+`"`) || !strings.Contains(logs.String(), `"owner_user_id":"`+user.ID+`"`) {
		t.Fatalf("missing audit identities: %s", logs.String())
	}
}

func TestBuiltinAuthTemplatesPasswordConfirmationEchoNextAndResetTarget(t *testing.T) {
	db, b, _ := authFixture(t, "builtin")
	b.ip = "10.50.9.1"

	checkPasswordForm := func(page string) map[string]string {
		t.Helper()
		if !strings.Contains(page, "Use 12–1024 UTF-8 bytes.") {
			t.Fatal("password forms must describe the server byte range")
		}
		doc, err := html.Parse(strings.NewReader(page))
		testutil.NoError(t, err)
		fields := make(map[string]map[string]string)
		for n := range doc.Descendants() {
			if n.Type != html.ElementNode || n.Data != "input" {
				continue
			}
			attrs := make(map[string]string, len(n.Attr))
			for _, attr := range n.Attr {
				attrs[attr.Key] = attr.Val
			}
			fields[attrs["name"]] = attrs
		}
		for _, name := range []string{"password", "confirm_password"} {
			field := fields[name]
			_, required := field["required"]
			_, minLength := field["minlength"]
			if field["type"] != "password" || field["autocomplete"] != "new-password" || !required || minLength {
				t.Fatalf("%s must be a required new password without a UTF-16 minimum", name)
			}
		}
		return fields["password"]
	}

	// /auth/setup requires password confirmation and echoes non-secret identity fields on validation failure.
	setupGet := b.request(http.MethodGet, "/auth/setup", nil)
	if setupGet.Code != http.StatusOK {
		t.Fatalf("setup GET: %d %s", setupGet.Code, setupGet.Body.String())
	}
	checkPasswordForm(setupGet.Body.String())

	csrf := authCSRF(t, setupGet)
	mismatchSetup := b.request(http.MethodPost, "/auth/setup", url.Values{
		"username":         {"first-admin"},
		"display_name":     {"First Admin"},
		"password":         {"correct horse battery staple"},
		"confirm_password": {"different horse battery staple"},
		"csrf_token":       {csrf},
	})
	if mismatchSetup.Code != http.StatusBadRequest {
		t.Fatalf("setup mismatch status=%d body=%s", mismatchSetup.Code, mismatchSetup.Body.String())
	}
	mismatchBody := mismatchSetup.Body.String()
	for _, needle := range []string{
		`Passwords do not match.`,
		`value="first-admin"`,
		`value="First Admin"`,
	} {
		if !strings.Contains(mismatchBody, needle) {
			t.Fatalf("setup mismatch response missing %q: %s", needle, mismatchBody)
		}
	}
	if strings.Contains(mismatchBody, "correct horse battery staple") {
		t.Fatalf("setup mismatch echoed password back into HTML: %s", mismatchBody)
	}

	// Short password failure also preserves username and display_name.
	csrf = authCSRF(t, mismatchSetup)
	shortSetup := b.request(http.MethodPost, "/auth/setup", url.Values{
		"username":         {"first-admin"},
		"display_name":     {"First Admin"},
		"password":         {"short"},
		"confirm_password": {"short"},
		"csrf_token":       {csrf},
	})
	if shortSetup.Code != http.StatusBadRequest || !strings.Contains(shortSetup.Body.String(), `value="first-admin"`) || !strings.Contains(shortSetup.Body.String(), `value="First Admin"`) {
		t.Fatalf("setup short password lost form echo: %d %s", shortSetup.Code, shortSetup.Body.String())
	}

	// Complete setup with matching confirm_password.
	csrf = authCSRF(t, shortSetup)
	okSetup := b.request(http.MethodPost, "/auth/setup", url.Values{
		"username":         {"first-admin"},
		"display_name":     {"First Admin"},
		"password":         {"correct horse battery staple"},
		"confirm_password": {"correct horse battery staple"},
		"csrf_token":       {csrf},
	})
	if okSetup.Code != http.StatusSeeOther || okSetup.Header().Get("Location") != "/devices" {
		t.Fatalf("setup complete: %d %v %s", okSetup.Code, okSetup.Header(), okSetup.Body.String())
	}

	// Enable self-registration and create a user for reset testing.
	requireStatus(t, b.json(http.MethodPatch, "/api/admin/settings", map[string]bool{"allowSelfRegistration": true}), http.StatusOK)
	createdResp := b.json(http.MethodPost, "/api/admin/users", map[string]string{"username": "ops-target", "displayName": "Ops Target"})
	var created struct {
		ResetLink string
	}
	testutil.NoError(t, json.Unmarshal(createdResp.Body.Bytes(), &created))
	resetURL, err := url.Parse(created.ResetLink)
	testutil.NoError(t, err)

	// /auth/login forwards a validated internal ?next= target to /auth/register and echoes username on authentication failure.
	guest := &authBrowser{handler: b.handler, cookies: map[string]*http.Cookie{}, ip: "10.50.9.2"}
	const targetNext = "/grants?grant=test-1"
	escapedNext := url.QueryEscape(targetNext)
	loginGet := guest.request(http.MethodGet, "/auth/login?next="+escapedNext, nil)
	if loginGet.Code != http.StatusOK {
		t.Fatalf("login GET: %d %s", loginGet.Code, loginGet.Body.String())
	}
	loginBody := loginGet.Body.String()
	if !strings.Contains(loginBody, `autocomplete="current-password"`) || strings.Contains(loginBody, `name="confirm_password"`) {
		t.Fatalf("login page should use current-password without confirm_password: %s", loginBody)
	}
	if !strings.Contains(loginBody, `href="/auth/register?next=`+escapedNext+`"`) {
		t.Fatalf("login page did not propagate validated next parameter to register link: %s", loginBody)
	}

	loginCSRF := authCSRF(t, loginGet)
	badLogin := guest.request(http.MethodPost, "/auth/login/password", url.Values{
		"username":   {"first-admin"},
		"password":   {"wrong-password-attempt"},
		"next":       {targetNext},
		"csrf_token": {loginCSRF},
	})
	if badLogin.Code != http.StatusUnauthorized ||
		!strings.Contains(badLogin.Body.String(), `value="first-admin"`) ||
		!strings.Contains(badLogin.Body.String(), `href="/auth/register?next=`+escapedNext+`"`) {
		t.Fatalf("failed login lost username echo or register next link: %d %s", badLogin.Code, badLogin.Body.String())
	}

	// /auth/register sanitizes external ?next= URLs, validates password confirmation, and redirects to the validated target after creation.
	evilReg := guest.request(http.MethodGet, "/auth/register?next=https://evil.example/steal", nil)
	if evilReg.Code != http.StatusOK || strings.Contains(evilReg.Body.String(), "evil.example") || !strings.Contains(evilReg.Body.String(), `href="/auth/login"`) {
		t.Fatalf("register page failed to sanitize external next URL: %d %s", evilReg.Code, evilReg.Body.String())
	}

	regGet := guest.request(http.MethodGet, "/auth/register?next="+escapedNext, nil)
	regBody := regGet.Body.String()
	checkPasswordForm(regBody)
	for _, needle := range []string{
		`name="next" value="/grants?grant=test-1"`,
		`href="/auth/login?next=` + escapedNext + `"`,
		`Already have an account? Back to sign in`,
	} {
		if !strings.Contains(regBody, needle) {
			t.Fatalf("register page missing %q: %s", needle, regBody)
		}
	}
	regCSRF := authCSRF(t, regGet)
	regMismatch := guest.request(http.MethodPost, "/auth/register", url.Values{
		"username":         {"new-member"},
		"display_name":     {"New Member"},
		"password":         {"member-valid-password-12"},
		"confirm_password": {"member-other-password-12"},
		"next":             {targetNext},
		"csrf_token":       {regCSRF},
	})
	if regMismatch.Code != http.StatusBadRequest ||
		!strings.Contains(regMismatch.Body.String(), `value="new-member"`) ||
		!strings.Contains(regMismatch.Body.String(), `value="New Member"`) ||
		!strings.Contains(regMismatch.Body.String(), `href="/auth/login?next=`+escapedNext+`"`) {
		t.Fatalf("register mismatch lost form echo or next parameter: %d %s", regMismatch.Code, regMismatch.Body.String())
	}
	regCSRF = authCSRF(t, regMismatch)
	regOK := guest.request(http.MethodPost, "/auth/register", url.Values{
		"username":         {"new-member"},
		"display_name":     {"New Member"},
		"password":         {"member-valid-password-12"},
		"confirm_password": {"member-valid-password-12"},
		"next":             {targetNext},
		"csrf_token":       {regCSRF},
	})
	if regOK.Code != http.StatusSeeOther || regOK.Header().Get("Location") != targetNext {
		t.Fatalf("register redirect: status=%d location=%q body=%s", regOK.Code, regOK.Header().Get("Location"), regOK.Body.String())
	}
	if _, err := db.UserByUsername(context.Background(), "new-member"); err != nil {
		t.Fatalf("registered user missing: %v", err)
	}

	// /auth/reset-password shows the target account identity and preserves the single-use reset token across validation failures.
	resetBrowser := &authBrowser{handler: b.handler, cookies: map[string]*http.Cookie{}, ip: "10.50.9.3"}
	hop := resetBrowser.request(http.MethodGet, resetURL.RequestURI(), nil)
	if hop.Code != http.StatusSeeOther || hop.Header().Get("Location") != "/auth/reset-password" {
		t.Fatalf("reset hop: %d %v", hop.Code, hop.Header())
	}
	resetGet := resetBrowser.request(http.MethodGet, "/auth/reset-password", nil)
	if resetGet.Code != http.StatusOK {
		t.Fatalf("reset page GET: %d %s", resetGet.Code, resetGet.Body.String())
	}
	resetHTML := resetGet.Body.String()
	password := checkPasswordForm(resetHTML)
	if _, focused := password["autofocus"]; !focused || password["aria-describedby"] != "password-hint" {
		t.Fatal("reset page should focus the password field and associate it with the password hint")
	}
	for _, needle := range []string{
		`<code>ops-target</code>`,
		`Target account:`,
	} {
		if !strings.Contains(resetHTML, needle) {
			t.Fatalf("reset page missing %q: %s", needle, resetHTML)
		}
	}
	resetCSRF := authCSRF(t, resetGet)
	resetMismatch := resetBrowser.request(http.MethodPost, "/auth/reset-password", url.Values{
		"password":         {"ops-target-new-password"},
		"confirm_password": {"ops-target-typo-password"},
		"csrf_token":       {resetCSRF},
	})
	if resetMismatch.Code != http.StatusBadRequest ||
		!strings.Contains(resetMismatch.Body.String(), `Passwords do not match.`) ||
		!strings.Contains(resetMismatch.Body.String(), `<code>ops-target</code>`) {
		t.Fatalf("reset mismatch did not render target username or mismatch error: %d %s", resetMismatch.Code, resetMismatch.Body.String())
	}
	// Token was not consumed by validation failure; valid retry succeeds once.
	resetCSRF = authCSRF(t, resetMismatch)
	resetOK := resetBrowser.request(http.MethodPost, "/auth/reset-password", url.Values{
		"password":         {"ops-target-new-password"},
		"confirm_password": {"ops-target-new-password"},
		"csrf_token":       {resetCSRF},
	})
	if resetOK.Code != http.StatusSeeOther || resetOK.Header().Get("Location") != "/auth/login" {
		t.Fatalf("reset submit after mismatch: %d %v %s", resetOK.Code, resetOK.Header(), resetOK.Body.String())
	}
}
