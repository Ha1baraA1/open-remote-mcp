package console

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/i18n"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const (
	sessionMACDomain  = "ha1bara-remote-mcp console session v1\x00"
	csrfBindMACDomain = "ha1bara-remote-mcp console csrf v1\x00"
	csrfBindTTL       = 10 * time.Minute
	passwordResetTTL  = 30 * time.Minute
	reauthTTL         = store.ConsoleReauthTTL
	dummyPasswordHash = "$pbkdf2-sha256$i=600000$Y29uc29sZS1kdW1teS1zYWx0LTMyLWJ5dGVzLi4uLi4=$MTd6Z7FO4R2D4xAADjs9QANA7Rq7tmEqPIq4dAeFe1I="
)

//go:embed templates/*.html
var consoleTemplatesFS embed.FS
var loginPage = template.Must(template.ParseFS(consoleTemplatesFS, "templates/login.html"))
var dummyHash = func() *config.PasswordHash {
	h, err := config.ParsePasswordHash(dummyPasswordHash)
	if err != nil {
		panic(err)
	}
	return h
}()

type authProvider struct{ ID, DisplayName, StartURL string }
type authFormValues struct {
	Username, DisplayName, TargetUsername string
}
type loginPageData struct {
	Lang, Title, Heading, Subtitle, UsernameLabel, DisplayNameLabel, PasswordLabel, SubmitLabel string
	ConfirmPasswordLabel, PasswordHint, PasswordAutocomplete                                    string
	UsernameValue, DisplayNameValue, TargetLabel, TargetUsername                                string
	Error, CSRF, Next, Action, RegisterLabel, RegisterURL                                       string
	BackToLoginLabel, BackToLoginURL, OtherMethodsLabel                                         string
	ShowUsername, ShowDisplayName, ShowConfirmPassword, ShowRegister, ShowBackToLogin           bool
	Providers                                                                                   []authProvider
}
type csrfBindPayload struct {
	Token string `json:"token"`
	Exp   int64  `json:"exp"`
}

func (s *Server) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now().UTC()
	}
	return time.Now().UTC()
}
func (s *Server) secureCookie() bool { return strings.HasPrefix(s.cfg.Origin, "https://") }
func (s *Server) cookieName(name string) string {
	if s.secureCookie() {
		return "__Host-rmcp_console_" + name
	}
	return "rmcp_console_" + name
}
func (s *Server) sessionCookieName() string { return s.cookieName("session") }
func (s *Server) csrfCookieName() string    { return s.cookieName("csrf") }
func (s *Server) resetCookieName() string {
	if s.secureCookie() {
		return "__Secure-rmcp_console_reset"
	}
	return "rmcp_console_reset"
}
func (s *Server) setResetCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: s.resetCookieName(), Value: token, Path: "/auth/reset-password", MaxAge: maxAge, HttpOnly: true, Secure: s.secureCookie(), SameSite: http.SameSiteLaxMode})
}
func randomBytes32() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func randomToken() string { return base64.RawURLEncoding.EncodeToString(randomBytes32()) }

func hashSessionID(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func signToken(key []byte, domain string, payload []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(domain))
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func verifySignedToken(key []byte, domain, raw string, expectedLen int) ([]byte, bool) {
	a, b, ok := strings.Cut(raw, ".")
	if !ok || a == "" || b == "" || strings.Contains(b, ".") {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil || len(payload) == 0 || base64.RawURLEncoding.EncodeToString(payload) != a || expectedLen > 0 && len(payload) != expectedLen {
		return nil, false
	}
	got, err := base64.RawURLEncoding.DecodeString(b)
	if err != nil || len(got) != sha256.Size || base64.RawURLEncoding.EncodeToString(got) != b {
		return nil, false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(domain))
	mac.Write(payload)
	return payload, subtle.ConstantTimeCompare(got, mac.Sum(nil)) == 1
}
func (s *Server) setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(ttl.Seconds()), HttpOnly: true, Secure: s.secureCookie(), SameSite: http.SameSiteLaxMode})
}
func (s *Server) setSessionCookie(w http.ResponseWriter, raw []byte) {
	s.setCookie(w, s.sessionCookieName(), signToken(s.sessionKey, sessionMACDomain, raw), s.sessionTTL)
}
func (s *Server) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secureCookie(), SameSite: http.SameSiteLaxMode})
}
func (s *Server) sessionHashFromRequest(r *http.Request) (string, bool) {
	c, err := r.Cookie(s.sessionCookieName())
	if err != nil {
		return "", false
	}
	raw, ok := verifySignedToken(s.sessionKey, sessionMACDomain, c.Value, 32)
	if !ok {
		return "", false
	}
	return hashSessionID(raw), true
}
func requestInfoForUser(u store.User) requestInfo {
	return requestInfo{user: u.DisplayName, userID: u.ID, username: u.Username, role: u.Role, status: u.Status, hasPassword: u.PasswordHash != "", userTokenEpoch: u.TokenEpoch, userSessionEpoch: u.SessionEpoch}
}

const passiveHeader = "X-Console-Passive"

func passiveSessionRead(r *http.Request) bool {
	passive := r.Header.Get(passiveHeader) == "1"
	if r.Method == http.MethodPost && r.URL.Path == "/api/updates/compatible-versions" {
		return passive
	}
	if r.Method != http.MethodGet || !isAPI(r) {
		return false
	}
	switch r.URL.Path {
	case eventStreamPath, sessionProbePath:
		return true
	}
	return passive
}

func (s *Server) authenticateSession(r *http.Request) (requestInfo, error) {
	hash, ok := s.sessionHashFromRequest(r)
	if !ok {
		return requestInfo{}, store.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	verify := s.db.VerifyConsoleSession
	if passiveSessionRead(r) {
		verify = s.db.ReadConsoleSession
	}
	verified, err := verify(ctx, hash, s.sessionIdle)
	if err != nil {
		return requestInfo{}, err
	}
	info := requestInfoForUser(verified.User)
	info.hasPassword = verified.HasPassword
	sess := verified.Session
	info.sessionHash, info.authMethod, info.reauthenticatedAt = hash, sess.AuthMethod, sess.ReauthenticatedAt
	return info, nil
}
func writeSessionUnavailable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if isAPI(r) {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	http.Error(w, "session store unavailable", http.StatusServiceUnavailable)
}
func safeNextPath(raw string) string {
	if raw == "" || len(raw) > 1024 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") || strings.ContainsAny(raw, "\\\r\n") || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "/devices"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" || u.Path == "" || u.Path == "/" || u.Path == "/auth" || strings.HasPrefix(u.Path, "/auth/") {
		return "/devices"
	}
	return u.RequestURI()
}
func (s *Server) loginRedirectURL(r *http.Request) string {
	next := safeNextPath(r.URL.RequestURI())
	if next == "/devices" {
		return "/auth/login"
	}
	return "/auth/login?next=" + url.QueryEscape(next)
}
func (s *Server) issueCSRF(w http.ResponseWriter) (string, error) {
	token := randomToken()
	payload, err := json.Marshal(csrfBindPayload{Token: token, Exp: s.now().Add(csrfBindTTL).Unix()})
	if err != nil {
		return "", err
	}
	s.setCookie(w, s.csrfCookieName(), signToken(s.sessionKey, csrfBindMACDomain, payload), csrfBindTTL)
	return token, nil
}
func (s *Server) validCSRF(r *http.Request, token string) bool {
	c, err := r.Cookie(s.csrfCookieName())
	if err != nil {
		return false
	}
	raw, ok := verifySignedToken(s.sessionKey, csrfBindMACDomain, c.Value, 0)
	var p csrfBindPayload
	return ok && json.Unmarshal(raw, &p) == nil && p.Token != "" && s.now().Unix() < p.Exp && subtle.ConstantTimeCompare([]byte(p.Token), []byte(token)) == 1
}
func (s *Server) authForm(w http.ResponseWriter, r *http.Request, allowed ...string) (url.Values, bool) {
	if !s.checkOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return nil, false
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		http.Error(w, "expected a form", http.StatusUnsupportedMediaType)
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if r.URL.RawQuery != "" || r.ParseForm() != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return nil, false
	}
	for key, values := range r.PostForm {
		if (key != "csrf_token" && !slices.Contains(allowed, key)) || len(values) != 1 {
			http.Error(w, "invalid form fields", http.StatusBadRequest)
			return nil, false
		}
	}
	if !s.validCSRF(r, r.PostForm.Get("csrf_token")) {
		http.Error(w, "invalid login session", http.StatusForbidden)
		return nil, false
	}
	return r.PostForm, true
}
func (s *Server) handleAuthRoute(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/auth/oidc/") {
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/auth/oidc/"), "/")
		if len(parts) != 2 || parts[0] == "" {
			http.NotFound(w, r)
			return
		}
		switch parts[1] {
		case "start":
			if s.authMode == "builtin" {
				s.startOIDCLogin(w, r, parts[0])
				return
			}
		case "callback":
			s.completeOIDC(w, r, parts[0])
			return
		}
		http.NotFound(w, r)
		return
	}
	if s.authMode != "builtin" {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case "/auth/setup", "/auth/register":
		setup := r.URL.Path == "/auth/setup"
		enabled := !s.hasUsers.Load()
		if !setup {
			var err error
			enabled, err = s.db.SelfRegistrationEnabled(r.Context())
			if err != nil {
				writeSessionUnavailable(w, r)
				return
			}
		}
		if !enabled {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next := ""
			if !setup {
				next = safeNextPath(r.URL.Query().Get("next"))
			}
			s.renderAuthPage(w, r, strings.TrimPrefix(r.URL.Path, "/auth/"), http.StatusOK, next, "", authFormValues{})
			return
		}
		if r.Method == http.MethodPost {
			s.createLocalAccount(w, r, setup)
			return
		}
	case "/auth/login":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.loginPage(w, r)
			return
		}
	case "/auth/login/password":
		if r.Method == http.MethodPost {
			s.passwordLogin(w, r)
			return
		}
	case "/auth/reset-password":
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.resetPage(w, r)
			return
		}
		if r.Method == http.MethodPost {
			s.resetPassword(w, r)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}
func authNextURL(path, next string) string {
	resolved := safeNextPath(next)
	if resolved == "/devices" {
		return path
	}
	return path + "?next=" + url.QueryEscape(resolved)
}
func clampFormEcho(raw string, max int) string {
	if len(raw) > max {
		return raw[:max]
	}
	return raw
}
func (s *Server) renderAuthPage(w http.ResponseWriter, r *http.Request, kind string, status int, next, errorKey string, values authFormValues) {
	csrf, err := s.issueCSRF(w)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	loc := i18n.FromRequestOr(r, i18n.En)
	prefix := "console." + kind + "."
	safeNext := safeNextPath(next)
	setPassword := kind == "setup" || kind == "register" || kind == "reset"
	autocomplete := "current-password"
	if setPassword {
		autocomplete = "new-password"
	}
	data := loginPageData{
		Lang:                 string(loc),
		Title:                i18n.T(loc, prefix+"title"),
		Heading:              i18n.T(loc, prefix+"heading"),
		Subtitle:             i18n.T(loc, prefix+"subtitle"),
		UsernameLabel:        i18n.T(loc, "console.login.username_label"),
		DisplayNameLabel:     i18n.T(loc, "console.display_name"),
		PasswordLabel:        i18n.T(loc, "console.login.password_label"),
		ConfirmPasswordLabel: i18n.T(loc, "console.login.confirm_password_label"),
		PasswordHint:         i18n.T(loc, "console.login.password_hint"),
		PasswordAutocomplete: autocomplete,
		UsernameValue:        clampFormEcho(values.Username, 128),
		DisplayNameValue:     clampFormEcho(values.DisplayName, 128),
		TargetLabel:          i18n.T(loc, "console.reset.target_label"),
		TargetUsername:       values.TargetUsername,
		SubmitLabel:          i18n.T(loc, prefix+"submit"),
		CSRF:                 csrf,
		Next:                 safeNext,
		Action:               "/auth/" + kind,
		ShowUsername:         kind != "reset",
		ShowDisplayName:      kind == "setup" || kind == "register",
		ShowConfirmPassword:  setPassword,
		RegisterLabel:        i18n.T(loc, "console.register.link"),
		RegisterURL:          authNextURL("/auth/register", safeNext),
		BackToLoginLabel:     i18n.T(loc, "console.register.back_to_login"),
		BackToLoginURL:       authNextURL("/auth/login", safeNext),
		ShowBackToLogin:      kind == "register",
		OtherMethodsLabel:    i18n.T(loc, "console.login.other_methods"),
	}
	if kind == "login" {
		data.Action = "/auth/login/password"
		data.ShowRegister, _ = s.db.SelfRegistrationEnabled(r.Context())
		if s.oidc != nil {
			providers, e := s.oidc.ListForConsole(r.Context())
			if e == nil {
				for _, p := range providers {
					startPath := "/auth/oidc/" + url.PathEscape(p.ID) + "/start"
					data.Providers = append(data.Providers, authProvider{p.ID, p.DisplayName, authNextURL(startPath, safeNext)})
				}
			}
		}
	}
	if kind == "reset" {
		data.Action = "/auth/reset-password"
	}
	if errorKey != "" {
		data.Error = i18n.T(loc, errorKey)
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	// The form submits an exact Origin. Reset forms render after the token is removed from the URL.
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_ = loginPage.Execute(w, data)
	}
}
func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := safeNextPath(r.URL.Query().Get("next"))
	if _, err := s.authenticateSession(r); err == nil {
		http.Redirect(w, r, next, http.StatusFound)
		return
	} else if !errors.Is(err, store.ErrInvalid) {
		writeSessionUnavailable(w, r)
		return
	}
	s.renderAuthPage(w, r, "login", http.StatusOK, next, "", authFormValues{})
}
func (s *Server) passwordAllowed(r *http.Request, identity string) authlimit.Decision {
	return s.passwordLimit.Allow(s.now, s.clientIP(r), identity)
}

func (s *Server) allowPasswordForm(w http.ResponseWriter, r *http.Request, identity, kind, next string, values authFormValues) bool {
	decision := s.passwordAllowed(r, identity)
	if decision.Allowed {
		return true
	}
	s.audit(r, "password."+kind, "rate_limited")
	w.Header().Set("Retry-After", strconv.Itoa(int(decision.RetryAfter/time.Second)))
	s.renderAuthPage(w, r, kind, http.StatusTooManyRequests, next, "console.login.rate_limited", values)
	return false
}

// Missing and malformed hashes still perform the password derivation.
func verifyPassword(ctx context.Context, encoded, password string) (bool, error) {
	hash, parseErr := config.ParsePasswordHash(encoded)
	if parseErr != nil {
		hash = dummyHash
	}
	valid, err := hash.VerifyContext(ctx, password)
	return parseErr == nil && valid, err
}

func (s *Server) passwordLogin(w http.ResponseWriter, r *http.Request) {
	form, ok := s.authForm(w, r, "username", "password", "next")
	if !ok {
		return
	}
	next := safeNextPath(form.Get("next"))
	username := form.Get("username")
	echo := authFormValues{Username: username}
	normalized, _ := config.NormalizeUsername(username)
	if !s.allowPasswordForm(w, r, normalized, "login", next, echo) {
		return
	}
	u, err := s.db.UserByUsername(r.Context(), username)
	if err != nil && !errors.Is(err, store.ErrInvalid) {
		writeSessionUnavailable(w, r)
		return
	}
	valid, e := verifyPassword(r.Context(), u.PasswordHash, form.Get("password"))
	if e != nil {
		writeSessionUnavailable(w, r)
		return
	}
	if err != nil || !valid || u.Status != "active" {
		s.audit(r, "login", "denied")
		s.renderAuthPage(w, r, "login", http.StatusUnauthorized, next, "console.login.invalid_credentials", echo)
		return
	}
	s.finishPasswordLogin(w, r, u, "login", next)
}

func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, userID, method string, epoch int64) error {
	raw := randomBytes32()
	if err := s.db.CreateConsoleSessionForEpoch(r.Context(), hashSessionID(raw), userID, method, epoch, s.sessionTTL); err != nil {
		return err
	}
	s.setSessionCookie(w, raw)
	return nil
}

func (s *Server) finishPasswordLogin(w http.ResponseWriter, r *http.Request, u store.User, action, next string) {
	if err := s.issueSession(w, r, u.ID, "password", u.SessionEpoch); err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	s.clearCookie(w, s.csrfCookieName())
	s.audit(r.WithContext(context.WithValue(r.Context(), requestKey{}, requestInfoForUser(u))), action, "ok")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func passwordConfirmationMatches(form url.Values) bool {
	if !form.Has("confirm_password") {
		return true
	}
	pw, confirm := form.Get("password"), form.Get("confirm_password")
	return len(pw) == len(confirm) && subtle.ConstantTimeCompare([]byte(pw), []byte(confirm)) == 1
}

func (s *Server) createLocalAccount(w http.ResponseWriter, r *http.Request, setup bool) {
	allowed := []string{"username", "display_name", "password", "confirm_password"}
	if !setup {
		allowed = append(allowed, "next")
	}
	form, ok := s.authForm(w, r, allowed...)
	if !ok {
		return
	}
	kind := "register"
	next := safeNextPath(form.Get("next"))
	if setup {
		kind = "setup"
		next = "/devices"
	}
	username := form.Get("username")
	rawDisplay := form.Get("display_name")
	echo := authFormValues{Username: username, DisplayName: rawDisplay}
	normalized, usernameErr := config.NormalizeUsername(username)
	if !s.allowPasswordForm(w, r, normalized, kind, next, echo) {
		return
	}
	if !passwordConfirmationMatches(form) {
		s.renderAuthPage(w, r, kind, http.StatusBadRequest, next, "console.login.password_mismatch", echo)
		return
	}
	display := cmp.Or(strings.TrimSpace(rawDisplay), username)
	if usernameErr != nil || config.ValidatePassword(form.Get("password")) != nil || !validIdentityName(display) {
		s.renderAuthPage(w, r, kind, http.StatusBadRequest, next, "console.account.invalid", echo)
		return
	}
	hash, err := config.HashPasswordContext(r.Context(), form.Get("password"))
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	u := store.User{Username: username, DisplayName: display, PasswordHash: hash, Role: "user", Status: "active"}
	if setup {
		u.Role = "admin"
		u, err = s.db.BootstrapAdmin(r.Context(), u)
	} else {
		u, err = s.db.RegisterUser(r.Context(), u)
	}
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			s.renderAuthPage(w, r, kind, http.StatusBadRequest, next, "console.account.invalid", echo)
		} else {
			writeSessionUnavailable(w, r)
		}
		return
	}
	s.hasUsers.Store(true)
	s.finishPasswordLogin(w, r, u, kind, next)
}

func writeResetError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrInvalid) {
		http.Error(w, "invalid reset link", http.StatusBadRequest)
	} else {
		writeSessionUnavailable(w, r)
	}
}

func (s *Server) resetPage(w http.ResponseWriter, r *http.Request) {
	q, ok := queryValues(r, "token")
	token := q.Get("token")
	if !ok || len(token) > 128 {
		http.Error(w, "invalid reset link", http.StatusBadRequest)
		return
	}
	if token == "" {
		c, err := r.Cookie(s.resetCookieName())
		if err != nil {
			http.Error(w, "invalid reset link", http.StatusBadRequest)
			return
		}
		token = c.Value
	}
	validated, err := s.db.ValidatePasswordResetToken(r.Context(), hashSessionID([]byte(token)))
	if err != nil {
		if !q.Has("token") && errors.Is(err, store.ErrInvalid) {
			s.setResetCookie(w, "", -1)
		}
		writeResetError(w, r, err)
		return
	}
	if q.Has("token") {
		s.setResetCookie(w, token, int(passwordResetTTL.Seconds()))
		http.Redirect(w, r, "/auth/reset-password", http.StatusSeeOther)
		return
	}
	s.renderAuthPage(w, r, "reset", http.StatusOK, "", "", authFormValues{TargetUsername: validated.Username})
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request) {
	form, ok := s.authForm(w, r, "password", "confirm_password")
	if !ok {
		return
	}
	c, err := r.Cookie(s.resetCookieName())
	if err != nil {
		http.Error(w, "invalid reset link", http.StatusBadRequest)
		return
	}
	tokenHash := hashSessionID([]byte(c.Value))
	token, err := s.db.ValidatePasswordResetToken(r.Context(), tokenHash)
	if err != nil {
		writeResetError(w, r, err)
		return
	}
	echo := authFormValues{TargetUsername: token.Username}
	if !s.allowPasswordForm(w, r, passwordLimitIdentity(token.Username, token.UserID), "reset", "", echo) {
		return
	}
	if !passwordConfirmationMatches(form) {
		s.renderAuthPage(w, r, "reset", http.StatusBadRequest, "", "console.login.password_mismatch", echo)
		return
	}
	if config.ValidatePassword(form.Get("password")) != nil {
		s.renderAuthPage(w, r, "reset", http.StatusBadRequest, "", "console.account.invalid", echo)
		return
	}
	hash, err := config.HashPasswordContext(r.Context(), form.Get("password"))
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	epoch, err := s.db.ConsumePasswordResetTokenWithEpoch(r.Context(), tokenHash, hash)
	if err != nil {
		writeResetError(w, r, err)
		return
	}
	s.setResetCookie(w, "", -1)
	s.clearCookie(w, s.csrfCookieName())
	s.events.RevokeSessionsBefore(token.UserID, epoch)
	s.audit(r, "password.reset", "ok", "owner_user_id", token.UserID)
	http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
}
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.authMode != "builtin" {
		writeError(w, r, http.StatusNotFound, codeNotFound)
		return
	}
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	if err := s.db.RevokeConsoleSession(r.Context(), info.sessionHash); err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	s.events.SessionRevoked(info.userID, info.sessionHash)
	s.audit(r, "session.logout", "ok", "owner_user_id", info.userID)
	s.clearCookie(w, s.sessionCookieName())
	writeJSON(w, http.StatusOK, ActionResult{OK: true})
}
func (s *Server) clientIP(r *http.Request) string {
	return s.proxies.ClientIP(r)
}
func wantsJSON(r *http.Request) bool {
	return r.Header.Get("Accept") == "application/json"
}
func singleQueryValues(values url.Values) bool {
	for _, v := range values {
		if len(v) != 1 {
			return false
		}
	}
	return true
}
