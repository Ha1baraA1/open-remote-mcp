package console

import (
	"cmp"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

func validIdentityName(name string) bool {
	return name != "" && len(name) <= 256 && utf8.ValidString(name) && strings.TrimSpace(name) == name && strings.IndexFunc(name, unicode.IsControl) < 0
}

type accountProvider struct {
	ID                string `json:"id"`
	DisplayName       string `json:"displayName"`
	Enabled           bool   `json:"enabled"`
	EnabledForConsole bool   `json:"enabledForConsole"`
	EnabledForOAuth   bool   `json:"enabledForOAuth"`
	Linked            bool   `json:"linked"`
}
type accountIdentity struct {
	ProviderID  string     `json:"providerId"`
	Issuer      string     `json:"issuer"`
	Subject     string     `json:"subject"`
	Email       string     `json:"email"`
	DisplayName string     `json:"displayName"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastLoginAt *time.Time `json:"lastLoginAt"`
}

func (s *Server) currentSudoUntil(info requestInfo) *time.Time {
	if info.reauthenticatedAt.IsZero() {
		return nil
	}
	now := s.now()
	until := info.reauthenticatedAt.Add(reauthTTL)
	if info.reauthenticatedAt.After(now) || !until.After(now) {
		return nil
	}
	return &until
}

func (s *Server) accountData(w http.ResponseWriter, r *http.Request) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	identities, err := s.db.ListOIDCIdentities(r.Context(), info.userID)
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	rows := make([]accountIdentity, 0, len(identities))
	boundIssuers := make(map[string][]string, len(identities))
	for _, i := range identities {
		rows = append(rows, accountIdentity{i.ProviderID, i.Issuer, i.Subject, i.Email, i.DisplayName, i.CreatedAt, i.LastLoginAt})
		boundIssuers[i.ProviderID] = append(boundIssuers[i.ProviderID], i.Issuer)
	}
	providers := make([]accountProvider, 0)
	if s.oidc != nil {
		list, e := s.oidc.ListProviders(r.Context())
		if e != nil {
			writeSessionUnavailable(w, r)
			return
		}
		for _, p := range list {
			issuers := boundIssuers[p.ID]
			if len(issuers) == 0 && !p.AllowsPurpose("bind", s.cfg.OAuthEnabled) {
				continue
			}
			providers = append(providers, accountProvider{
				ID: p.ID, DisplayName: p.DisplayName, Enabled: p.Enabled, EnabledForConsole: p.EnabledForConsole,
				EnabledForOAuth: p.EnabledForOAuth, Linked: slices.Contains(issuers, p.Issuer),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"userId": info.userID, "username": info.username, "displayName": info.user, "role": info.role, "status": info.status,
		"hasPassword": info.hasPassword, "oauthEnabled": s.cfg.OAuthEnabled, "sudoUntil": s.currentSudoUntil(info), "identities": rows, "providers": providers,
	})
}
func (s *Server) updateProfile(w http.ResponseWriter, r *http.Request) {
	display, ok := readField[string](w, r, "displayName")
	if !ok {
		return
	}
	name := strings.TrimSpace(display)
	if !validIdentityName(name) {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	actor := s.actor(r)
	if err := s.db.SetUserDisplayNameForActor(r.Context(), name, actor); err != nil {
		s.writeAccountError(w, r, "account.profile", err)
		return
	}
	s.audit(r, "account.profile", "ok", "owner_user_id", actor.UserID)
	writeJSON(w, http.StatusOK, map[string]string{"displayName": name})
}

func passwordLimitIdentity(username, userID string) string {
	if username != "" {
		return username
	}
	// Hash the case-sensitive ID before the limiter folds case, and reserve a
	// separate namespace from valid local usernames.
	sum := sha256.Sum256([]byte(userID))
	return "\x00user:" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
}

func (s *Server) allowPassword(w http.ResponseWriter, r *http.Request, info requestInfo) bool {
	decision := s.passwordAllowed(r, passwordLimitIdentity(info.username, info.userID))
	if !decision.Allowed {
		writeRateLimitProblem(w, r, int(decision.RetryAfter/time.Second))
	}
	return decision.Allowed
}

func (s *Server) requireBuiltin(w http.ResponseWriter, r *http.Request) bool {
	if s.authMode != "builtin" {
		writeError(w, r, http.StatusNotFound, codeNotFound)
		return false
	}
	return true
}

func (s *Server) reauthenticatePassword(w http.ResponseWriter, r *http.Request) {
	if !s.requireBuiltin(w, r) {
		return
	}
	password, ok := readField[string](w, r, "password")
	if !ok {
		return
	}
	if password == "" {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	if !s.allowPassword(w, r, info) {
		return
	}
	u, err := s.db.UserByID(r.Context(), info.userID)
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	valid, err := verifyPassword(r.Context(), u.PasswordHash, password)
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	if u.Status != "active" || u.SessionEpoch != info.userSessionEpoch {
		s.audit(r, "account.reauth", "denied")
		writeError(w, r, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if !valid {
		s.auditError(w, r, "account.reauth", "denied", http.StatusForbidden, "invalid_credentials")
		return
	}
	reauthenticatedAt, err := s.db.ReauthenticateConsoleSessionForEpoch(r.Context(), info.sessionHash, info.userID, u.SessionEpoch)
	if errors.Is(err, store.ErrInvalid) {
		s.audit(r, "account.reauth", "denied")
		writeError(w, r, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if err != nil {
		s.writeAccountError(w, r, "account.reauth", err)
		return
	}
	until := reauthenticatedAt.Add(reauthTTL)
	s.events.SessionSudoUpdated(info.userID, info.sessionHash, until)
	s.audit(r, "account.reauth", "ok", "owner_user_id", info.userID)
	writeJSON(w, http.StatusOK, map[string]time.Time{"sudoUntil": until})
}

type updatePasswordRequest struct {
	Username        *string `json:"username"`
	CurrentPassword *string `json:"currentPassword"`
	Password        string  `json:"password"`
}

var updatePasswordFieldRules = strictjson.FieldRules{
	reflect.TypeFor[updatePasswordRequest](): {
		"username":        strictjson.OptionalNonNull,
		"currentPassword": strictjson.OptionalNonNull,
		"password":        strictjson.Required,
	},
}

func (s *Server) updatePassword(w http.ResponseWriter, r *http.Request) {
	var in updatePasswordRequest
	if !readJSONWithOptions(w, r, &in, strictjson.Options{FieldRules: updatePasswordFieldRules}) {
		return
	}
	if config.ValidatePassword(in.Password) != nil || (in.Username != nil && in.CurrentPassword != nil) {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if in.Username != nil {
		if _, err := config.NormalizeUsername(*in.Username); err != nil {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
	}
	if in.CurrentPassword != nil && *in.CurrentPassword == "" {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}

	info := r.Context().Value(requestKey{}).(requestInfo)
	u, err := s.db.UserByID(r.Context(), info.userID)
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	if u.Status != "active" || u.SessionEpoch != info.userSessionEpoch {
		s.audit(r, "account.password", "denied")
		writeError(w, r, http.StatusUnauthorized, "unauthenticated")
		return
	}

	var targetUsername string
	switch {
	case u.PasswordHash != "":
		if in.CurrentPassword == nil || in.Username != nil {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		if !s.allowPassword(w, r, info) {
			return
		}
		valid, verifyErr := verifyPassword(r.Context(), u.PasswordHash, *in.CurrentPassword)
		if verifyErr != nil {
			writeSessionUnavailable(w, r)
			return
		}
		if !valid {
			s.auditError(w, r, "account.password", "denied", http.StatusForbidden, "invalid_credentials")
			return
		}
		targetUsername = u.Username
	case u.Username != "":
		if in.Username != nil || in.CurrentPassword != nil {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		if !s.allowPassword(w, r, info) {
			return
		}
		targetUsername = u.Username
	default:
		if in.Username == nil || in.CurrentPassword != nil {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		if !s.allowPassword(w, r, info) {
			return
		}
		targetUsername = *in.Username
	}

	hash, err := config.HashPasswordContext(r.Context(), in.Password)
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	snapshot := store.LocalCredentialSnapshot{
		Username:     u.Username,
		PasswordHash: u.PasswordHash,
	}
	epoch, err := s.db.SetUserLocalCredentialsForActor(r.Context(), snapshot, targetUsername, hash, s.actor(r))
	s.finishSessionChange(w, r, "account.password", "password_updated", epoch, err)
}

func (s *Server) clearAccountPassword(w http.ResponseWriter, r *http.Request) {
	epoch, err := s.db.SetUserPasswordForActor(r.Context(), "", s.actor(r))
	s.finishSessionChange(w, r, "account.password", "password_cleared", epoch, err)
}

func (s *Server) finishSessionChange(w http.ResponseWriter, r *http.Request, action, code string, epoch int64, err error) {
	if err != nil {
		s.writeAccountError(w, r, action, err)
		return
	}
	userID := s.actor(r).UserID
	if s.authMode == "builtin" {
		s.clearCookie(w, s.sessionCookieName())
		s.events.RevokeSessionsBefore(userID, epoch)
	} else {
		s.events.ResyncUser(userID)
	}
	s.audit(r, action, "ok", "owner_user_id", userID)
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: code})
}

func (s *Server) revokeSessions(w http.ResponseWriter, r *http.Request) {
	if !s.requireBuiltin(w, r) || !readJSON(w, r, &struct{}{}) {
		return
	}
	epoch, err := s.db.RevokeUserSessionsForActor(r.Context(), s.actor(r))
	s.finishSessionChange(w, r, "account.sessions.revoke", "sessions_revoked", epoch, err)
}

func (s *Server) revokeTokens(w http.ResponseWriter, r *http.Request) {
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	actor := s.actor(r)
	impact, err := s.db.RevokeUserTokensForActor(r.Context(), actor)
	if err != nil {
		s.writeAccountError(w, r, "account.tokens.revoke", err)
		return
	}
	warnings := s.invalidateTokens(r, impact)
	s.audit(r, "account.tokens.revoke", "ok", "owner_user_id", actor.UserID)
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "tokens_revoked", Warnings: warnings})
}

func (s *Server) invalidateTokens(r *http.Request, impact store.TokenRevocation) []string {
	s.ClearPATSecrets(impact)
	s.queue.CancelRevoked(impact)
	if impact.OwnerUserID != "" {
		s.events.ResyncUser(impact.OwnerUserID)
	}
	return s.invalidateJobSnapshots(r, impact.OwnerUserID, impact.Jobs)
}

type adminUser struct {
	UserID        string    `json:"userId"`
	Username      string    `json:"username"`
	DisplayName   string    `json:"displayName"`
	Role          string    `json:"role"`
	Status        string    `json:"status"`
	ProxyUsername string    `json:"proxyUsername"`
	CreatedAt     time.Time `json:"createdAt"`
}

func adminUserView(u store.User) adminUser {
	return adminUser{u.ID, u.Username, u.DisplayName, u.Role, u.Status, u.ProxyUsername, u.CreatedAt}
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.db.ListUsers(r.Context())
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	s.audit(r, "users.list", "ok")
	writeJSON(w, http.StatusOK, map[string][]adminUser{"users": mapRows(users, adminUserView)})
}
func (s *Server) createAdminUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username      string `json:"username"`
		DisplayName   string `json:"displayName"`
		ProxyUsername string `json:"proxyUsername"`
	}
	if !readJSON(w, r, &in, "username", "displayName", "proxyUsername") {
		return
	}
	username, proxy := in.Username, in.ProxyUsername
	display := cmp.Or(strings.TrimSpace(in.DisplayName), username, proxy)
	_, usernameErr := config.NormalizeUsername(username)
	checkUsername := username != "" || s.authMode == "builtin"
	if checkUsername && usernameErr != nil || s.authMode == config.ConsoleAuthModeProxyHeader && proxy == "" ||
		!validIdentityName(display) {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	u := store.User{Username: username, DisplayName: display, ProxyUsername: proxy, Role: "user", Status: "active"}
	var err error
	var token string
	if s.authMode == "builtin" {
		token = randomToken()
		u, err = s.db.CreateUserWithActivationForActor(r.Context(), u, hashSessionID([]byte(token)), passwordResetTTL, s.actor(r))
	} else {
		u, err = s.db.CreateUserForActor(r.Context(), u, s.actor(r))
	}
	if err != nil {
		s.writeAccountError(w, r, "users.create", err)
		return
	}
	s.audit(r, "users.create", "ok", "owner_user_id", u.ID)
	result := map[string]any{"user": adminUserView(u)}
	if token != "" {
		result["resetLink"] = s.cfg.Origin + "/auth/reset-password?token=" + token
		result["expiresAt"] = s.now().Add(passwordResetTTL)
	}
	writeJSON(w, http.StatusCreated, result)
}

func (s *Server) setAdminUserRole(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Role string `json:"role"`
	}
	if !readJSON(w, r, &in, "role") {
		return
	}
	id := r.PathValue("id")
	if err := s.db.SetUserRoleForActor(r.Context(), id, in.Role, s.actor(r)); err != nil {
		s.writeAccountError(w, r, "users.role", err)
		return
	}
	s.events.ResyncUser(id)
	s.audit(r, "users.role", "ok", "owner_user_id", id)
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "user_updated"})
}

func (s *Server) setAdminUserStatus(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Status string `json:"status"`
	}
	if !readJSON(w, r, &in, "status") {
		return
	}
	id := r.PathValue("id")
	// Order the device and tunnel cleanup before another status request
	// can re-enable the account and admit new devices or connections.
	var warnings []string
	s.userStatusMu.Lock()
	impact, err := s.db.SetUserStatusForActor(r.Context(), id, in.Status, s.actor(r))
	if err == nil && impact.SessionEpoch != 0 {
		sent, missed := s.revokeUser(impact.Tokens)
		if missed {
			warnings = append(warnings, "job_execution_unknown")
		} else if sent {
			warnings = append(warnings, "job_cancel_sent_unconfirmed")
		}
		s.deviceSecrets.ClearUser(id)
	}
	s.userStatusMu.Unlock()
	if err != nil {
		s.writeAccountError(w, r, "users.status", err)
		return
	}
	if impact.SessionEpoch != 0 {
		s.events.RevokeSessionsBefore(id, impact.SessionEpoch)
		warnings = append(warnings, s.invalidateTokens(r, impact.Tokens)...)
	}
	s.audit(r, "users.status", "ok", "owner_user_id", id)
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "user_updated", Warnings: warnings})
}

func (s *Server) setAdminUserProxy(w http.ResponseWriter, r *http.Request) {
	proxy, ok := readField[string](w, r, "proxyUsername")
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := s.db.SetUserProxyUsernameForActor(r.Context(), id, proxy, s.actor(r)); err != nil {
		s.writeAccountError(w, r, "users.proxy_username", err)
		return
	}
	s.audit(r, "users.proxy_username", "ok", "owner_user_id", id)
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "user_updated"})
}

func (s *Server) adminResetLink(w http.ResponseWriter, r *http.Request) {
	if !s.requireBuiltin(w, r) || !readJSON(w, r, &struct{}{}) {
		return
	}
	id := r.PathValue("id")
	token := randomToken()
	err := s.db.IssuePasswordResetTokenForActor(r.Context(), hashSessionID([]byte(token)), id, "reset", passwordResetTTL, s.actor(r))
	if err != nil {
		s.writeAccountError(w, r, "users.reset_link", err)
		return
	}
	s.audit(r, "users.reset_link", "ok", "owner_user_id", id)
	writeJSON(w, http.StatusOK, map[string]any{"userId": id, "resetLink": s.cfg.Origin + "/auth/reset-password?token=" + token, "expiresAt": s.now().Add(passwordResetTTL)})
}

func (s *Server) writeAccountError(w http.ResponseWriter, r *http.Request, action string, err error) {
	s.audit(r, action, "error")
	if s.writeActorError(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, store.ErrInvalid):
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
	case errors.Is(err, store.ErrNotFound):
		writeError(w, r, http.StatusNotFound, codeNotFound)
	case errors.Is(err, store.ErrConflict):
		writeError(w, r, http.StatusConflict, codeConflict)
	case errors.Is(err, store.ErrLimit):
		writeError(w, r, http.StatusTooManyRequests, "limit_exceeded")
	default:
		writeSessionUnavailable(w, r)
	}
}
