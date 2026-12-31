package console

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

// oidcProviderInput never contains an existing encrypted secret. Empty secret
// fields on an update mean retain the existing credential.
type oidcProviderInput struct {
	ProviderID            string   `json:"providerId"`
	DisplayName           string   `json:"displayName"`
	Issuer                string   `json:"issuer"`
	ClientID              string   `json:"clientId"`
	ClientSecret          string   `json:"clientSecret"`
	ClientSecretEnv       string   `json:"clientSecretEnv"`
	ClientSecretReentered bool     `json:"clientSecretReentered"`
	Scopes                []string `json:"scopes,omitempty"`
	GroupsClaim           string   `json:"groupsClaim"`
	UsernameClaim         string   `json:"usernameClaim"`
	AllowedGroups         []string `json:"allowedGroups,omitempty"`
	AllowedEmails         []string `json:"allowedEmails,omitempty"`
	Enabled               bool     `json:"enabled"`
	EnabledForConsole     bool     `json:"enabledForConsole"`
	EnabledForOAuth       bool     `json:"enabledForOAuth"`
	AllowSignup           bool     `json:"allowSignup"`
	ConfigVersion         int64    `json:"configVersion"`
}

func (in oidcProviderInput) request(actor store.Actor) oidc.SaveProviderRequest {
	return oidc.SaveProviderRequest{
		Provider: store.OIDCProvider{
			ID: in.ProviderID, DisplayName: in.DisplayName, Issuer: in.Issuer, ClientID: in.ClientID,
			ClientSecretEnv: in.ClientSecretEnv, Scopes: in.Scopes, GroupsClaim: in.GroupsClaim,
			UsernameClaim: in.UsernameClaim, AllowedGroups: in.AllowedGroups, AllowedEmails: in.AllowedEmails,
			Enabled: in.Enabled, EnabledForConsole: in.EnabledForConsole, EnabledForOAuth: in.EnabledForOAuth,
			AllowSignup: in.AllowSignup,
		},
		ClientSecret: in.ClientSecret, ExpectedVersion: in.ConfigVersion,
		ConfirmSecretEnvReuse: in.ClientSecretReentered, Actor: &actor,
	}
}

// This response is deliberately separate from the persisted provider so a
// future secret-bearing store field cannot accidentally be sent to the browser.
type oidcProviderRow struct {
	ProviderID        string   `json:"providerId"`
	DisplayName       string   `json:"displayName"`
	Issuer            string   `json:"issuer"`
	ClientID          string   `json:"clientId"`
	HasClientSecret   bool     `json:"hasClientSecret"`
	ClientSecretEnv   string   `json:"clientSecretEnv"`
	Scopes            []string `json:"scopes"`
	GroupsClaim       string   `json:"groupsClaim"`
	UsernameClaim     string   `json:"usernameClaim"`
	AllowedGroups     []string `json:"allowedGroups"`
	AllowedEmails     []string `json:"allowedEmails"`
	Enabled           bool     `json:"enabled"`
	EnabledForConsole bool     `json:"enabledForConsole"`
	EnabledForOAuth   bool     `json:"enabledForOAuth"`
	AllowSignup       bool     `json:"allowSignup"`
	ConfigVersion     int64    `json:"configVersion"`
	RedirectURIs      []string `json:"redirectUris"`
}

func (s *Server) oidcProviderRow(p store.OIDCProvider) oidcProviderRow {
	redirects := []string{s.oidcRedirectURI(p.ID)}
	if s.cfg.OAuthEnabled {
		redirects = append(redirects, s.cfg.PublicURL+"/oidc/"+url.PathEscape(p.ID)+"/callback")
	}
	return oidcProviderRow{
		ProviderID: p.ID, DisplayName: p.DisplayName, Issuer: p.Issuer, ClientID: p.ClientID,
		HasClientSecret: p.ClientSecretEncrypted != "" || p.ClientSecretEnv != "", ClientSecretEnv: p.ClientSecretEnv,
		Scopes: nonNil(p.Scopes), GroupsClaim: p.GroupsClaim, UsernameClaim: p.UsernameClaim,
		AllowedGroups: nonNil(p.AllowedGroups), AllowedEmails: nonNil(p.AllowedEmails),
		Enabled: p.Enabled, EnabledForConsole: p.EnabledForConsole, EnabledForOAuth: p.EnabledForOAuth,
		AllowSignup: p.AllowSignup, ConfigVersion: p.ConfigVersion, RedirectURIs: redirects,
	}
}

type oidcProviderResource struct {
	oidcProviderRow
	ETag string `json:"etag"`
}

func (s *Server) oidcProviderResource(p store.OIDCProvider) oidcProviderResource {
	row := s.oidcProviderRow(p)
	// Include derived redirect URLs in the validator as well as persisted data.
	payload, _ := json.Marshal(row)
	return oidcProviderResource{row, fmt.Sprintf(`"%x"`, sha256.Sum256(payload))}
}

func (s *Server) writeOIDCProvider(w http.ResponseWriter, status int, p store.OIDCProvider) {
	resource := s.oidcProviderResource(p)
	w.Header().Set("ETag", resource.ETag)
	writeJSON(w, status, resource)
}

func (s *Server) listOIDCProviders(w http.ResponseWriter, r *http.Request) {
	providers, err := s.oidc.ListProviders(r.Context())
	if err != nil {
		s.oidcAdminError(w, r, "oidc_provider.list", err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Providers         []oidcProviderResource `json:"providers"`
		CanEncryptSecrets bool                   `json:"canEncryptSecrets"`
	}{mapRows(providers, s.oidcProviderResource), s.oidc.CanEncryptSecrets()})
}

func (s *Server) getOIDCProvider(w http.ResponseWriter, r *http.Request) {
	p, err := s.oidc.GetProvider(r.Context(), r.PathValue("id"))
	if err != nil {
		s.oidcAdminError(w, r, "oidc_provider.get", err)
		return
	}
	s.writeOIDCProvider(w, http.StatusOK, p)
}

func (s *Server) saveOIDCProvider(w http.ResponseWriter, r *http.Request) {
	var in oidcProviderInput
	if !readOIDCProviderInput(w, r, &in) {
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
		if in.ConfigVersion != 0 {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
	} else {
		id := r.PathValue("id")
		if in.ConfigVersion <= 0 || (in.ProviderID != "" && in.ProviderID != id) {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		in.ProviderID = id
	}
	p, err := s.oidc.SaveProvider(r.Context(), in.request(s.actor(r)))
	if err != nil {
		s.oidcAdminError(w, r, "oidc_provider.save", err)
		return
	}
	s.audit(r, "oidc_provider.save", "ok", "provider_id", p.ID)
	s.writeOIDCProvider(w, status, p)
}

type oidcIfMatch struct {
	wildcard   bool
	strongTags []string
}

func parseOIDCIfMatch(values []string) (oidcIfMatch, bool) {
	value := strings.Trim(strings.Join(values, ","), " \t")
	if value == "*" {
		return oidcIfMatch{wildcard: true}, true
	}
	var condition oidcIfMatch
	// Commas within an opaque tag are data. Empty list elements outside tags
	// can be ignored, and weak tags are valid but never match a strong tag.
	for value = strings.TrimLeft(value, " \t,"); value != ""; value = strings.TrimLeft(value, " \t,") {
		tag, weak := strings.CutPrefix(value, "W/")
		if len(tag) < 2 || tag[0] != '"' {
			return oidcIfMatch{}, false
		}
		end := strings.IndexByte(tag[1:], '"')
		if end < 0 {
			return oidcIfMatch{}, false
		}
		for i := 1; i < end+1; i++ {
			if tag[i] <= ' ' || tag[i] == 0x7f {
				return oidcIfMatch{}, false
			}
		}
		if !weak {
			condition.strongTags = append(condition.strongTags, tag[:end+2])
		}
		value = strings.TrimLeft(tag[end+2:], " \t")
		if value != "" && value[0] != ',' {
			return oidcIfMatch{}, false
		}
	}
	return condition, true
}

func (s *Server) deleteOIDCProvider(w http.ResponseWriter, r *http.Request) {
	validators := r.Header.Values("If-Match")
	if len(validators) == 0 {
		writeError(w, r, http.StatusPreconditionRequired, "precondition_required")
		return
	}
	condition, ok := parseOIDCIfMatch(validators)
	if !ok {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	id := r.PathValue("id")
	actor := s.actor(r)
	matches := func(p store.OIDCProvider) bool {
		return condition.wildcard || slices.Contains(condition.strongTags, s.oidcProviderResource(p).ETag)
	}
	if err := s.oidc.DeleteProvider(r.Context(), id, matches, &actor); err != nil {
		s.oidcAdminError(w, r, "oidc_provider.delete", err)
		return
	}
	s.audit(r, "oidc_provider.delete", "ok", "provider_id", id)
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "oidc_provider_deleted"})
}

func (s *Server) testOIDCProvider(w http.ResponseWriter, r *http.Request) {
	var in oidcProviderInput
	if !readOIDCProviderInput(w, r, &in) {
		return
	}
	id := r.PathValue("id")
	if in.ConfigVersion < 0 || (in.ProviderID != "" && in.ProviderID != id) {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	in.ProviderID = id
	if err := s.oidc.TestProvider(r.Context(), in.request(s.actor(r))); err != nil {
		s.oidcAdminError(w, r, "oidc_provider.test", err)
		return
	}
	s.audit(r, "oidc_provider.test", "ok", "provider_id", id)
	writeJSON(w, http.StatusOK, ActionResult{OK: true})
}

var oidcAdminProblems = problemRules{
	{store.ErrOIDCAdminFallbackRequired, http.StatusBadRequest, "oidc_admin_fallback_required"},
	{store.ErrInvalid, http.StatusBadRequest, codeInvalidRequest},
	{store.ErrForbidden, http.StatusForbidden, codeForbidden},
	{store.ErrNotFound, http.StatusNotFound, codeNotFound},
	{store.ErrConflict, http.StatusConflict, codeConflict},
	{store.ErrOIDCProviderChanged, http.StatusPreconditionFailed, "precondition_failed"},
	{store.ErrOIDCProviderInUse, http.StatusConflict, "oidc_provider_in_use"},
	{store.ErrLimit, http.StatusTooManyRequests, "limit_exceeded"},
}

func (s *Server) oidcAdminError(w http.ResponseWriter, r *http.Request, action string, err error) {
	// Upstream failures may carry credentials. Only the mapped codes leave this boundary.
	if errors.Is(err, store.ErrReauthRequired) {
		s.audit(r, action, "denied", "error_code", codeReauthRequired)
		s.writeReauthRequired(w, r)
		return
	}
	if limited, ok := errors.AsType[*oidc.RateLimitError](err); ok {
		s.audit(r, action, "rate_limited", "error_code", "rate_limited")
		writeRateLimitProblem(w, r, limited.RetryAfterSeconds())
		return
	}
	status, code := oidcAdminProblems.resolve(err, http.StatusBadGateway, "upstream_unavailable")
	s.auditError(w, r, action, "error", status, code)
}

func readOIDCProviderInput(w http.ResponseWriter, r *http.Request, input *oidcProviderInput) bool {
	return readJSON(w, r, input, "providerId", "displayName", "issuer", "clientId", "clientSecret", "clientSecretEnv",
		"clientSecretReentered", "scopes", "groupsClaim", "usernameClaim", "allowedGroups", "allowedEmails",
		"enabled", "enabledForConsole", "enabledForOAuth", "allowSignup", "configVersion")
}
