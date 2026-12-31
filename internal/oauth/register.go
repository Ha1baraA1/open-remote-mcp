package oauth

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

type registrationRequest struct {
	RedirectURIs  []string `json:"redirect_uris"`
	Name          string   `json:"client_name"`
	AuthMethod    string   `json:"token_endpoint_auth_method"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	Scope         string   `json:"scope"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) || !s.allowRequest(w, r, s.limits.dcr) {
		return
	}
	var request registrationRequest
	opts := strictjson.Options{
		MaxBytes:           32 << 10,
		AllowUnknownFields: true,
		RejectNullFields: []string{
			"redirect_uris", "client_name", "token_endpoint_auth_method", "grant_types", "response_types", "scope",
		},
	}
	if err := strictjson.DecodeHTTP(w, r, &request, opts); err != nil {
		var inputErr *strictjson.Error
		if errors.As(err, &inputErr) && inputErr.Status != http.StatusBadRequest {
			oauthError(w, inputErr.Status, inputErr.Code)
		} else {
			oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		}
		return
	}
	if len(request.RedirectURIs) == 0 || len(request.RedirectURIs) > 16 {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri")
		return
	}
	seen := make(map[string]bool)
	for _, uri := range request.RedirectURIs {
		if !s.ValidRedirectURI(uri) || seen[uri] {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri")
			return
		}
		seen[uri] = true
	}
	request.Name = cmp.Or(request.Name, "OAuth client")
	if !safeText(request.Name, 256) || request.Scope != "" && request.Scope != scopeTools {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	request.AuthMethod = cmp.Or(request.AuthMethod, "client_secret_basic")
	if request.AuthMethod != "none" && request.AuthMethod != "client_secret_basic" && request.AuthMethod != "client_secret_post" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	if request.GrantTypes == nil {
		request.GrantTypes = []string{"authorization_code"}
	}
	grants := request.GrantTypes
	if len(grants) > 2 || !slices.Contains(grants, "authorization_code") ||
		len(grants) == 2 && !slices.Contains(grants, "refresh_token") ||
		len(request.ResponseTypes) > 1 || len(request.ResponseTypes) == 1 && request.ResponseTypes[0] != "code" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	id, err := randomValue()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	client := store.Client{
		ID: id, Name: request.Name, AuthMethod: request.AuthMethod,
		RedirectURIs: request.RedirectURIs, GrantTypes: request.GrantTypes,
	}
	secret := ""
	if request.AuthMethod != "none" {
		secret, err = randomValue()
		if err != nil {
			oauthError(w, http.StatusInternalServerError, "server_error")
			return
		}
		client.SecretHash = hashValue(secret)
	}
	if err := s.db.Register(r.Context(), client, s.cfg.MaxDCRClients); err != nil {
		if errors.Is(err, store.ErrLimit) {
			oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
		} else {
			oauthError(w, http.StatusInternalServerError, "server_error")
		}
		return
	}
	response := map[string]any{
		"client_id": id, "client_id_issued_at": time.Now().Unix(),
		"client_name": request.Name, "redirect_uris": request.RedirectURIs,
		"token_endpoint_auth_method": request.AuthMethod,
		"grant_types":                request.GrantTypes, "response_types": []string{"code"},
	}
	if secret != "" {
		response["client_secret"] = secret
		response["client_secret_expires_at"] = 0
	}
	s.log.InfoContext(r.Context(), "oauth client registered", "event", "audit", "audit_type", "oauth.dcr", "client_id", id, "outcome", "ok")
	jsonResponse(w, http.StatusCreated, response)
}
