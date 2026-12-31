package oauth

import (
	"encoding/json"
	"net/http"
	"strings"
)

// registerDiscovery installs the protected-resource and authorization-server
// metadata endpoints. baseURL is the externally visible issuer origin.
func registerDiscovery(mux *http.ServeMux, baseURL string) {
	baseURL = strings.TrimRight(baseURL, "/")
	resource := map[string]any{
		"resource":                 baseURL + "/mcp",
		"authorization_servers":    []string{baseURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{scopeTools},
	}
	authMethods := []string{"none", "client_secret_post", "client_secret_basic"}
	server := map[string]any{
		"issuer":                                         baseURL,
		"authorization_endpoint":                         baseURL + "/oauth/authorize",
		"token_endpoint":                                 baseURL + "/oauth/token",
		"registration_endpoint":                          baseURL + "/oauth/register",
		"client_id_metadata_document_supported":          true,
		"revocation_endpoint":                            baseURL + "/oauth/revoke",
		"code_challenge_methods_supported":               []string{"S256"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"response_types_supported":                       []string{"code"},
		"scopes_supported":                               []string{scopeTools},
		"token_endpoint_auth_methods_supported":          authMethods,
		"revocation_endpoint_auth_methods_supported":     authMethods,
		"authorization_response_iss_parameter_supported": true,
	}
	serve := func(document map[string]any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			secureHeaders(w)
			w.Header().Set("Allow", "GET, HEAD")
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			_ = json.NewEncoder(w).Encode(document)
		}
	}
	mux.HandleFunc("/.well-known/oauth-protected-resource", serve(resource))
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", serve(resource))
	mux.HandleFunc("/.well-known/oauth-authorization-server", serve(server))
	mux.HandleFunc("/.well-known/openid-configuration", serve(server))
}

// DiscoveryChallenge returns the Bearer challenge pointing at the path-scoped metadata.
func DiscoveryChallenge(baseURL string) string {
	return `Bearer resource_metadata="` + strings.TrimRight(baseURL, "/") + `/.well-known/oauth-protected-resource/mcp", scope="` + scopeTools + `"`
}
