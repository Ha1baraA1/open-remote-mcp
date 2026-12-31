package console

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
)

const authScopeHeader = "X-Console-Auth-Scope"

func (s *Server) authScope(info requestInfo) string {
	mac := hmac.New(sha256.New, s.authScopeKey)
	_, _ = fmt.Fprintf(mac, "%s\x00%s\x00%d\x00%s\x00%s", s.authMode, info.userID, info.userSessionEpoch, info.role, info.sessionHash)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyAuthScope(w http.ResponseWriter, r *http.Request, info requestInfo) bool {
	// Scope is a precondition checked against the identity already authenticated
	// for this request. Clients outside the SPA can omit it.
	expected := r.Header.Values(authScopeHeader)
	if len(expected) == 0 || len(expected) == 1 && hmac.Equal([]byte(expected[0]), []byte(s.authScope(info))) {
		return true
	}
	writeError(w, r, http.StatusConflict, "auth_scope_changed")
	return false
}
