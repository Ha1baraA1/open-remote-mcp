package oauth

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRegisterStrictJSON(t *testing.T) {
	s := revocationTestServer(t, true)
	const redirect = `"redirect_uris":["` + testRedirect + `"]`
	for _, tc := range []struct {
		name   string
		fields string
	}{
		{"case-folded duplicate", redirect + `,"client_name":"a","Client_Name":"b"`},
		{"case-folded null redirect", `"Redirect_URIs":null`},
		{"null name", redirect + `,"client_name":null`},
		{"null auth method", redirect + `,"token_endpoint_auth_method":null`},
		{"null grants", redirect + `,"grant_types":null`},
		{"null responses", redirect + `,"response_types":null`},
		{"null scope", redirect + `,"scope":null`},
		{"duplicate extension fields", redirect + `,"software_id":"a","software_id":"b"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := performRegistration(s, "application/json", "{"+tc.fields+"}")
			assertOAuthError(t, w, http.StatusBadRequest, "invalid_client_metadata")
		})
	}
}

func TestRegisterRejectsOversizedBody(t *testing.T) {
	s := revocationTestServer(t, true)
	body := `{"redirect_uris":["` + testRedirect + `"],"software_id":"` + strings.Repeat("x", 32<<10) + `"}`
	assertOAuthError(t, performRegistration(s, "application/json", body), http.StatusRequestEntityTooLarge, "payload_too_large")
}

func TestRegisterAcceptsExtensionsAndAuditsWithoutCredentials(t *testing.T) {
	s := revocationTestServer(t, true)
	var logs bytes.Buffer
	s.log = slog.New(slog.NewJSONHandler(&logs, nil))
	const queryMarker = "private-redirect-query"
	const nameMarker = "private-client-name"
	w := performRegistration(s, "application/json", `{"redirect_uris":["`+testRedirect+`?source=`+queryMarker+`"],"client_name":"`+nameMarker+`","software_id":"test","extension":null}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("register with extensions: status=%d", w.Code)
	}
	var response struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal("registration response is not a JSON object")
	}
	testutil.Require(t, validRandom(response.ID) && validRandom(response.Secret), "registration response lacks a valid client ID or secret")
	var audit struct {
		Event    string `json:"event"`
		Type     string `json:"audit_type"`
		Outcome  string `json:"outcome"`
		ClientID string `json:"client_id"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal(logs.Bytes(), &audit); err != nil {
		t.Fatal("registration audit is not a JSON object")
	}
	if audit.Event != "audit" || audit.Type != "oauth.dcr" || audit.Outcome != "ok" || audit.ClientID != response.ID || audit.Status != "" {
		t.Fatal("invalid registration audit envelope")
	}
	for _, private := range []string{response.Secret, queryMarker, nameMarker} {
		testutil.Require(t, !strings.Contains(logs.String(), private), "registration audit contains private request or response data")
	}
}
