package apitest

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

func TestBuiltinPATReauthenticationAndIndividualRevocation(t *testing.T) {
	now := time.Now().UTC().Add(30 * time.Second)
	_, browser, _ := authFixture(t, "builtin", func(cfg *console.Config) { cfg.Now = func() time.Time { return now } })
	setupAdmin(t, browser, "pat-admin")
	created := decodeJSON[credentialIssued](t, browser.json(http.MethodPost, "/api/tokens", map[string]any{
		"name": "builtin", "deviceScope": device.AllDevicesScope(),
	}), http.StatusCreated)
	requireStatus(t, browser.json(http.MethodPost, patClaimPath(created.SecretKey), struct{}{}), http.StatusOK)
	rotate := "/api/tokens/" + created.TokenID + "/rotate"
	requireStatus(t, browser.json(http.MethodPost, rotate, struct{}{}), http.StatusOK)

	now = now.Add(11 * time.Minute)
	for _, w := range []*httptest.ResponseRecorder{
		browser.json(http.MethodPost, "/api/tokens", map[string]any{"name": "stale", "deviceScope": device.AllDevicesScope()}),
		browser.json(http.MethodPost, rotate, struct{}{}),
	} {
		out := decodeJSON[console.Problem](t, w, http.StatusForbidden)
		if out.Code != "reauth_required" || out.Reauth == nil || out.Reauth.Mode != "builtin" || !out.Reauth.HasPassword {
			t.Fatalf("missing builtin reauthentication challenge: %+v", out)
		}
	}
	requireStatus(t, browser.json(http.MethodDelete, "/api/tokens/"+created.TokenID, nil), http.StatusOK)
}
