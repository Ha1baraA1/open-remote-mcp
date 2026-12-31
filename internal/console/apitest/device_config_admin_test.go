package apitest

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestAdminConfigAuditReadIsIsolatedAndRedacted(t *testing.T) {
	const privatePath = "/home/pc/owner-private-marker"
	const ownerOnlyPath = "/home/pc/ordinary-owner-path"
	c := newConfigFixture(t, nil, func(cfg *console.Config) {
		cfg.Redaction = config.RedactionConfig{ExtraPatterns: []string{"owner-private-marker"}}
	})
	env := map[string]any{"env": map[string]any{
		"TOKEN": map[string]any{"value": "secret-literal-for-admin-test"},
		"MIXED": map[string]any{"value": "private-prefix-${env:HOME}-private-suffix"},
	}}
	files := map[string]any{"deny_paths": []string{privatePath, ownerOnlyPath}}
	decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(0, edit(files, env), map[string]any{"confirmEscalation": true})), http.StatusOK)
	ownerVersion := c.get("/api/devices/pc/config/versions/1")
	requireStatus(t, ownerVersion, http.StatusOK)
	if !strings.Contains(ownerVersion.Body.String(), privatePath) || !strings.Contains(ownerVersion.Body.String(), ownerOnlyPath) {
		t.Fatal("owner's editable configuration lost its original path")
	}
	paths := []string{
		"/api/admin/audit/devices/pc/config",
		"/api/admin/audit/devices/pc/config/versions",
		"/api/admin/audit/devices/pc/config/versions/1",
	}
	for _, path := range paths {
		requireStatus(t, c.get(path, asBob), http.StatusForbidden)
	}
	requireStatus(t, c.request(http.MethodGet, "/admin/audit/devices/pc/config", nil, asBob), http.StatusForbidden)
	testutil.NoError(t, c.db.SetUserRole(context.Background(), c.bobID, "admin"))
	for _, path := range paths {
		w := c.get(path, asBob)
		requireStatus(t, w, http.StatusOK)
		for _, private := range []string{"secret-literal-for-admin-test", "private-prefix", "private-suffix", "owner-private-marker", ownerOnlyPath} {
			if strings.Contains(w.Body.String(), private) {
				t.Fatalf("%s exposed a redacted value: %s", path, w.Body.String())
			}
		}
	}
	overview := decodeJSON[struct {
		CanEdit          bool   `json:"canEdit"`
		OwnerUserID      string `json:"ownerUserId"`
		OwnerDisplayName string `json:"ownerDisplayName"`
	}](t, c.get(paths[0], asBob), http.StatusOK)
	testutil.Require(t, !overview.CanEdit, "admin read-only overview allowed editing")
	testutil.Requiref(t, overview.OwnerUserID == c.aliceID && overview.OwnerDisplayName != "",
		"admin read-only overview omitted owner attribution: %+v", overview)
	for _, path := range []string{
		"/api/devices/pc/config", "/api/devices/pc/config/versions", "/api/devices/pc/config/versions/1",
		"/api/admin/audit/devices/missing/config",
	} {
		requireStatus(t, c.get(path, asBob), http.StatusNotFound)
	}
	requireStatus(t, c.postJSON("/api/admin/audit/devices/pc/config/publish", publishBody(1, edit(nil, nil), nil), asBob), http.StatusNotFound)
	requireStatus(t, c.request(http.MethodGet, "/admin/audit/devices/pc/config", nil, asBob), http.StatusOK)
	requireStatus(t, c.request(http.MethodGet, "/admin/audit/devices/missing/config", nil, asBob), http.StatusNotFound)
	for _, action := range []string{"admin_overview", "admin_versions", "admin_version"} {
		found := false
		for _, line := range strings.Split(c.logs.String(), "\n") {
			if strings.Contains(line, `"audit_type":"console.device.config.`+action+`"`) &&
				strings.Contains(line, `"user_id":"`+c.bobID+`"`) && strings.Contains(line, `"owner_user_id":"`+c.aliceID+`"`) &&
				strings.Contains(line, `"device_id":"pc"`) && strings.Contains(line, `"outcome":"ok"`) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s actor/target audit", action)
		}
	}
}

func TestConfigEscalationResponsesScrubConfiguredPatterns(t *testing.T) {
	c := newConfigFixture(t, nil, func(cfg *console.Config) {
		cfg.Redaction = config.RedactionConfig{ExtraPatterns: []string{"private-marker"}}
	})
	widened := edit(map[string]any{"allowed_roots": []string{"/home/pc", "/private-marker"}}, nil)
	requests := []struct {
		path  string
		extra map[string]any
		want  int
	}{
		{"/api/devices/pc/config/check", nil, http.StatusOK},
		{"/api/devices/pc/config", nil, http.StatusConflict},
		{"/api/devices/pc/config", map[string]any{"confirmEscalation": true}, http.StatusOK},
	}
	for _, tc := range requests {
		w := c.postJSON(tc.path, publishBody(0, widened, tc.extra))
		if w.Code != tc.want || strings.Contains(w.Body.String(), "private-marker") || !strings.Contains(w.Body.String(), "[redacted]") {
			t.Fatalf("%s: status=%d body=%s", tc.path, w.Code, w.Body.String())
		}
	}
}
