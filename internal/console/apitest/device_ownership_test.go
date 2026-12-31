package apitest

import (
	"net/http"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestDeviceAndAgentViewsAreScopedToUser(t *testing.T) {
	f := newFixture(t)
	f.create(t, "alice-pc", "Alice's workstation")
	issued := decodeJSON[issuedDeviceCredential](t, f.json(http.MethodPost, "/api/devices",
		map[string]string{"id": "bob-pc", "description": "Bob's workstation"}, asBob), http.StatusCreated)
	recordDeviceReport(t, f, testDeviceRegistration("alice-pc", "/workspace", "/bin/sh"))
	recordDeviceReport(t, f, testDeviceRegistration("bob-pc", "/workspace", "/bin/sh"))
	for _, tc := range []struct {
		want   string
		change func(*http.Request)
	}{
		{"alice-pc", func(*http.Request) {}},
		{"bob-pc", asBob},
	} {
		rows := decodeJSON[struct {
			Devices []struct{ ID string }
		}](t, f.request(http.MethodGet, "/api/devices", nil, tc.change), http.StatusOK).Devices
		testutil.Requiref(t, len(rows) == 1 && rows[0].ID == tc.want, "unexpected inventory: %+v", rows)
	}

	for _, tc := range []struct {
		name, method, suffix string
		body                 any
	}{
		{"runtime", http.MethodGet, "/runtime", nil},
		{"runtime write", http.MethodPut, "/runtime", map[string]any{"revision": "valid-revision", "reset": true}},
		{"versions", http.MethodGet, "/releases", nil},
		{"patch", http.MethodPatch, "", map[string]any{"description": "changed", "mcpVisible": false}},
		{"rotation", http.MethodPost, "/rotate-token", struct{}{}},
		{"enable", http.MethodPut, "/enabled", map[string]bool{"enabled": false}},
		{"delete", http.MethodDelete, "", nil},
		{"target", http.MethodPut, "/update-target", map[string]any{"version": nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := decodeDeviceProblem(t, f.json(tc.method, "/api/devices/bob-pc"+tc.suffix, tc.body, confirmReauth), http.StatusNotFound)
			missing := decodeDeviceProblem(t, f.json(tc.method, "/api/devices/missing"+tc.suffix, tc.body, confirmReauth), http.StatusNotFound)
			testutil.Requiref(t, foreign.Code == missing.Code && foreign.Title == missing.Title, "foreign=%+v; missing=%+v", foreign, missing)
		})
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/updates/compatible-versions"},
		{http.MethodPut, "/api/updates/targets"},
	} {
		for _, id := range []string{"bob-pc", "missing"} {
			body := map[string]any{"deviceIds": []string{"alice-pc", id}}
			if tc.method == http.MethodPut {
				body["version"] = "v1.2.4"
			}
			decodeDeviceProblem(t, f.json(tc.method, tc.path, body, confirmReauth), http.StatusNotFound)
		}
	}
	path := claimDevicePath(issued.SecretKey)
	decodeDeviceProblem(t, f.json(http.MethodPost, path, struct{}{}), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPost, path, struct{}{}, asBob), http.StatusOK)
	if d, err := f.db.DeviceOwned(t.Context(), "bob-pc", f.bobID); err != nil || d.Description != "Bob's workstation" || !d.Enabled || d.MCPHidden {
		t.Fatalf("foreign operations modified device: %+v (%v)", d, err)
	}
}
