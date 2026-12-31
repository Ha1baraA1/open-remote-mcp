package apitest

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

func TestDeviceConfigCheckCanReplaceFirstPendingVersionWithReported(t *testing.T) {
	for _, status := range []string{"queued", "rejected"} {
		t.Run(status, func(t *testing.T) {
			checkReplacementWithReported(t, status)
		})
	}
}

func checkReplacementWithReported(t *testing.T, status string) {
	t.Helper()
	c := newConfigFixture(t, func(m *tunneltest.Managed) {
		if status == "rejected" {
			m.Result = proto.ConfigRejected
		}
	})
	if status == "queued" {
		c.disconnect(t)
	}

	const path = "/api/devices/pc/config"
	reported := edit(nil, nil)
	desired := edit(map[string]any{"deny_names": []string{".blocked"}}, nil)
	first := decodeJSON[outcome](t, c.postJSON(path, publishBody(0, desired, nil)), http.StatusOK)
	testutil.Requiref(t, first.Version == 1 && first.Status == status, "first publication: %+v", first)
	for _, tc := range []struct {
		name    string
		edit    editBody
		matches bool
		changes int
	}{
		{"keep desired", desired, true, 1},
		{"restore reported", reported, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := c.postJSON(path+"/check", publishBody(1, tc.edit, nil))
			preview := decodeJSON[struct {
				Valid          bool
				MatchesDesired *bool
				Changes        []config.Change
			}](t, body, http.StatusOK)
			if !preview.Valid || preview.MatchesDesired == nil || *preview.MatchesDesired != tc.matches || len(preview.Changes) != tc.changes {
				t.Fatalf("unexpected preview: %s", body.Body.String())
			}
		})
	}
	next := decodeJSON[outcome](t, c.postJSON(path, publishBody(1, reported, nil)), http.StatusOK)
	testutil.Requiref(t, next.Version == 2, "replacement publication: %+v", next)
}

func TestDeviceConfigStripRejectsStaleReviewBase(t *testing.T) {
	c := newConfigFixture(t, nil)
	const path = "/api/devices/pc/config"
	first := decodeJSON[outcome](t, c.postJSON(path, publishBody(0, edit(nil, nil), nil)), http.StatusOK)
	for _, body := range []map[string]any{
		{"version": 1, "expectedVersion": 0, "stateRevision": first.StateRevision},
		{"version": 1, "expectedVersion": 1, "stateRevision": first.StateRevision - 1},
	} {
		w := c.postJSON(path+"/strip-unsupported", body)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"config_stale"`) {
			t.Errorf("strip on stale base %+v: %d %s", body, w.Code, w.Body.String())
		}
	}
}

func TestDeviceConfigCheckRejectsStaleVersionBeforeResolving(t *testing.T) {
	c := newConfigFixture(t, nil)
	withToken := func(token map[string]any) editBody {
		return edit(nil, map[string]any{"env": map[string]any{"TOKEN": token}})
	}
	confirm := map[string]any{"confirmEscalation": true}
	decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(0, withToken(map[string]any{"value": configSecret}), confirm)), http.StatusOK)

	for name, token := range map[string]map[string]any{
		"literal": {"value": "replacement"},
		"keep":    {"keep": true},
	} {
		t.Run(name, func(t *testing.T) {
			w := c.postJSON("/api/devices/pc/config/check", publishBody(0, withToken(token), nil))
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"config_stale"`) {
				t.Fatalf("stale check: %d %s", w.Code, w.Body.String())
			}
		})
	}
	current := c.postJSON("/api/devices/pc/config/check", publishBody(1, withToken(map[string]any{"keep": true}), nil))
	if current.Code != http.StatusOK || !strings.Contains(current.Body.String(), `"valid":true`) {
		t.Fatalf("current check: %d %s", current.Code, current.Body.String())
	}
}

func TestDeviceConfigAllowsExplicitEmptyEnvValue(t *testing.T) {
	c := newConfigFixture(t, func(m *tunneltest.Managed) {
		m.SetState(proto.ManagedAbsent, 0, config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Env: map[string]string{"TOKEN": configSecret}}})
	})
	candidate := edit(nil, map[string]any{"env": map[string]any{"TOKEN": map[string]any{"value": ""}}})
	check := c.postJSON("/api/devices/pc/config/check", publishBody(0, candidate, nil))
	if check.Code != http.StatusOK || !strings.Contains(check.Body.String(), `"valid":true`) {
		t.Fatalf("empty value check: %d %s", check.Code, check.Body.String())
	}
	confirm := map[string]any{"confirmEscalation": true}
	published := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(0, candidate, confirm)), http.StatusOK)
	value, ok := c.managed.Config().Terminal.Env["TOKEN"]
	if published.Status != "applied" || !ok || value != "" {
		t.Fatalf("explicit empty value was not applied: status=%s, present=%t, value=%q", published.Status, ok, value)
	}
	stored, err := c.db.ConfigVersion(context.Background(), "pc", published.Version)
	testutil.NoError(t, err)
	if value, ok = stored.Content.Terminal.Env["TOKEN"]; !ok || value != "" {
		t.Fatalf("explicit empty value was not stored: present=%t, value=%q", ok, value)
	}
}

func TestDeviceConfigStripUsesTargetVersionEnvAndOrigins(t *testing.T) {
	c := newConfigFixture(t, nil)
	withEnv := func(token map[string]any, ref string) editBody {
		return edit(nil, map[string]any{"env": map[string]any{
			"TOKEN": token, "REF": map[string]any{"value": ref},
		}})
	}
	confirm := map[string]any{"confirmEscalation": true}
	for _, step := range []struct {
		expected int
		config   editBody
	}{
		{0, withEnv(map[string]any{"value": configSecret}, "${env:HOME}")},
		{1, withEnv(map[string]any{"keep": true}, "${env:SHELL}")},
		{2, withEnv(map[string]any{"value": "second-secret-value"}, "${env:PATH}")},
	} {
		got := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(step.expected, step.config, confirm)), http.StatusOK)
		testutil.Requiref(t, got.Version == int64(step.expected+1) && got.Status == "applied", "publication: %+v", got)
	}
	w := c.postJSON("/api/devices/pc/config/strip-unsupported", map[string]any{"version": 2, "expectedVersion": 3})
	if strings.Contains(w.Body.String(), configSecret) || strings.Contains(w.Body.String(), "second-secret-value") {
		t.Fatalf("strip exposed a literal value: %s", w.Body.String())
	}
	result := decodeJSON[struct {
		Config  editBody `json:"config"`
		Removed []string `json:"removed"`
		EnvMeta map[string]struct {
			Version int64 `json:"version"`
		} `json:"envMeta"`
	}](t, w, http.StatusOK)
	if result.Removed == nil || len(result.Removed) != 0 {
		t.Fatalf("removed must be an empty array: %s", w.Body.String())
	}
	env := result.Config["terminal"].(map[string]any)["env"].(map[string]any)
	token := env["TOKEN"].(map[string]any)
	ref := env["REF"].(map[string]any)
	if token["fromVersion"] != float64(2) || token["value"] != nil || ref["value"] != "${env:SHELL}" || ref["fromVersion"] != float64(0) {
		t.Fatalf("strip env: %v", env)
	}
	if result.EnvMeta["TOKEN"].Version != 1 || result.EnvMeta["REF"].Version != 2 {
		t.Fatalf("strip must use target version origins: %+v", result.EnvMeta)
	}
	published := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(3, result.Config, confirm)), http.StatusOK)
	got := c.managed.Config().Terminal.Env
	if published.Version != 4 || published.Status != "applied" || got["TOKEN"] != configSecret || got["REF"] != "${env:SHELL}" {
		t.Fatalf("published stripped draft: %+v", published)
	}
}

func TestDeviceConfigStripRequiresReportedCapabilities(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "")
	user, err := f.db.UserByID(t.Context(), f.aliceID)
	testutil.NoError(t, err)
	actor := store.Actor{UserID: user.ID, SessionEpoch: user.SessionEpoch, ProxyUsername: user.ProxyUsername, ProxyReauthConfirmed: true}
	row, err := f.db.Device(t.Context(), "pc")
	testutil.NoError(t, err)
	ref := store.DeviceRef{ID: row.ID, Generation: row.Generation}
	_, err = f.db.PublishConfigVersion(t.Context(), ref, 0, 0, store.NewConfigVersion{
		Schema: config.ManagedSchema, Content: config.ManagedConfig{Workspace: "/home/pc"}, Source: store.ConfigSourcePublished,
	}, actor)
	testutil.NoError(t, err)
	w := f.json(http.MethodPost, "/api/devices/pc/config/strip-unsupported", map[string]any{"version": 1, "expectedVersion": 1, "stateRevision": 1}, matchDevice(row.Generation))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"no_config_report"`) {
		t.Fatalf("missing capabilities: %d %s", w.Code, w.Body.String())
	}
}
