package apitest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

func TestDeviceConfigSecretViewsAndLiteralChecks(t *testing.T) {
	initial := config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Env: map[string]string{
		"API_TOKEN": configSecret,
		"HOME_DIR":  "${env:HOME}",
	}}}
	c := newConfigFixture(t, func(m *tunneltest.Managed) { m.SetState(proto.ManagedAbsent, 0, initial) })
	valueConfig := func(value string) editBody {
		return edit(nil, map[string]any{"env": map[string]any{
			"API_TOKEN": map[string]any{"value": value},
			"HOME_DIR":  map[string]any{"value": "${env:HOME}"},
		}})
	}
	check := func(cfg editBody, expected int) map[string]any {
		return decodeJSON[map[string]any](t, c.postJSON("/api/devices/pc/config/check", publishBody(expected, cfg, nil)), http.StatusOK)
	}
	same, different := check(valueConfig(configSecret), 0), check(valueConfig("different-value"), 0)
	if !reflect.DeepEqual(same, different) {
		t.Fatalf("equal and different literal previews must be indistinguishable: same=%v different=%v", same, different)
	}
	if _, hasHash := same["hash"]; hasHash {
		t.Fatalf("preview exposed a candidate hash: %v", same)
	}
	if !hasEnvChange(same["changes"], "API_TOKEN") || len(same["escalations"].([]any)) == 0 {
		t.Fatalf("a freshly submitted literal must be treated as a change: %v", same)
	}
	confirm := map[string]any{"confirmEscalation": true}
	decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(0, valueConfig(configSecret), confirm)), http.StatusOK)

	for _, entry := range []map[string]any{{"keep": true}, {"fromVersion": 1}} {
		kept := edit(nil, map[string]any{"env": map[string]any{
			"API_TOKEN": entry,
			"HOME_DIR":  map[string]any{"value": "${env:HOME}"},
		}})
		plan := check(kept, 1)
		if hasEnvChange(plan["changes"], "API_TOKEN") || len(plan["escalations"].([]any)) != 0 {
			t.Fatalf("kept values should still compare equal: %v", plan)
		}
	}

	// A queued change must still be compared with the actual Agent report,
	// even though neither digest is sent to the browser.
	c.disconnect(t)
	queued := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(1, valueConfig("different-value"), confirm)), http.StatusOK)
	testutil.Requiref(t, queued.Version == 2, "queued publication: %+v", queued)
	for _, path := range []string{"/api/devices/pc/config", "/api/devices/pc/config/versions", "/api/devices/pc/config/versions/1", "/api/devices/pc/config/versions/2"} {
		w := c.get(path)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		text := w.Body.String()
		for _, forbidden := range []string{`"hash"`, configSecret, config.EnvHash("API_TOKEN", configSecret), initial.Hash()} {
			testutil.Requiref(t, !strings.Contains(text, forbidden), "%s exposed secret material: %s", path, text)
		}
		var body map[string]any
		testutil.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		switch path {
		case "/api/devices/pc/config":
			testutil.Requiref(t, hasEnvChange(body["pendingChanges"], "API_TOKEN"), "pending change lost the actual difference: %s", text)
			for _, cfg := range []any{body["reported"], body["desired"].(map[string]any)["config"]} {
				env := cfg.(map[string]any)["terminal"].(map[string]any)["env"].(map[string]any)
				if env["API_TOKEN"].(map[string]any)["set"] != true || env["HOME_DIR"].(map[string]any)["ref"] != "${env:HOME}" {
					t.Fatalf("write-only marker or reference missing: %s", text)
				}
			}
		case "/api/devices/pc/config/versions/2":
			testutil.Requiref(t, hasEnvChange(body["changes"], "API_TOKEN"), "version detail lost the actual difference: %s", text)
		}
	}
}

func hasEnvChange(value any, name string) bool {
	changes, _ := value.([]any)
	for _, item := range changes {
		change, ok := item.(map[string]any)
		if ok && change["field"] == "terminal.env."+name {
			return true
		}
	}
	return false
}

func TestDeviceConfigSearchDiffAndAuditUseRedactor(t *testing.T) {
	c := newConfigFixture(t, nil, func(cfg *console.Config) {
		cfg.Redaction.ExtraPatterns = []string{`private-[a-z]+`}
	})
	search := config.SearchConfig{
		IgnoreFiles: []config.SearchIgnoreFile{{Root: "private-root", File: "private-file"}},
		IgnoreRules: []config.SearchIgnoreRule{{Path: "private-rule", Mode: config.SearchIgnoreRespect}},
	}
	candidate := edit(nil, nil)
	candidate["search"] = search
	for _, action := range []string{"/check", ""} {
		w := c.postJSON("/api/devices/pc/config"+action, publishBody(0, candidate, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "[redacted]") || strings.Contains(w.Body.String(), "private-") {
			t.Fatalf("%s did not scrub search diff: %d %s", action, w.Code, w.Body.String())
		}
	}
	testutil.Require(t, c.managed.Config().Search.IgnoreFiles[0].Root == "private-root", "redacting a diff changed the applied configuration")
	if logs := c.logs.String(); strings.Contains(logs, "private-") || !strings.Contains(logs, `"diff":[{"field":"search","op":"change"}]`) {
		t.Fatalf("audit log did not scrub search diff: %s", logs)
	}
}

func TestDeviceConfigWithoutEncryptionKeyIsActionable(t *testing.T) {
	f := newFixture(t)
	token, _ := f.create(t, "pc", "PC")
	server := httptest.NewServer(f.manager.Handler())
	t.Cleanup(server.Close)
	c := &configFixture{fixture: f, t: t, managed: tunneltest.NewManaged("/home/pc"), token: token, url: server.URL}
	c.startAgent(t)
	candidate := edit(nil, map[string]any{"env": map[string]any{"TOKEN": map[string]any{"value": configSecret}}})
	w := c.postJSON("/api/devices/pc/config", publishBody(0, candidate, map[string]any{"confirmEscalation": true}), func(r *http.Request) {
		r.Header.Set("Accept-Language", "en")
	})
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "config_encryption_key_required") || !strings.Contains(w.Body.String(), "REMOTE_MCP_SECRET_ENCRYPTION_KEY") {
		t.Fatalf("missing key response: %d %s", w.Code, w.Body.String())
	}
	state, err := f.db.ConfigState(context.Background(), "pc")
	testutil.Requiref(t, err == nil && state.DesiredVersion == 0, "missing key must not publish: state=%+v err=%v", state, err)
}
