package apitest

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

func TestDeviceConfigPageDirectNavigation(t *testing.T) {
	f := newFixture(t)
	w := f.request(http.MethodGet, "/devices/config/pc", nil)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(w.Body.String(), `id="root"`) {
		t.Fatalf("direct configuration page: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	if w := f.request(http.MethodGet, "/devices/config/pc/extra", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unexpected nested route: %d", w.Code)
	}
}

func TestDeviceTemplateLoadsAsAgentConfig(t *testing.T) {
	f := newFixture(t)
	created := f.json(http.MethodPost, "/api/devices", map[string]string{"id": "pc"})
	secretPath := decodeJSON[struct{ SecretPath string }](t, created, http.StatusCreated).SecretPath
	reveal := f.json(http.MethodPost, revealAPIPath(t, secretPath), struct{}{})
	secret := decodeJSON[secretResponse](t, reveal, http.StatusOK)
	var fields map[string]any
	testutil.NoError(t, json.Unmarshal([]byte(secret.Config), &fields))
	dir := t.TempDir()
	workspace := filepath.Join(dir, "workspace")
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	fields["workspace"] = workspace
	raw, err := json.Marshal(fields)
	testutil.NoError(t, err)
	path := filepath.Join(dir, "agent.json")
	testutil.NoError(t, os.WriteFile(path, raw, 0600))
	_, err = config.LoadAgent(path)
	testutil.Requiref(t, err == nil, "load generated configuration: %v", err)
}

func TestLinuxConfigEnvNamesPreserveCase(t *testing.T) {
	c := newConfigFixture(t, nil)
	env := map[string]any{"env": map[string]any{
		"http_proxy": map[string]any{"value": "lower"},
		"HTTP_PROXY": map[string]any{"value": "upper"},
		"__proto__":  map[string]any{"value": "ordinary-name"},
	}}
	w := c.postJSON("/api/devices/pc/config", publishBody(0, edit(nil, env), map[string]any{"confirmEscalation": true}))
	result := decodeJSON[outcome](t, w, http.StatusOK)
	testutil.Requiref(t, result.Status == "applied", "publish result: %+v", result)
	got := c.managed.Config().Terminal.Env
	if got["http_proxy"] != "lower" || got["HTTP_PROXY"] != "upper" || got["__proto__"] != "ordinary-name" {
		t.Fatalf("environment names or values changed: %v", got)
	}
}

func TestLinuxConfigAdoptNamesPreserveCase(t *testing.T) {
	c := newConfigFixture(t, func(m *tunneltest.Managed) {
		m.SetState(proto.ManagedAbsent, 0, config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{
			Env: map[string]string{"http_proxy": "lower", "HTTP_PROXY": "upper"},
		}})
	})
	w := c.postJSON("/api/devices/pc/config/adopt", map[string]any{
		"expectedVersion": 0, "secrets": map[string]string{"http_proxy": "lower", "HTTP_PROXY": "upper"},
		"confirmEscalation": true,
	})
	result := decodeJSON[outcome](t, w, http.StatusOK)
	testutil.Requiref(t, result.Status == "applied", "adopt result: %+v", result)
	got := c.managed.Config().Terminal.Env
	testutil.Requiref(t, got["http_proxy"] == "lower" && got["HTTP_PROXY"] == "upper", "adopted environment names or values changed: %v", got)
}
