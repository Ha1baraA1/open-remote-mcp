package console

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type failingConfigBody struct{}

func (failingConfigBody) Read([]byte) (int, error) { return 0, errors.New("connection interrupted") }
func (failingConfigBody) Close() error             { return nil }

func TestConfigJSONReadErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   io.ReadCloser
		status int
		code   string
	}{
		{"too large", io.NopCloser(strings.NewReader(strings.Repeat("x", maxConfigBody+1))), http.StatusRequestEntityTooLarge, "payload_too_large"},
		{"interrupted", failingConfigBody{}, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", tc.body)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			if readConfigJSON(w, r, &publishBody{}) || w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestConfigProblemsScrubAllText(t *testing.T) {
	redactor, err := config.NewRedactor(config.RedactionConfig{ExtraPatterns: []string{"private-marker"}})
	testutil.NoError(t, err)
	s := &Server{redactor: redactor}
	fields := config.ValidationError{{Field: "terminal.env.private-marker", Message: "bad private-marker", Code: config.CodeRequired}}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	w := httptest.NewRecorder()
	s.writeConfigError(w, r, fields)
	if w.Code != http.StatusUnprocessableEntity || strings.Contains(w.Body.String(), "private-marker") || !strings.Contains(w.Body.String(), "[redacted]") {
		t.Fatalf("field problem was not scrubbed: %d %s", w.Code, w.Body.String())
	}
	testutil.Require(t, fields[0].Field == "terminal.env.private-marker", "scrubbing mutated the validation error")
}

func TestShellCapabilitiesUseAgentPathRules(t *testing.T) {
	for _, tc := range []struct {
		name, workspace, platform, configured, discovered string
		allowed                                           bool
	}{
		{"offline windows Unicode", `C:\Users\pc`, "", `C:\TOOLS\Shell.exe`, `c:\tools\ſhell.exe`, true},
		{"linux case sensitive", "/home/pc", "linux", "/bin/SH", "/bin/sh", false},
		{"darwin case folded with report", "/Users/alice/dev", "darwin", "/BIN/ZSH", "/bin/zsh", true},
		{"darwin case folded offline", "", "darwin", "/opt/homebrew/bin/ZSH", "/opt/homebrew/bin/zsh", true},
		{"no report fallback", "", "windows", `C:\TOOLS\Shell.exe`, `c:\tools\ſhell.exe`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := tunnelhub.ConfigSnapshot{
				Platform: tc.platform, LocalRestrictions: &config.LocalRestrictions{Shells: []string{tc.configured}},
				Capabilities: &proto.AgentCapabilities{Shells: []device.Shell{{Path: tc.discovered, Family: "shell", Source: "path", Supported: false}}},
			}
			if tc.workspace != "" {
				snap.Reported = &config.ReportedConfig{Workspace: tc.workspace}
			}
			shell := shellCapabilities(snap)[0]
			if shell.Allowed != tc.allowed || shell.Supported || shell.Path != tc.discovered || shell.Source != "path" {
				t.Fatalf("shell capability = %+v", shell)
			}
		})
	}
}

func TestDeviceConfigActionableErrors(t *testing.T) {
	for _, tc := range []struct {
		err      error
		code     string
		status   int
		contains string
	}{
		{proto.ErrConfigBusy, "config_busy", http.StatusConflict, "in progress"},
		{store.ErrConfigEncryptionKeyRequired, "config_encryption_key_required", http.StatusServiceUnavailable, "REMOTE_MCP_SECRET_ENCRYPTION_KEY"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Header.Set("Accept-Language", "en")
			w := httptest.NewRecorder()
			code := (&Server{}).writeConfigError(w, r, fmt.Errorf("wrapped: %w", tc.err))
			if code != tc.code || w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) || !strings.Contains(w.Body.String(), tc.contains) {
				t.Fatalf("mapped error: status=%d code=%s body=%s", w.Code, code, w.Body.String())
			}
		})
	}
}
