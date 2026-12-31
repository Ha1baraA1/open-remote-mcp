package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestLoadHubChecksResolvedFilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hub.json")
	target := filepath.Join(dir, "configmap", "hub.json")
	testutil.NoError(t, os.Mkdir(filepath.Dir(target), 0700))
	testutil.NoError(t, os.WriteFile(target, []byte("{"+hubOrigins+"}"), 0444))
	testutil.NoError(t, os.Symlink(target, path))
	c, err := LoadHub(path)
	testutil.Requiref(t, err == nil && c.PublicURL == "https://mcp.example.com" && c.Path == target, "load projected config: %+v, %v", c, err)
	for _, mode := range []os.FileMode{0664, 0646} {
		testutil.NoError(t, os.Chmod(target, mode))
		if _, err := LoadHub(path); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Fatalf("load config with mode %o: %v", mode, err)
		}
	}
}

const hubOrigins = `"public_url":"https://mcp.example.com","console_origin":"https://console.example.com"`

func TestLoadHubV2Authentication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.json")
	for _, tc := range []struct {
		name  string
		extra string
		want  string
	}{
		{name: "builtin defaults"},
		{name: "proxy and PAT", extra: `,"mcp_auth_mode":"pat_only","console_auth":{"mode":"proxy_header","proxy_header":{}}`},
		{name: "proxy with SSE age", extra: `,"console_auth":{"mode":"proxy_header","proxy_header":{"sse_max_age_minutes":2}}`},
		{name: "builtin with shorter TTL", extra: `,"console_auth":{"builtin":{"session_ttl_minutes":30}}`},
		{name: "wrong branch", extra: `,"console_auth":{"mode":"proxy_header","builtin":{}}`, want: "forbids builtin"},
		{name: "wrong branch even empty", extra: `,"console_auth":{"mode":"builtin","proxy_header":{}}`, want: "forbids proxy_header"},
		{name: "PAT with OAuth settings", extra: `,"mcp_auth_mode":"pat_only","oauth":{"static_clients":[]}`, want: "forbids oauth"},
		{name: "null auth", extra: `,"console_auth":null`, want: "must not be null"},
		{name: "null MCP mode", extra: `,"mcp_auth_mode":null`, want: "must not be null"},
		{name: "empty MCP mode", extra: `,"mcp_auth_mode":""`, want: "must not be empty"},
		{name: "null Console mode", extra: `,"console_auth":{"mode":null}`, want: "must not be null"},
		{name: "empty Console mode", extra: `,"console_auth":{"mode":""}`, want: "must not be empty"},
		{name: "null builtin TTL", extra: `,"console_auth":{"builtin":{"session_ttl_minutes":null}}`, want: "must not be null"},
		{name: "zero builtin TTL", extra: `,"console_auth":{"builtin":{"session_ttl_minutes":0}}`, want: "must not be zero"},
		{name: "zero builtin idle TTL", extra: `,"console_auth":{"builtin":{"session_idle_minutes":0}}`, want: "must not be zero"},
		{name: "empty proxy header", extra: `,"console_auth":{"mode":"proxy_header","proxy_header":{"header":""}}`, want: "must not be empty"},
		{name: "null proxy SSE age", extra: `,"console_auth":{"mode":"proxy_header","proxy_header":{"sse_max_age_minutes":null}}`, want: "must not be null"},
		{name: "zero proxy SSE age", extra: `,"console_auth":{"mode":"proxy_header","proxy_header":{"sse_max_age_minutes":0}}`, want: "must not be zero"},
		{name: "negative proxy SSE age", extra: `,"console_auth":{"mode":"proxy_header","proxy_header":{"sse_max_age_minutes":-1}}`, want: "must be between"},
		{name: "oversized proxy SSE age", extra: `,"console_auth":{"mode":"proxy_header","proxy_header":{"sse_max_age_minutes":10081}}`, want: "must be between"},
		{name: "legacy Console field", extra: `,"console_auth":{"header":"Remote-User"}`, want: "unknown field"},
		{name: "legacy OAuth signing key", extra: `,"oauth":{"signing_key_id":"test"}`, want: "unknown field"},
		{name: "legacy OAuth verification keys", extra: `,"oauth":{"verification_keys":{}}`, want: "unknown field"},
		{name: "legacy static OIDC", extra: `,"oidc_issuer":"https://idp.example.com"`, want: "unknown field"},
		{name: "duplicate MCP mode", extra: `,"mcp_auth_mode":"pat_only","MCP_AUTH_MODE":"oauth_and_pat"`, want: "duplicate JSON field"},
		{name: "duplicate Console mode", extra: `,"console_auth":{"mode":"proxy_header","MODE":"builtin"}`, want: "duplicate JSON field"},
		{name: "duplicate builtin TTL", extra: `,"console_auth":{"builtin":{"session_ttl_minutes":30,"SESSION_TTL_MINUTES":35}}`, want: "duplicate JSON field"},
		{name: "Agent field", extra: `,"hub_ws_url":"wss://agent.example.com/agent/connect"`, want: "unknown field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutil.NoError(t, os.WriteFile(path, []byte("{"+hubOrigins+tc.extra+"}"), 0600))
			c, err := LoadHub(path)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("LoadHub: got %v, want %q", err, tc.want)
				}
				return
			}
			testutil.NoError(t, err)
			switch tc.name {
			case "builtin defaults":
				if c.OAuth == nil || c.ConsoleAuth.Builtin.SessionTTLMinutes != 480 || c.ConsoleAuth.ProxyHeader != nil {
					t.Fatalf("default authentication: %+v", c.ConsoleAuth)
				}
			case "proxy and PAT":
				if c.OAuth != nil || c.ConsoleAuth.Builtin != nil || c.ConsoleAuth.ProxyHeader.Header != DefaultConsoleHeader ||
					c.ConsoleAuth.ProxyHeader.SSEMaxAgeMinutes != DefaultProxySSEMaxAgeMinutes {
					t.Fatalf("proxy authentication: %+v", c.ConsoleAuth)
				}
			case "proxy with SSE age":
				if c.ConsoleAuth.ProxyHeader.SSEMaxAgeMinutes != 2 {
					t.Fatalf("configured SSE age: %+v", c.ConsoleAuth.ProxyHeader)
				}
			case "builtin with shorter TTL":
				if c.ConsoleAuth.Builtin.SessionIdleMinutes != 30 {
					t.Fatalf("shorter TTL should set the idle default: %+v", c.ConsoleAuth.Builtin)
				}
			}
		})
	}
}

func TestLoadHubWorkflowConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.json")
	for _, tc := range []struct {
		name, extra, want string
		timeout, approval int
	}{
		{name: "defaults", timeout: 600, approval: 1800},
		{name: "reduced execution limit", extra: `,"jobs":{"max_timeout_seconds":20},"telemetry":{"otlp_endpoint":"http://collector:4318"}`, timeout: 20, approval: 1800},
		{name: "maximum approval deadline", extra: `,"jobs":{"default_approval_ttl_seconds":86400}`, timeout: 600, approval: 86400},
		{name: "excess approval deadline", extra: `,"jobs":{"default_approval_ttl_seconds":86401}`, want: "jobs.default_approval_ttl_seconds"},
		{name: "oversized arguments", extra: `,"jobs":{"max_args_bytes":4194305}`, want: "jobs.max_args_bytes"},
		{name: "excess Agent slots", extra: `,"jobs":{"max_jobs_per_device":9}`, want: "jobs.max_jobs_per_device"},
		{name: "negative job retention", extra: `,"jobs":{"retention_days":-1}`, want: "jobs.retention_days"},
		{name: "inconsistent timeout", extra: `,"jobs":{"default_timeout_seconds":20,"max_timeout_seconds":10}`, want: "jobs.default_timeout_seconds"},
		{name: "endpoint credentials", extra: `,"telemetry":{"otlp_endpoint":"https://credential@collector:4318"}`, want: "telemetry.otlp_endpoint"},
		{name: "endpoint service port", extra: `,"telemetry":{"otlp_endpoint":"https://collector:http"}`, want: "telemetry.otlp_endpoint"},
		{name: "invalid service name", extra: `,"telemetry":{"service_name":"invalid service"}`, want: "telemetry.service_name"},
		{name: "insecure release source", extra: `,"agent_release_base_url":"http://releases.example.com/mcp"`, want: "agent_release_base_url"},
		{name: "invalid release key", extra: `,"agent_release_verify_keys":["not-a-key"]`, want: "agent_release_verify_keys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutil.NoError(t, os.WriteFile(path, []byte("{"+hubOrigins+tc.extra+"}"), 0600))
			c, err := LoadHub(path)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("LoadHub: got %v, want %q", err, tc.want)
				}
				return
			}
			testutil.NoError(t, err)
			if c.Jobs.DefaultApprovalTTLSeconds != tc.approval {
				t.Fatalf("approval deadline: got %d, want %d", c.Jobs.DefaultApprovalTTLSeconds, tc.approval)
			}
			if c.Jobs.MaxJobsPerDevice != 8 || c.Jobs.DefaultTimeoutSeconds != tc.timeout ||
				c.Jobs.MaxArgsBytes != 4<<20 || c.Telemetry.ServiceName != "ha1bara-remote-mcp-hub" {
				t.Fatalf("unexpected workflow configuration: %+v, %+v", c.Jobs, c.Telemetry)
			}
		})
	}
}
