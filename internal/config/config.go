// Package config loads the explicit runtime configuration without storing secrets.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

type AgentConfig struct {
	DeviceID string `json:"device_id"`
	HubWSURL string `json:"hub_ws_url"`
	TokenEnv string `json:"token_env"`
	ManagedConfig
	LocalRestrictions     *LocalRestrictions `json:"local_restrictions,omitempty"`
	Capabilities          []CapabilityConfig `json:"capabilities,omitempty"`
	ReleaseVerifyKeys     []string           `json:"release_verify_keys,omitempty"`
	AllowedReleaseOrigins []string           `json:"allowed_release_origins,omitempty"`
	MemoryLimitMiB        int                `json:"memory_limit_mib,omitempty"`
	Path                  string             `json:"-"`
}

type HubConfig struct {
	Listen                    ListenConfig      `json:"listen"`
	PublicURL                 string            `json:"public_url"`
	ConsoleOrigin             string            `json:"console_origin"`
	AgentWSURL                string            `json:"agent_ws_url,omitempty"`
	AgentReleaseBaseURL       string            `json:"agent_release_base_url,omitempty"`
	AgentReleaseVerifyKeys    []string          `json:"agent_release_verify_keys,omitempty"`
	AllowedOrigins            []string          `json:"allowed_origins,omitempty"`
	TrustedProxyCIDRs         []string          `json:"trusted_proxy_cidrs,omitempty"`
	AllowInsecureLoopback     bool              `json:"allow_insecure_loopback,omitempty"`
	AllowPrivateOIDCEndpoints bool              `json:"allow_private_oidc_endpoints,omitempty"`
	MCPAuthMode               string            `json:"mcp_auth_mode"`
	OAuth                     *OAuthConfig      `json:"oauth,omitempty"`
	ConsoleAuth               ConsoleAuthConfig `json:"console_auth"`
	Jobs                      JobConfig         `json:"jobs"`
	Redaction                 RedactionConfig   `json:"redaction"`
	Telemetry                 TelemetryConfig   `json:"telemetry"`
	Path                      string            `json:"-"`
}

type ListenConfig struct {
	Public  string `json:"public"`
	Agent   string `json:"agent"`
	Admin   string `json:"admin"`
	Console string `json:"console"`
}

const maxConfigBytes = 1 << 20

func loadConfig(path string, read func(string) ([]byte, error), dst any, opts strictjson.Options) (string, error) {
	if path == "" {
		return "", errors.New("-config is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve config: %w", err)
	}
	data, err := read(abs)
	if err != nil {
		return "", err
	}
	if err := strictjson.DecodeBytes(data, dst, opts); err != nil {
		return "", fmt.Errorf("decode config: %w", err)
	}
	return abs, nil
}

func readConfigFile(f *os.File) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if len(data) > maxConfigBytes {
		return nil, errors.New("config exceeds 1 MiB")
	}
	return data, nil
}

func validateListen(addr string, internal bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return errors.New("expected host:port")
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return errors.New("invalid port")
	}
	if internal && host != "" && host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || (!ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified()) {
			return errors.New("internal listener must bind a loopback, private, or wildcard IP")
		}
	}
	return nil
}

// Validate applies Hub defaults and checks the configuration for startup.
func (c *HubConfig) Validate() error {
	for _, listener := range []struct {
		name, fallback string
		addr           *string
		internal       bool
	}{
		{"listen.public", "127.0.0.1:8080", &c.Listen.Public, false},
		{"listen.agent", "127.0.0.1:8081", &c.Listen.Agent, true},
		{"listen.admin", "127.0.0.1:8082", &c.Listen.Admin, true},
		{"listen.console", "127.0.0.1:8083", &c.Listen.Console, true},
	} {
		if *listener.addr == "" {
			*listener.addr = listener.fallback
		}
		if err := validateListen(*listener.addr, listener.internal); err != nil {
			return fmt.Errorf("%s: %w", listener.name, err)
		}
	}
	if err := c.validateAuth(); err != nil {
		return err
	}
	if err := c.Jobs.validate(); err != nil {
		return err
	}
	if err := c.Telemetry.Validate(); err != nil {
		return err
	}
	if err := c.Redaction.Validate(); err != nil {
		return err
	}
	if _, err := authlimit.NewTrustedProxyResolver(c.TrustedProxyCIDRs); err != nil {
		return fmt.Errorf("trusted_proxy_cidrs: %w", err)
	}
	if c.ConsoleAuth.Mode == ConsoleAuthModeProxyHeader && len(c.TrustedProxyCIDRs) == 0 {
		host, _, _ := net.SplitHostPort(c.Listen.Console)
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return errors.New("console_auth proxy_header mode on a non-loopback listener requires trusted_proxy_cidrs")
		}
	}
	if _, err := httpOriginHost("public_url", c.PublicURL, c.AllowInsecureLoopback); err != nil {
		return err
	}
	for _, origin := range c.AllowedOrigins {
		if !ValidMCPOrigin(origin) {
			return errors.New("allowed_origins entries must be exact HTTP or HTTPS origins without a path")
		}
	}
	if _, err := ConsoleOriginHost(c.ConsoleOrigin, c.AllowInsecureLoopback); err != nil {
		return err
	}
	if c.AgentWSURL != "" {
		if err := validateAgentConnectURL("agent_ws_url", c.AgentWSURL); err != nil {
			return err
		}
	}
	if err := agentrelease.ValidateSourceURL(c.AgentReleaseBaseURL); err != nil {
		return fmt.Errorf("agent_release_base_url: %w", err)
	}
	if _, err := agentrelease.NewVerifier(c.AgentReleaseVerifyKeys); err != nil {
		return fmt.Errorf("agent_release_verify_keys: %w", err)
	}
	return nil
}

// ConsoleOriginHost returns the same normalized host and non-default port
// used by the Console's browser-origin check.
func ConsoleOriginHost(raw string, allowInsecureLoopback bool) (string, error) {
	return httpOriginHost("console_origin", raw, allowInsecureLoopback)
}

// ValidMCPOrigin checks that the configured value can match a browser Origin.
func ValidMCPOrigin(raw string) bool {
	return browserOrigin(raw) != nil
}

// BrowserOriginsEqual compares the scheme, host, and effective port of two
// HTTP origins. Protocol identifiers keep their configured spelling.
func BrowserOriginsEqual(origin, configured string) bool {
	actual, expected := browserOrigin(origin), browserOrigin(configured)
	return actual != nil && expected != nil && actual.Scheme == expected.Scheme && actual.Host == expected.Host
}

// Validate and normalize in one place so every accepted origin can match itself.
func browserOrigin(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || raw != u.Scheme+"://"+u.Host ||
		strings.ContainsAny(raw, "\r\n\t #?*") || !normalizeAuthority(u) {
		return nil
	}
	return u
}

func normalizeAuthority(u *url.URL) bool {
	if u.Hostname() == "" || u.User != nil || u.Opaque != "" || strings.HasSuffix(u.Host, ":") || strings.ContainsRune(u.Host, '*') {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return false
		}
		host = "[" + addr.String() + "]"
	} else if strings.ContainsAny(host, ":[],") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 && (u.Scheme == "ws" || u.Scheme == "wss") {
			return false
		}
		if !(u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80) {
			host += ":" + strconv.FormatUint(n, 10)
		}
	}
	u.Host = host
	return true
}

func httpOriginHost(field, raw string, allowInsecureLoopback bool) (string, error) {
	u := browserOrigin(raw)
	if u == nil {
		return "", fmt.Errorf("%s must be an exact absolute origin without a path", field)
	}
	if u.Scheme == "https" {
		return u.Host, nil
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "http" && allowInsecureLoopback &&
		(strings.EqualFold(u.Hostname(), "localhost") || ip != nil && ip.IsLoopback()) {
		return u.Host, nil
	}
	return "", fmt.Errorf("%s requires HTTPS; loopback HTTP needs allow_insecure_loopback", field)
}

// Validate checks the Agent settings and verifies the isolation of its local
// configuration and state from the configured workspace and file tool roots.
func (c *AgentConfig) Validate() error {
	if err := c.validateAgentSettings(); err != nil {
		return err
	}
	stateDir := filepath.Dir(agentconfig.Path(c.Path, c.DeviceID))
	return ValidateHost(c.StartupManaged(), c.LocalRestrictions, HostIsolation{
		Isolated: []string{c.Path, stateDir}, Capabilities: CapabilityConfigPaths(c.Capabilities),
	})
}

// validateAgentSettings checks everything that does not require the startup
// workspace to exist. A saved managed configuration can replace that workspace.
func (c *AgentConfig) validateAgentSettings() error {
	if !device.ValidDeviceID(c.DeviceID) || !device.ValidEnvName(c.TokenEnv) {
		return errors.New("device_id and token_env are required and must be valid")
	}
	if device.HasEnvPrefix(c.TokenEnv, device.ReservedEnvPrefixAgentReleaseSigning) {
		return errors.New("token_env must not name an Agent release signing variable")
	}
	if c.MemoryLimitMiB > 0 && (c.MemoryLimitMiB < 32 || c.MemoryLimitMiB > 4096) {
		return errors.New("memory_limit_mib must be zero, negative, or between 32 and 4096")
	}
	if err := validateAgentConnectURL("hub_ws_url", c.HubWSURL); err != nil {
		return err
	}
	if _, err := agentrelease.NewVerifier(c.ReleaseVerifyKeys); err != nil {
		return fmt.Errorf("release_verify_keys: %w", err)
	}
	if _, err := agentrelease.ParseAllowedOrigins(c.AllowedReleaseOrigins); err != nil {
		return fmt.Errorf("allowed_release_origins: %w", err)
	}
	if err := c.ManagedConfig.Validate(); err != nil {
		return err
	}
	managed := c.StartupManaged()
	windows := device.IsWindowsHostPath(managed.Workspace)
	if windows != (runtime.GOOS == "windows") {
		return errors.New("workspace path style does not match this host")
	}
	if err := ValidateManagedForPlatform(c.ManagedConfig, runtime.GOOS); err != nil {
		return err
	}
	if err := c.LocalRestrictions.Validate(windows); err != nil {
		return err
	}
	if err := c.LocalRestrictions.CheckManagedForPlatform(managed, runtime.GOOS); err != nil {
		return err
	}
	if err := validateAgentTokenEnv(managed, c.TokenEnv, windows); err != nil {
		return err
	}
	return ValidateCapabilities(c.Capabilities, c.TokenEnv, windows)
}

func validateAgentTokenEnv(managed ManagedConfig, tokenEnv string, windows bool) error {
	matches := func(name string) bool { return name == tokenEnv || windows && strings.EqualFold(name, tokenEnv) }
	for name := range managed.Terminal.Env {
		if matches(name) {
			return errors.New("terminal.env must not override the Agent token variable")
		}
	}
	for _, ref := range managed.EnvRefNames() {
		if matches(ref) {
			return errors.New("terminal.env must not reference the Agent token variable")
		}
	}
	return nil
}

// StartupManaged returns the normalized startup configuration for this Agent.
func (c *AgentConfig) StartupManaged() ManagedConfig { return c.ManagedConfig.Normalize() }

func validateAgentConnectURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !normalizeAuthority(u) || u.Path != "/agent/connect" ||
		u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.ContainsRune(raw, '#') {
		return fmt.Errorf("%s must be an absolute WebSocket URL ending in /agent/connect", field)
	}
	if u.Scheme == "wss" {
		return nil
	}
	if u.Scheme != "ws" {
		return fmt.Errorf("%s must use ws or wss", field)
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if !strings.EqualFold(host, "localhost") && (ip == nil || (!ip.IsLoopback() && !ip.IsPrivate())) {
		return fmt.Errorf("%s: plaintext ws requires localhost or a private IP address", field)
	}
	return nil
}

func resolvedPath(path string) (string, error) {
	return hostfs.ResolvePath(path, os.Lstat)
}

func inside(parent, path string) bool {
	return device.PathWithinFold(device.CleanHostPath(parent), device.CleanHostPath(path), device.CaseFoldPlatform(runtime.GOOS))
}

func resolveDirectory(field, path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s must be an absolute directory: %q", field, path)
	}
	if runtime.GOOS == "windows" && !device.IsWindowsHostPath(path) {
		return "", fmt.Errorf("%s must be a local drive-qualified directory: %q", field, path)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolve %s %q: %w", field, path, err)
	}
	if runtime.GOOS == "windows" && !device.IsWindowsHostPath(resolved) {
		return "", fmt.Errorf("%s must resolve to a local drive-qualified directory: %q", field, path)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%s must be an existing directory: %q", field, path)
	}
	return resolved, nil
}
