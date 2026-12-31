package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	ConsoleAuthModeProxyHeader = "proxy_header"
	ConsoleAuthModeBuiltin     = "builtin"
	MCPAuthModeOAuthAndPAT     = "oauth_and_pat"
	MCPAuthModePATOnly         = "pat_only"

	DefaultOIDCGroupsClaim   = "groups"
	DefaultOIDCUsernameClaim = "preferred_username"
	DefaultConsoleHeader     = "Remote-User"
	DefaultConsoleSessionTTL = 480
	MinConsoleSessionTTL     = 5
	MaxConsoleSessionTTL     = 10080
	DefaultConsoleIdleTTL    = 60

	DefaultProxySSEMaxAgeMinutes = 15
)

type OAuthConfig struct {
	AccessTokenTTLMinutes  int            `json:"access_token_ttl_minutes,omitempty"`
	AllowedRedirectHosts   []string       `json:"allowed_redirect_hosts,omitempty"`
	AllowLoopbackRedirects bool           `json:"allow_loopback_redirects,omitempty"`
	StaticClients          []StaticClient `json:"static_clients,omitempty"`
	MaxDCRClients          int            `json:"max_dcr_clients,omitempty"`
	DCRRateLimitPerMinute  int            `json:"dcr_rate_limit_per_minute,omitempty"`
}

type StaticClient struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Redirects  []string `json:"redirect_uris"`
	AuthMethod string   `json:"token_endpoint_auth_method"`
	SecretEnv  string   `json:"secret_env"`
	GrantTypes []string `json:"grant_types"`
}

// ConsoleAuthConfig selects one Console authentication mechanism.
type ConsoleAuthConfig struct {
	Mode        string                  `json:"mode"`
	Builtin     *ConsoleBuiltinAuth     `json:"builtin,omitempty"`
	ProxyHeader *ConsoleProxyHeaderAuth `json:"proxy_header,omitempty"`
}

type ConsoleBuiltinAuth struct {
	SessionTTLMinutes  int `json:"session_ttl_minutes,omitempty"`
	SessionIdleMinutes int `json:"session_idle_minutes,omitempty"`
}

type ConsoleProxyHeaderAuth struct {
	Header           string `json:"header,omitempty"`
	SSEMaxAgeMinutes int    `json:"sse_max_age_minutes,omitempty"`
}

// UnmarshalJSON distinguishes omitted settings from explicit null or zero
// without carrying field presence into the validated runtime configuration.
func (c *ConsoleAuthConfig) UnmarshalJSON(data []byte) error {
	wire := struct {
		Mode        string          `json:"mode"`
		Builtin     json.RawMessage `json:"builtin"`
		ProxyHeader json.RawMessage `json:"proxy_header"`
	}{Mode: ConsoleAuthModeBuiltin}
	if err := strictjson.DecodeBytes(data, &wire, strictjson.Options{
		RejectNullFields: []string{"mode", "builtin", "proxy_header"},
	}); err != nil {
		return fmt.Errorf("console_auth: %w", err)
	}
	if wire.Mode == "" {
		return errors.New("console_auth.mode must not be empty")
	}
	next := ConsoleAuthConfig{Mode: wire.Mode}
	if wire.Builtin != nil {
		var builtin struct {
			TTLMinutes  *int `json:"session_ttl_minutes"`
			IdleMinutes *int `json:"session_idle_minutes"`
		}
		if err := strictjson.DecodeBytes(wire.Builtin, &builtin, strictjson.Options{
			RejectNullFields: []string{"session_ttl_minutes", "session_idle_minutes"},
		}); err != nil {
			return fmt.Errorf("console_auth.builtin: %w", err)
		}
		next.Builtin = &ConsoleBuiltinAuth{}
		if builtin.TTLMinutes != nil {
			if *builtin.TTLMinutes == 0 {
				return errors.New("console_auth.builtin.session_ttl_minutes must not be zero")
			}
			next.Builtin.SessionTTLMinutes = *builtin.TTLMinutes
		}
		if builtin.IdleMinutes != nil {
			if *builtin.IdleMinutes == 0 {
				return errors.New("console_auth.builtin.session_idle_minutes must not be zero")
			}
			next.Builtin.SessionIdleMinutes = *builtin.IdleMinutes
		}
	}
	if wire.ProxyHeader != nil {
		next.ProxyHeader = &ConsoleProxyHeaderAuth{Header: DefaultConsoleHeader, SSEMaxAgeMinutes: DefaultProxySSEMaxAgeMinutes}
		if err := strictjson.DecodeBytes(wire.ProxyHeader, next.ProxyHeader, strictjson.Options{
			RejectNullFields: []string{"header", "sse_max_age_minutes"},
		}); err != nil {
			return fmt.Errorf("console_auth.proxy_header: %w", err)
		}
		if next.ProxyHeader.Header == "" {
			return errors.New("console_auth.proxy_header.header must not be empty")
		}
		if next.ProxyHeader.SSEMaxAgeMinutes == 0 {
			return errors.New("console_auth.proxy_header.sse_max_age_minutes must not be zero")
		}
	}
	*c = next
	return nil
}

func (c *HubConfig) validateAuth() error {
	if c.MCPAuthMode == "" {
		c.MCPAuthMode = MCPAuthModeOAuthAndPAT
	}
	switch c.MCPAuthMode {
	case MCPAuthModeOAuthAndPAT:
		if c.OAuth == nil {
			c.OAuth = &OAuthConfig{}
		}
	case MCPAuthModePATOnly:
		if c.OAuth != nil {
			return errors.New("mcp_auth_mode pat_only forbids oauth configuration")
		}
	default:
		return fmt.Errorf("mcp_auth_mode must be oauth_and_pat or pat_only (got %q)", c.MCPAuthMode)
	}

	ca := &c.ConsoleAuth
	if ca.Mode == "" {
		ca.Mode = ConsoleAuthModeBuiltin
	}
	switch ca.Mode {
	case ConsoleAuthModeProxyHeader:
		if ca.Builtin != nil {
			return errors.New("console_auth: proxy_header mode forbids builtin configuration")
		}
		if ca.ProxyHeader == nil {
			ca.ProxyHeader = &ConsoleProxyHeaderAuth{}
		}
		if ca.ProxyHeader.Header == "" {
			ca.ProxyHeader.Header = DefaultConsoleHeader
		}
		if !ValidHTTPHeaderToken(ca.ProxyHeader.Header) {
			return errors.New("console_auth.proxy_header.header must be a valid HTTP header token")
		}
		if ca.ProxyHeader.SSEMaxAgeMinutes == 0 {
			ca.ProxyHeader.SSEMaxAgeMinutes = DefaultProxySSEMaxAgeMinutes
		}
		if ca.ProxyHeader.SSEMaxAgeMinutes < 1 || ca.ProxyHeader.SSEMaxAgeMinutes > MaxConsoleSessionTTL {
			return fmt.Errorf("console_auth.proxy_header.sse_max_age_minutes must be between 1 and %d", MaxConsoleSessionTTL)
		}
	case ConsoleAuthModeBuiltin:
		if ca.ProxyHeader != nil {
			return errors.New("console_auth: builtin mode forbids proxy_header configuration")
		}
		if ca.Builtin == nil {
			ca.Builtin = &ConsoleBuiltinAuth{}
		}
		builtin := ca.Builtin
		if builtin.SessionTTLMinutes == 0 {
			builtin.SessionTTLMinutes = DefaultConsoleSessionTTL
		}
		if builtin.SessionIdleMinutes == 0 {
			builtin.SessionIdleMinutes = min(DefaultConsoleIdleTTL, builtin.SessionTTLMinutes)
		}
		return validateConsoleSessionDurations(builtin.SessionTTLMinutes, builtin.SessionIdleMinutes)
	default:
		return fmt.Errorf("console_auth.mode must be builtin or proxy_header (got %q)", ca.Mode)
	}
	return nil
}

func validateConsoleSessionDurations(ttlMinutes, idleMinutes int) error {
	if ttlMinutes < MinConsoleSessionTTL || ttlMinutes > MaxConsoleSessionTTL {
		return fmt.Errorf("console_auth.builtin.session_ttl_minutes must be between %d and %d", MinConsoleSessionTTL, MaxConsoleSessionTTL)
	}
	if idleMinutes < 1 || idleMinutes > ttlMinutes {
		return fmt.Errorf("console_auth.builtin.session_idle_minutes must be between 1 and %d", ttlMinutes)
	}
	return nil
}

// ValidateOIDCScopes verifies that scopes is non-empty, contains "openid", has
// no duplicates, and contains only valid non-empty ASCII tokens.
func ValidateOIDCScopes(scopes []string) error {
	if len(scopes) == 0 {
		return errors.New("must not be empty")
	}
	if len(scopes) > 64 {
		return errors.New("too many scopes")
	}
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		if !validPrintableASCII(scope, 128) {
			return errors.New("each scope must be a non-empty printable ASCII token without whitespace")
		}
		if seen[scope] {
			return fmt.Errorf("duplicate scope %q", scope)
		}
		seen[scope] = true
	}
	if !seen["openid"] {
		return errors.New("must include \"openid\"")
	}
	return nil
}

// ValidClaimPath reports whether path is a dot-separated sequence of non-empty
// safe claim segments (e.g., "groups" or "realm_access.roles").
func ValidClaimPath(path string) bool {
	if path == "" || len(path) > 256 {
		return false
	}
	segments := strings.Split(path, ".")
	return len(segments) <= 16 && !slices.ContainsFunc(segments, func(seg string) bool {
		return !validPrintableASCII(seg, 128)
	})
}

var headerToken = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
var username = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// ValidHTTPHeaderToken reports whether s is a valid RFC 9110 HTTP header token.
func ValidHTTPHeaderToken(s string) bool {
	return headerToken.MatchString(s)
}

// NormalizeUsername validates an ASCII username and returns its case-folded form.
func NormalizeUsername(s string) (string, error) {
	if len(s) == 0 || len(s) > 64 {
		return "", errors.New("username must be 1 to 64 ASCII characters")
	}
	if !username.MatchString(s) {
		return "", errors.New("username must start and end with an ASCII letter or digit and contain only letters, digits, dot, underscore, or hyphen")
	}
	return strings.ToLower(s), nil
}

func validPrintableASCII(s string, maxLen int) bool {
	return len(s) > 0 && len(s) <= maxLen && !strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x21 || r > 0x7e
	})
}
