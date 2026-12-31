package config

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestHubAuthDefaultsAndValidation(t *testing.T) {
	base := HubConfig{PublicURL: "https://mcp.example.com", ConsoleOrigin: "https://console.example.com"}
	c := base
	testutil.NoError(t, c.Validate())
	if c.MCPAuthMode != MCPAuthModeOAuthAndPAT || c.OAuth == nil || c.ConsoleAuth.Mode != ConsoleAuthModeBuiltin ||
		c.ConsoleAuth.Builtin == nil || c.ConsoleAuth.Builtin.SessionTTLMinutes != 480 || c.ConsoleAuth.Builtin.SessionIdleMinutes != 60 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	c = base
	c.ConsoleAuth.Builtin = &ConsoleBuiltinAuth{SessionTTLMinutes: 30}
	if err := c.Validate(); err != nil || c.ConsoleAuth.Builtin.SessionIdleMinutes != 30 {
		t.Fatalf("short TTL defaults: %+v, %v", c.ConsoleAuth, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*HubConfig)
	}{
		{"invalid MCP mode", func(c *HubConfig) { c.MCPAuthMode = "oauth" }},
		{"invalid Console mode", func(c *HubConfig) { c.ConsoleAuth.Mode = "local" }},
		{"builtin proxy options", func(c *HubConfig) { c.ConsoleAuth.ProxyHeader = &ConsoleProxyHeaderAuth{} }},
		{"builtin short TTL", func(c *HubConfig) { c.ConsoleAuth.Builtin = &ConsoleBuiltinAuth{SessionTTLMinutes: 4} }},
		{"builtin long TTL", func(c *HubConfig) { c.ConsoleAuth.Builtin = &ConsoleBuiltinAuth{SessionTTLMinutes: 10081} }},
		{"idle over TTL", func(c *HubConfig) {
			c.ConsoleAuth.Builtin = &ConsoleBuiltinAuth{SessionTTLMinutes: 30, SessionIdleMinutes: 31}
		}},
		{"proxy builtin options", func(c *HubConfig) {
			c.ConsoleAuth = ConsoleAuthConfig{Mode: ConsoleAuthModeProxyHeader, Builtin: &ConsoleBuiltinAuth{}}
		}},
		{"proxy invalid header", func(c *HubConfig) {
			c.ConsoleAuth = ConsoleAuthConfig{Mode: ConsoleAuthModeProxyHeader, ProxyHeader: &ConsoleProxyHeaderAuth{Header: "Bad Header"}}
		}},
		{"PAT with OAuth settings", func(c *HubConfig) { c.MCPAuthMode, c.OAuth = MCPAuthModePATOnly, &OAuthConfig{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.change(&c)
			testutil.Require(t, c.Validate() != nil, "accepted invalid configuration")
		})
	}
}

func TestHubProxyHeaderListenerTrust(t *testing.T) {
	for _, tc := range []struct {
		listen string
		cidrs  []string
		mode   string
		valid  bool
	}{
		{"127.0.0.1:8083", nil, ConsoleAuthModeProxyHeader, true},
		{"[::1]:8083", nil, ConsoleAuthModeProxyHeader, true},
		{"0.0.0.0:8083", nil, ConsoleAuthModeProxyHeader, false},
		{":8083", nil, ConsoleAuthModeProxyHeader, false},
		{"0.0.0.0:8083", []string{"10.1.0.0/16"}, ConsoleAuthModeProxyHeader, true},
		{"0.0.0.0:8083", []string{"invalid"}, ConsoleAuthModeProxyHeader, false},
		{"0.0.0.0:8083", nil, ConsoleAuthModeBuiltin, true},
	} {
		c := HubConfig{
			PublicURL: "https://mcp.example.com", ConsoleOrigin: "https://console.example.com",
			Listen: ListenConfig{Console: tc.listen}, TrustedProxyCIDRs: tc.cidrs, ConsoleAuth: ConsoleAuthConfig{Mode: tc.mode},
		}
		if err := c.Validate(); (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.listen, err)
		}
	}
}

func TestNormalizeUsernameAndPassword(t *testing.T) {
	for input, want := range map[string]string{"Admin": "admin", "a": "a", "User.Name_1-X": "user.name_1-x", strings.Repeat("a", 64): strings.Repeat("a", 64)} {
		if got, err := NormalizeUsername(input); err != nil || got != want {
			t.Errorf("NormalizeUsername(%q) = %q, %v", input, got, err)
		}
	}
	for _, bad := range []string{"", ".test", "test-", "test space", "é", "a/b", strings.Repeat("a", 65)} {
		if _, err := NormalizeUsername(bad); err == nil {
			t.Errorf("accepted username %q", bad)
		}
	}
	for _, bad := range []string{"short", strings.Repeat("x", 1025), "password\x00more"} {
		if ValidatePassword(bad) == nil {
			t.Errorf("accepted invalid password length or NUL")
		}
	}
	for _, valid := range []string{strings.Repeat("a", 12), strings.Repeat("a", 1024)} {
		if err := ValidatePassword(valid); err != nil {
			t.Errorf("valid password: %v", err)
		}
	}
}

func TestPasswordHashRoundTripAndSlotCancellation(t *testing.T) {
	encoded, err := HashPasswordWithIterations("correct-horse-battery-staple", MinPasswordIterations)
	testutil.Requiref(t, err == nil && strings.HasPrefix(encoded, "$pbkdf2-sha256$i=100000$"), "hash: %v", err)
	parsed, err := ParsePasswordHash(encoded)
	if err != nil || !parsed.Verify("correct-horse-battery-staple") || parsed.Verify("wrong-password") || parsed.Verify("") {
		t.Fatalf("password round trip failed: %v", err)
	}
	for range cap(passwordSlots) {
		passwordSlots <- struct{}{}
	}
	defer func() {
		for range cap(passwordSlots) {
			<-passwordSlots
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := HashPasswordContext(ctx, "correct-horse-battery-staple"); err != context.Canceled {
		t.Fatalf("hash cancellation: %v", err)
	}
	if _, err := parsed.VerifyContext(ctx, "correct-horse-battery-staple"); err != context.Canceled {
		t.Fatalf("verify cancellation: %v", err)
	}
	goodSalt := base64.StdEncoding.EncodeToString(make([]byte, 16))
	goodHash := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, bad := range []string{"", "$argon2id$i=100000$" + goodSalt + "$" + goodHash, "$pbkdf2-sha256$i=99999$" + goodSalt + "$" + goodHash} {
		if _, err := ParsePasswordHash(bad); err == nil {
			t.Fatal("accepted invalid encoded password")
		}
	}
}
