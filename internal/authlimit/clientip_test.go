package authlimit_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestTrustedProxyResolverClientIP(t *testing.T) {
	resolver, err := authlimit.NewTrustedProxyResolver([]string{"::ffff:192.0.2.21/120", "2001:db8:1::/48"})
	testutil.NoError(t, err)
	for _, tc := range []struct {
		name, remote, want string
		forwarded          []string
	}{
		{"direct peer ignores headers", "198.51.100.7:1234", "198.51.100.7", []string{"203.0.113.9"}},
		{"trusted multi-line chain", "192.0.2.3:1234", "203.0.113.9", []string{"203.0.113.9, 192.0.2.9", "192.0.2.10"}},
		{"stops at untrusted hop", "192.0.2.3:1234", "198.51.100.7", []string{"203.0.113.1, 198.51.100.7, 192.0.2.10"}},
		{"stops at invalid hop", "192.0.2.3:1234", "192.0.2.10", []string{"203.0.113.1, invalid, 192.0.2.10"}},
		{"ignores oversized chain", "192.0.2.3:1234", "192.0.2.3", []string{strings.Repeat("x", 8193), "203.0.113.9"}},
		{"normalizes mapped IPv4", "[::ffff:192.0.2.3]:1234", "198.51.100.7", []string{"::ffff:198.51.100.7"}},
		{"strips IPv6 zones", "[2001:db8:1::1%eth0]:1234", "2001:db8::2", []string{"2001:db8::2%eth1"}},
		{"unknown direct peer", "invalid", "unknown", []string{"203.0.113.9"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest("POST", "/", nil)
			request.RemoteAddr = tc.remote
			for _, line := range tc.forwarded {
				request.Header.Add("X-Forwarded-For", line)
			}
			if got := resolver.ClientIP(request); got != tc.want {
				t.Fatalf("ClientIP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTrustedProxyResolverRejectsInvalidCIDR(t *testing.T) {
	resolver, err := authlimit.NewTrustedProxyResolver([]string{"127.0.0.0/8", "198.51.100.7"})
	testutil.Require(t, err != nil, "accepted an invalid trusted proxy CIDR")
	testutil.Require(t, !resolver.IsTrusted(authlimit.PeerIP("127.0.0.1:1234")), "invalid configuration left a partially trusted range")
}
