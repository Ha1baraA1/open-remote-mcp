package oidc

import (
	"cmp"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/autoreview"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestGuardRejectsUnsafeDestinations(t *testing.T) {
	cases := []struct {
		url     string
		private bool
		blocked bool
	}{
		{"https://8.8.8.8", false, false},
		{"http://8.8.8.8", true, true},
		{"https://127.0.0.1", false, true},
		{"http://127.0.0.1", true, false},
		{"https://10.1.2.3", true, false},
		{"https://169.254.169.254", true, true},
		{"https://169.254.170.2", true, true},
		{"https://100.100.100.200", true, true},
		{"https://[fd00:ec2::23]", true, true},
		{"https://[64:ff9b::a9fe:a9fe]", true, true},
		{"https://user:password@8.8.8.8/", false, true},
		{"https://8.8.8.8/#secret", false, true},
		{"https://127.0.0.1:0009000", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			g := newGuardedClient(tc.private, []string{":9000"}, nil)
			err := g.validateURL(context.Background(), tc.url)
			if (err != nil) != tc.blocked {
				t.Fatalf("validateURL(%q) = %v", tc.url, err)
			}
		})
	}
}

func TestGuardChecksReservedHostnames(t *testing.T) {
	for _, tc := range []struct {
		host         string
		allowPrivate bool
		blocked      bool
	}{
		{"LOCALHOST.", false, true},
		{"login.LocalHost。", false, true},
		{"metadata.google.internal", false, true},
		{"login.Metadata.Google.Internal.", false, true},
		{"metadata.google.internal.example", false, false},
		{"login.localhost", true, false},
		{"login.metadata.google.internal", true, false},
		{"metadata.google.internal", true, true},
	} {
		g := newGuardedClient(tc.allowPrivate, nil, nil)
		lookups := 0
		g.lookup = func(context.Context, string) ([]netip.Addr, error) {
			lookups++
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		}
		raw := "https://" + tc.host
		if got := g.rejectLiteralURL(raw); got != tc.blocked {
			t.Errorf("rejectLiteralURL(%q, private=%t) = %t, want %t", raw, tc.allowPrivate, got, tc.blocked)
		}
		if err := g.validateURL(context.Background(), raw); (err != nil) != tc.blocked {
			t.Errorf("validateURL(%q, private=%t) = %v, blocked = %t", raw, tc.allowPrivate, err, tc.blocked)
		}
		if tc.blocked && lookups != 0 {
			t.Errorf("reserved hostname %q triggered %d DNS lookups", tc.host, lookups)
		}
	}
}

func TestGuardDistinguishesListenersFromExternalOrigins(t *testing.T) {
	cases := []struct {
		name, raw      string
		private        bool
		literalBlocked bool
		blocked        bool
	}{
		{"another domain on local HTTPS", "https://idp.example", true, false, false},
		{"another domain on local interface HTTPS", "https://local.example", true, false, false},
		{"another domain on local HTTPS is private", "https://idp.example", false, false, true},
		{"private ASCII DNS alias", "https://private_idp.example", true, false, false},
		{"same external host with canonical port", "https://HUB.example:00443/issuer", true, true, true},
		{"external host with multiple trailing dots", "https://hub.example../issuer", true, true, true},
		{"console external origin", "https://console.EXAMPLE./issuer", true, true, true},
		{"external ASCII DNS alias", "https://HUB_PROXY.example", true, true, true},
		{"external ASCII DNS alias with multiple trailing dots", "https://hub_proxy.example../issuer", true, true, true},
		{"same host and port with another scheme", "http://console.example:443", true, true, true},
		{"external HTTP default port", "http://INTERNAL.example.:00080", true, true, true},
		{"canonical internationalized hostname", "https://xn--bcher-kva.example", true, true, true},
		{"canonical internationalized dot", "https://hub.example。", true, true, true},
		{"canonical mixed trailing dots", "https://hub.example。./issuer", true, true, true},
		{"canonical mapped IP", "https://10.1.2.3", true, true, true},
		{"external host on another port", "https://hub.example:8444", true, false, false},
		{"listener loopback literal", "https://127.0.0.1:8080", true, true, true},
		{"listener loopback alias", "https://idp.example:8080", true, false, true},
		{"wildcard listener IPv6 loopback", "https://[::1]:8081", true, true, true},
		{"listener local interface", "https://local.example:8082", true, false, true},
		{"listener mixed DNS answers", "https://mixed.example:8080", true, false, true},
		{"exact listener hostname", "https://LISTENER.example.:9443", true, true, true},
		{"exact listener IP", "https://8.8.8.8:9090", true, true, true},
		{"remote private IP on listener port", "https://remote.example:8080", true, false, false},
		{"HTTP public IP", "http://8.8.8.8", true, true, true},
		{"public HTTPS IP", "https://8.8.8.8", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newGuardedClient(tc.private,
				[]string{"127.0.0.1:8080", "[::]:8081", "127.0.0.1:8082", "8.8.8.8:9090", "listener.example:9443"},
				[]string{"https://Hub.Example.:0443/path", "https://console.example", "https://hub_proxy.example", "http://internal.example", "https://bücher.example", "https://[::ffff:10.1.2.3]"},
			)
			g.locals = func() map[netip.Addr]bool {
				return map[netip.Addr]bool{netip.MustParseAddr("10.2.3.4"): true}
			}
			g.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
				switch host {
				case "idp.example", "hub.example":
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				case "local.example":
					return []netip.Addr{netip.MustParseAddr("10.2.3.4")}, nil
				case "mixed.example":
					return []netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("10.2.3.4")}, nil
				default:
					return []netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil
				}
			}
			var dials int
			g.dial = func(context.Context, string, string) (net.Conn, error) {
				dials++
				return nil, io.EOF
			}
			if got := g.rejectLiteralURL(tc.raw); got != tc.literalBlocked {
				t.Fatalf("rejectLiteralURL(%q) = %v, want %v", tc.raw, got, tc.literalBlocked)
			}
			if err := g.validateURL(context.Background(), tc.raw); (err != nil) != tc.blocked {
				t.Fatalf("validateURL(%q) = %v, blocked = %v", tc.raw, err, tc.blocked)
			}
			u, err := url.Parse(tc.raw)
			testutil.NoError(t, err)
			port := cmp.Or(u.Port(), map[string]string{"http": "80", "https": "443"}[u.Scheme])
			ctx := context.WithValue(context.Background(), guardedDialContextKey{}, guardedDialOptions{requirePrivate: u.Scheme == "http"})
			_, _ = g.dialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
			if (dials == 0) != tc.blocked {
				t.Fatalf("dialContext(%q) called dialer %d times, blocked = %v", tc.raw, dials, tc.blocked)
			}
		})
	}
}

func TestGuardReplacesProtectedListenersAndConnectionPool(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()

	const origin = "https://hub.example"
	g := newGuardedClient(true, nil, []string{origin})
	get := func() {
		t.Helper()
		resp, err := g.client.Get(server.URL)
		testutil.NoError(t, err)
		resp.Body.Close()
	}
	get()
	get()
	if got := connections.Load(); got != 1 {
		t.Fatalf("connections with the same protected listeners = %d, want 1", got)
	}
	g.setProtectedListeners([]string{"127.0.0.1:1"})
	get()
	if got := connections.Load(); got != 2 {
		t.Fatalf("connections after updating protected listeners = %d, want 2", got)
	}

	g.setProtectedListeners([]string{server.Listener.Addr().String()})
	if resp, err := g.client.Get(server.URL); !errors.Is(err, errUnsafeEndpoint) {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatalf("request to newly protected listener = %v", err)
	}
	if !g.rejectLiteralURL(origin) || g.rejectLiteralURL("http://127.0.0.1:1") {
		t.Fatal("listener update discarded the protected origin or kept a replaced listener")
	}
}

func TestGuardProtectsListenerDuringDNSRebinding(t *testing.T) {
	g := newGuardedClient(true, []string{":8080"}, []string{"https://hub.example"})
	g.locals = func() map[netip.Addr]bool {
		return map[netip.Addr]bool{netip.MustParseAddr("10.2.3.4"): true}
	}
	var lookups, dials atomic.Int32
	g.lookup = func(context.Context, string) ([]netip.Addr, error) {
		if lookups.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.2.3.4")}, nil
	}
	g.dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, io.EOF
	}
	if _, err := g.client.Get("http://idp.example:8080"); err == nil {
		t.Fatal("DNS rebinding to a local listener was accepted")
	}
	if lookups.Load() < 2 || dials.Load() != 0 {
		t.Fatalf("lookups = %d, dials = %d", lookups.Load(), dials.Load())
	}
}

func TestGuardProtectsConfiguredHostWithMultipleTrailingDots(t *testing.T) {
	for _, origin := range []string{"https://hub_proxy.example..", "https://hub_proxy.example。."} {
		g := newGuardedClient(true, nil, []string{origin})
		if !g.rejectLiteralURL("https://hub_proxy.example") {
			t.Errorf("configured origin %q did not protect canonical host", origin)
		}
		if err := g.validateURL(context.Background(), "https://hub_proxy.example"); err == nil {
			t.Errorf("configured origin %q did not block canonical host", origin)
		}
	}
}

func TestGuardRejectsMixedDNSAndRebinding(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		private   bool
		answers   [][]netip.Addr
	}{
		{"mixed", "https://idp.example", false, [][]netip.Addr{{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}}},
		{"https rebind", "https://idp.example", false, [][]netip.Addr{{netip.MustParseAddr("8.8.8.8")}, {netip.MustParseAddr("127.0.0.1")}}},
		{"http rebind", "http://idp.example", true, [][]netip.Addr{{netip.MustParseAddr("127.0.0.1")}, {netip.MustParseAddr("8.8.8.8")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGuardedClient(tc.private, nil, nil)
			var lookups, dials atomic.Int32
			g.lookup = func(context.Context, string) ([]netip.Addr, error) {
				n := int(lookups.Add(1)) - 1
				if n >= len(tc.answers) {
					n = len(tc.answers) - 1
				}
				return tc.answers[n], nil
			}
			g.dial = func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, io.EOF
			}
			if _, err := g.client.Get(tc.raw); err == nil {
				t.Fatal("unsafe destination was accepted")
			}
			testutil.Require(t, dials.Load() == 0, "unsafe DNS answer reached the dialer")
		})
	}
}

func TestGuardDialAlternatesWithinBudget(t *testing.T) {
	const (
		ipv4First  = "8.8.8.8"
		ipv4Second = "8.8.4.4"
		ipv6First  = "2001:4860::8888"
		ipv6Second = "2001:4860::8844"
	)
	for _, tc := range []struct {
		name        string
		answers     []string
		wantHosts   []string
		wantBudgets []time.Duration
		timeout     time.Duration
		wantElapsed time.Duration
	}{
		{
			name:        "IPv4 fallback from two leading IPv6 addresses",
			answers:     []string{ipv6First, ipv6Second, ipv4First},
			wantHosts:   []string{ipv6First, ipv4First},
			wantBudgets: []time.Duration{3 * time.Second, 3 * time.Second},
			wantElapsed: 3 * time.Second,
		},
		{
			name:        "success after two timeouts",
			answers:     []string{ipv4First, ipv4Second, ipv6First},
			wantHosts:   []string{ipv4First, ipv6First, ipv4Second},
			wantBudgets: []time.Duration{3 * time.Second, 3 * time.Second, 2 * time.Second},
			wantElapsed: 6 * time.Second,
		},
		{
			name:        "earlier deadline",
			answers:     []string{ipv4First, ipv4Second, ipv6First},
			wantHosts:   []string{ipv4First, ipv6First, ipv4Second},
			wantBudgets: []time.Duration{2 * time.Second, time.Second, 500 * time.Millisecond},
			timeout:     4 * time.Second,
			wantElapsed: 3 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := newGuardedClient(false, nil, nil)
				g.locals = func() map[netip.Addr]bool { return nil }
				g.lookup = func(context.Context, string) ([]netip.Addr, error) {
					answers := make([]netip.Addr, 0, len(tc.answers))
					for _, raw := range tc.answers {
						answers = append(answers, netip.MustParseAddr(raw))
					}
					return answers, nil
				}
				var tried []string
				var budgets []time.Duration
				g.dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
					host, _, err := net.SplitHostPort(addr)
					if err != nil {
						return nil, err
					}
					tried = append(tried, host)
					deadline, _ := ctx.Deadline()
					budgets = append(budgets, time.Until(deadline))
					if host == tc.wantHosts[len(tc.wantHosts)-1] {
						conn, peer := net.Pipe()
						peer.Close()
						return conn, nil
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				ctx := t.Context()
				if tc.timeout != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.timeout)
					defer cancel()
				}
				start := time.Now()
				conn, err := g.dialContext(ctx, "tcp", "idp.example:443")
				testutil.NoError(t, err)
				conn.Close()
				if !slices.Equal(tried, tc.wantHosts) || !slices.Equal(budgets, tc.wantBudgets) || time.Since(start) != tc.wantElapsed {
					t.Fatalf("dials = %v, budgets = %v, duration = %v; want %v, %v, %v", tried, budgets, time.Since(start), tc.wantHosts, tc.wantBudgets, tc.wantElapsed)
				}
			})
		})
	}
}

func TestGuardCapsUniqueDialAddressesAfterValidatingAllAnswers(t *testing.T) {
	answers := []netip.Addr{
		netip.MustParseAddr("::ffff:8.8.8.8"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("8.8.4.4"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("1.0.0.1"),
		netip.MustParseAddr("9.9.9.9"),
		netip.MustParseAddr("149.112.112.112"),
		netip.MustParseAddr("208.67.222.222"),
		netip.MustParseAddr("208.67.220.220"),
		netip.MustParseAddr("2001:4860::8888"),
	}
	g := newGuardedClient(false, nil, nil)
	g.lookup = func(context.Context, string) ([]netip.Addr, error) { return answers, nil }
	var tried []string
	g.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		tried = append(tried, host)
		return nil, io.EOF
	}
	_, err := g.dialContext(t.Context(), "tcp", "idp.example:443")
	testutil.Requiref(t, errors.Is(err, errUnsafeEndpoint), "failed dials returned %v", err)
	want := []string{"8.8.8.8", "2001:4860::8888", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222"}
	testutil.Requiref(t, slices.Equal(tried, want), "dials = %v, want %v", tried, want)
	testutil.Require(t, answers[0].Is4In6(), "dialing mutated the DNS answers")

	answers = append(answers, netip.MustParseAddr("127.0.0.1"))
	tried = nil
	_, err = g.dialContext(t.Context(), "tcp", "idp.example:443")
	if !errors.Is(err, errUnsafeEndpoint) || len(tried) != 0 {
		t.Fatalf("unsafe DNS answer after dial limit resulted in dials = %v, error = %v", tried, err)
	}
}

func TestGuardTransportCarriesRequestDeadlineToDialer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGuardedClient(false, nil, nil)
		g.locals = func() map[netip.Addr]bool { return nil }
		g.lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		}
		budget := make(chan time.Duration, 1)
		g.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			deadline, _ := ctx.Deadline()
			budget <- time.Until(deadline)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://idp.example", nil)
		testutil.NoError(t, err)
		resp, err := g.client.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		testutil.Requiref(t, errors.Is(err, errUnsafeEndpoint), "short request returned %v", err)
		select {
		case got := <-budget:
			testutil.Requiref(t, got == time.Second, "dial budget = %v, want 1s", got)
		default:
			t.Fatal("request did not reach the dialer")
		}
	})
}

func TestLocalInterfaceAddressCacheRefreshesSnapshot(t *testing.T) {
	var cache interfaceAddressCache
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	firstIP := netip.MustParseAddr("192.0.2.1")
	secondIP := netip.MustParseAddr("192.0.2.2")
	currentIP := firstIP
	reads := 0
	read := func() ([]net.Addr, error) {
		reads++
		if reads == 2 {
			return nil, io.EOF
		}
		return []net.Addr{&net.IPNet{IP: currentIP.AsSlice(), Mask: net.CIDRMask(24, 32)}}, nil
	}
	first := cache.snapshot(start, read)
	currentIP = secondIP
	expires := start.Add(30 * time.Second)
	if got := cache.snapshot(expires.Add(-time.Nanosecond), read); !got[firstIP] || got[secondIP] || reads != 1 {
		t.Fatalf("cache before expiration = %v, interface reads = %d", got, reads)
	}
	if got := cache.snapshot(expires, read); !got[firstIP] || got[secondIP] || reads != 2 {
		t.Fatalf("cache after failed refresh = %v, interface reads = %d", got, reads)
	}
	if got := cache.snapshot(expires, read); got[firstIP] || !got[secondIP] || reads != 3 {
		t.Fatalf("cache after successful refresh = %v, interface reads = %d", got, reads)
	}
	testutil.Requiref(t, first[firstIP] && !first[secondIP], "previous snapshot was mutated: %v", first)
}

func TestGuardRequiresTLS12(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
		allowed bool
	}{
		{"TLS 1.1", tls.VersionTLS11, false},
		{"TLS 1.2", tls.VersionTLS12, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			server.TLS = &tls.Config{MinVersion: tc.version, MaxVersion: tc.version}
			server.StartTLS()
			defer server.Close()

			g := newGuardedClient(true, nil, nil)
			if got := g.transport.TLSClientConfig.MinVersion; got != tls.VersionTLS12 {
				t.Fatalf("explicit minimum TLS version = %#x, want %#x", got, tls.VersionTLS12)
			}
			g.transport.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			resp, err := g.client.Get(server.URL)
			if resp != nil {
				resp.Body.Close()
			}
			if (err == nil) != tc.allowed {
				t.Fatalf("request using %s = %v", tc.name, err)
			}
		})
	}
}

func responseLimitHandler(limit int, redirect string, followed *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, redirect, http.StatusFound)
		case "/target":
			followed.Store(true)
		case "/exact-limit":
			_, _ = io.WriteString(w, strings.Repeat("x", limit))
		case "/oversize":
			_, _ = io.WriteString(w, strings.Repeat("x", limit+1))
		case "/oversize-gzip":
			w.Header().Set("Content-Encoding", "gzip")
			writer := gzip.NewWriter(w)
			_, _ = io.WriteString(writer, strings.Repeat("x", limit+1))
			_ = writer.Close()
		}
	})
}

func checkResponseLimit(t *testing.T, client *http.Client, origin string, limit int) {
	t.Helper()
	response, err := client.Get(origin + "/exact-limit")
	testutil.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || len(body) != limit {
		t.Fatalf("max-size body = %d bytes, error = %v", len(body), err)
	}
	for _, path := range []string{"/oversize", "/oversize-gzip"} {
		response, err := client.Get(origin + path)
		if response != nil {
			response.Body.Close()
		}
		if !IsUnsafeEndpoint(err) {
			t.Errorf("request to %s returned %v, want unsafe endpoint", path, err)
		}
	}
}

func TestGuardNoRedirectAndBoundsResponse(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Store(true) }))
	defer target.Close()
	server := httptest.NewServer(responseLimitHandler(maxProviderResponse, target.URL, &redirected))
	defer server.Close()
	g := newGuardedClient(true, nil, nil)
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/redirect", nil)
	req.Header.Set("Authorization", "Bearer private")
	res, err := g.client.Do(req)
	testutil.NoError(t, err)
	res.Body.Close()
	testutil.Require(t, res.StatusCode == http.StatusFound && !redirected.Load(), "provider client followed a redirect")
	checkResponseLimit(t, g.client, server.URL, maxProviderResponse)
}

func TestApprovalClientProtectsListenersAndRejectsRedirects(t *testing.T) {
	var redirected atomic.Bool
	var calls atomic.Int32
	bounds := responseLimitHandler(maxProviderResponse, "/target", &redirected)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			calls.Add(1)
			http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
			return
		}
		bounds.ServeHTTP(w, r)
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	plain := httptest.NewServer(handler)
	defer plain.Close()
	untrusted, _ := NewApprovalClient(nil)
	for _, protocol := range []string{autoreview.OpenAIResponses, autoreview.AnthropicMessages} {
		gate := autoreview.New(autoreview.Config{Protocol: protocol, BaseURL: server.URL, Model: "test"}, untrusted)
		_, err := gate.Review(t.Context(), autoreview.Input{Instructions: "rules", Text: "data"})
		if autoreview.FailureReason(err) != "upstream_tls" {
			t.Fatalf("%s: expected a certificate error, got %v", protocol, err)
		}
	}
	private, update := NewApprovalClient([]string{"https://hub.example"})
	g := private.Transport.(*guardedClient)
	g.transport.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	update([]string{":9000"})
	if g.transport.ResponseHeaderTimeout != 0 || g.transport.MaxResponseHeaderBytes != 32<<10 {
		t.Fatal("listener update changed the approval transport limits")
	}
	for _, origin := range []string{server.URL, plain.URL} {
		checkResponseLimit(t, private, origin, maxProviderResponse)
		for _, protocol := range []string{autoreview.OpenAIChatCompletions, autoreview.OpenAIResponses, autoreview.AnthropicMessages} {
			gate := autoreview.New(autoreview.Config{Protocol: protocol, BaseURL: origin, APIKey: "test", Model: "test"}, private)
			if _, err := gate.Review(t.Context(), autoreview.Input{Instructions: "rules", Text: "data"}); err == nil {
				t.Errorf("%s accepted redirect", protocol)
			}
		}
	}
	if calls.Load() != 6 || redirected.Load() {
		t.Fatalf("requests = %d, followed redirect = %v", calls.Load(), redirected.Load())
	}
	_, port, err := net.SplitHostPort(plain.Listener.Addr().String())
	testutil.NoError(t, err)
	update([]string{server.Listener.Addr().String(), ":" + port})
	for _, url := range []string{
		server.URL, plain.URL, "https://hub.example", "http://hub.example:443", "https://169.254.169.254",
	} {
		if response, err := private.Get(url); !IsUnsafeEndpoint(err) {
			if response != nil {
				response.Body.Close()
			}
			t.Errorf("GET %s = %v, expected an unsafe endpoint", url, err)
		}
	}
}

func TestApprovalClientAuthenticatesPrivateServiceDNS(t *testing.T) {
	const host = "gateway.ai.svc.cluster.local"
	for _, tc := range []struct{ protocol, path, header, key string }{
		{autoreview.OpenAIChatCompletions, "/v1/chat/completions", "Authorization", "Bearer synthetic"},
		{autoreview.OpenAIResponses, "/v1/responses", "Authorization", "Bearer synthetic"},
		{autoreview.AnthropicMessages, "/v1/messages", "x-api-key", "synthetic"},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Host != host || r.Method != http.MethodPost || r.URL.Path != "/ai"+tc.path || r.Header.Get(tc.header) != tc.key {
					t.Error("unexpected gateway request or missing authentication")
				}
				w.WriteHeader(http.StatusTooManyRequests)
			}))
			defer server.Close()
			client, _ := NewApprovalClient(nil)
			g := client.Transport.(*guardedClient)
			g.lookup = func(_ context.Context, name string) ([]netip.Addr, error) {
				if name != host {
					t.Errorf("unexpected lookup for %s", name)
				}
				return []netip.Addr{netip.MustParseAddr("10.43.2.7")}, nil
			}
			g.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != "10.43.2.7:80" {
					t.Errorf("unexpected dial address %s", address)
				}
				return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
			}
			cfg := autoreview.Config{Protocol: tc.protocol, BaseURL: "http://" + host + "/ai", APIKey: "synthetic", Model: "test"}
			_, err := autoreview.New(cfg, client).Review(t.Context(), autoreview.Input{Instructions: "rules", Text: "data"})
			if autoreview.FailureReason(err) != "upstream_rate_limited" || requests.Load() != 1 {
				t.Fatalf("expected one rate-limited gateway request, got %d, err=%v", requests.Load(), err)
			}
		})
	}
}

func TestApprovalClientConnectionFailure(t *testing.T) {
	for _, tc := range []struct{ origin, protocol string }{
		{"http://gateway.test", autoreview.OpenAIResponses},
		{"https://gateway.test", autoreview.OpenAIChatCompletions},
		{"http://gateway.test", autoreview.AnthropicMessages},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			client, _ := NewApprovalClient(nil)
			g := client.Transport.(*guardedClient)
			g.lookup = func(context.Context, string) ([]netip.Addr, error) {
				if tc.protocol == autoreview.OpenAIChatCompletions {
					return nil, errors.New("private DNS diagnostic")
				}
				return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
			}
			g.dial = func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("private network diagnostic")
			}
			cfg := autoreview.Config{Protocol: tc.protocol, BaseURL: tc.origin, Model: "test", APIKey: "synthetic"}
			_, err := autoreview.New(cfg, client).Review(t.Context(), autoreview.Input{Instructions: "rules", Text: "data"})
			if err == nil || err.Error() != "upstream_connection" {
				t.Fatalf("expected a sanitized connection error, got %v", err)
			}
		})
	}
}

func TestApprovalClientRechecksPrivateHTTPBeforeDial(t *testing.T) {
	private := netip.MustParseAddr("10.1.2.3")
	public := netip.MustParseAddr("8.8.8.8")
	for _, tc := range []struct {
		name    string
		answers [][]netip.Addr
	}{
		{"public", [][]netip.Addr{{public}}},
		{"mixed", [][]netip.Addr{{private, public}}},
		{"changed", [][]netip.Addr{{private}, {public}}},
		{"metadata", [][]netip.Addr{{private}, {netip.MustParseAddr("100.100.100.200")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := NewApprovalClient(nil)
			g := client.Transport.(*guardedClient)
			var lookups, dials atomic.Int32
			g.lookup = func(context.Context, string) ([]netip.Addr, error) {
				return tc.answers[min(int(lookups.Add(1)), len(tc.answers))-1], nil
			}
			g.dial = func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, io.EOF
			}
			cfg := autoreview.Config{Protocol: autoreview.OpenAIResponses, BaseURL: "http://gateway.test", APIKey: "test", Model: "test"}
			_, err := autoreview.New(cfg, client).Review(t.Context(), autoreview.Input{Instructions: "rules", Text: "data"})
			if err == nil || int(lookups.Load()) != len(tc.answers) || dials.Load() != 0 {
				t.Fatalf("unsafe HTTP destination: err=%v, lookups=%d, dials=%d", err, lookups.Load(), dials.Load())
			}
		})
	}
}
