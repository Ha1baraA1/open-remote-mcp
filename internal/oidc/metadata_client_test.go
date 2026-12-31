package oidc

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestPublicMetadataClientRejectsProtectedDestinations(t *testing.T) {
	client := NewPublicMetadataClient([]string{"https://hub.example", "https://console.example"})
	guard := client.Transport.(*guardedClient)
	local := netip.MustParseAddr("8.8.4.4")
	guard.locals = func() map[netip.Addr]bool {
		return map[netip.Addr]bool{local: true}
	}
	guard.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{local}, nil
	}
	var dials atomic.Int32
	guard.dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, io.EOF
	}
	for _, target := range []string{
		"http://8.8.8.8/metadata",
		"https://127.0.0.1/metadata",
		"https://192.31.196.1/metadata",
		"https://[2001:1::1]/metadata",
		"https://[3fff::2]/metadata",
		"https://hub.example/metadata",
		"https://console.example:00443/metadata",
		"https://local-alias.example:8443/metadata",
	} {
		t.Run(target, func(t *testing.T) {
			response, err := client.Get(target)
			if response != nil {
				response.Body.Close()
			}
			testutil.Requiref(t, IsUnsafeEndpoint(err), "request error = %v, want unsafe endpoint", err)
		})
	}
	if dials.Load() != 0 {
		t.Fatalf("protected requests reached the dialer %d times", dials.Load())
	}
}

func TestPublicMetadataClientClassifiesDNSAndDialFailures(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failLookup bool
		rebind     bool
		wantDials  int32
	}{
		{name: "DNS failure", failLookup: true},
		{name: "connection failure", wantDials: 1},
		{name: "local address at dial", rebind: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewPublicMetadataClient(nil)
			guard := client.Transport.(*guardedClient)
			public := netip.MustParseAddr("8.8.8.8")
			local := netip.MustParseAddr("8.8.4.4")
			guard.locals = func() map[netip.Addr]bool { return map[netip.Addr]bool{local: true} }
			var lookups, dials atomic.Int32
			guard.lookup = func(context.Context, string) ([]netip.Addr, error) {
				attempt := lookups.Add(1)
				switch {
				case tc.failLookup:
					return nil, context.DeadlineExceeded
				case tc.rebind && attempt > 1:
					return []netip.Addr{local}, nil
				default:
					return []netip.Addr{public}, nil
				}
			}
			guard.dial = func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, context.DeadlineExceeded
			}
			response, err := client.Get("https://metadata.example/cimd.json")
			if response != nil {
				response.Body.Close()
			}
			if err == nil || IsUnsafeEndpoint(err) != tc.rebind {
				t.Fatalf("request error = %v, want unsafe endpoint = %v", err, tc.rebind)
			}
			if got := dials.Load(); got != tc.wantDials {
				t.Fatalf("dial attempts = %d, want %d", got, tc.wantDials)
			}
		})
	}
}

func TestPublicMetadataClientBoundsDocumentAndDoesNotRedirect(t *testing.T) {
	var redirected atomic.Bool
	server := httptest.NewTLSServer(responseLimitHandler(maxMetadataResponse, "/target", &redirected))
	t.Cleanup(server.Close)

	client := NewPublicMetadataClient(nil)
	guard := client.Transport.(*guardedClient)
	guard.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	guard.locals = func() map[netip.Addr]bool { return nil }
	guard.transport.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	guard.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(guard.transport.CloseIdleConnections)
	const origin = "https://example.com"

	response, err := client.Get(origin + "/redirect")
	testutil.NoError(t, err)
	response.Body.Close()
	testutil.Require(t, response.StatusCode == http.StatusFound && !redirected.Load(), "metadata client followed a redirect")
	checkResponseLimit(t, client, origin, maxMetadataResponse)
}
