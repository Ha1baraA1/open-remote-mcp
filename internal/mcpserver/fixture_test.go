package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type testRoundTripper func(*http.Request) (*http.Response, error)

func (f testRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newHTTPTestMCP(t *testing.T, handler http.Handler, bearer, version string) *mcp.ClientSession {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/mcp", handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	httpClient := srv.Client()
	base := httpClient.Transport
	httpClient.Transport = testRoundTripper(func(original *http.Request) (*http.Response, error) {
		req := original.Clone(original.Context())
		req.Header.Set("Authorization", "Bearer "+bearer)
		return base.RoundTrip(req)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	transport := &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: httpClient, DisableStandaloneSSE: true, MaxRetries: -1}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil).
		Connect(ctx, transport, &mcp.ClientSessionOptions{ProtocolVersion: version})
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func newTestMCP(t *testing.T, p *mcp.Server, serverCtx, clientCtx context.Context) *mcp.ClientSession {
	t.Helper()
	call := device.CallInfoFrom(serverCtx)
	if call.DeviceScope.Mode == "" {
		call.DeviceScope = device.AllDevicesScope()
	}
	if call.OwnerUserID == "" {
		call.OwnerUserID = "test-user"
	}
	if call.ClientID == "" {
		call.ClientID = "test-client"
	}
	if call.GrantID == "" {
		call.GrantID = "test-grant"
	}
	if call.UserEpoch == 0 {
		call.UserEpoch = 1
	}
	serverCtx = device.WithCallInfo(serverCtx, call)
	if state, ok := serverCtx.Value(requestStateKey{}).(*requestState); ok {
		if state.identity.UserID == "" {
			state.identity.UserID, state.identity.UserEpoch = call.OwnerUserID, call.UserEpoch
		}
		if state.identity.ClientID == "" {
			state.identity.ClientID = call.ClientID
		}
		if state.identity.GrantID == "" {
			state.identity.GrantID = call.GrantID
		}
		if state.identity.DeviceScope.Mode == "" {
			state.identity.DeviceScope = call.DeviceScope
		}
	}
	st, ct := mcp.NewInMemoryTransports()
	ss, err := p.Connect(serverCtx, st, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil).Connect(clientCtx, ct, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}
