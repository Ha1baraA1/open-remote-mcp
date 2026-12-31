package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestDevicesAndRoutingAreIsolatedByOwner(t *testing.T) {
	db := storetest.Open(t)
	router := &testRouter{devices: []device.Info{
		{ID: "pc", OwnerUserID: "alice", Description: "Alice host", Online: true},
		{ID: "other", OwnerUserID: "bob", Description: "private Bob host", Online: true},
	}}
	s := &server{db: db, router: router, resolver: device.NewResolver(router)}
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "list_devices", InputSchema: emptySchema()}, false, s.listDevices))
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "read_file", InputSchema: emptySchema()}, true, nil))
	ctx := device.WithCallInfo(context.Background(), device.CallInfo{OwnerUserID: "alice", UserEpoch: 1, DeviceScope: device.SelectedDevicesScope("pc")})
	client := newTestMCP(t, p, ctx, context.Background())
	call := func(name string, args map[string]any) (*mcp.CallToolResult, string) {
		t.Helper()
		result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		testutil.NoError(t, err)
		encoded, err := json.Marshal(result.StructuredContent)
		testutil.NoError(t, err)
		return result, string(encoded)
	}
	result, encoded := call("list_devices", map[string]any{})
	if result.IsError || !strings.Contains(encoded, `"id":"pc"`) || strings.Contains(encoded, "private Bob") || strings.Contains(encoded, "owner_user_id") || strings.Contains(encoded, "alice") {
		t.Fatalf("owner leaked in listing: %s", encoded)
	}
	result, encoded = call("read_file", map[string]any{})
	testutil.Requiref(t, !result.IsError && router.target == "pc", "another user's device changed default routing: %s", encoded)
	router.target = ""
	result, encoded = call("read_file", map[string]any{"device": "other"})
	if !result.IsError || !strings.Contains(encoded, `"status":"unknown_device"`) || strings.Contains(encoded, "private Bob") || router.target != "" {
		t.Fatalf("other user's device was exposed or dispatched: %s", encoded)
	}
}

type testAuthenticator struct{ identity oauth.Identity }

func (a testAuthenticator) Authenticate(context.Context, string) (oauth.Identity, error) {
	id := a.identity
	if id.DeviceScope.Mode == "" {
		id.DeviceScope = device.AllDevicesScope()
	}
	return id, nil
}

func (testAuthenticator) Recheck(_ context.Context, id oauth.Identity) (device.DeviceScope, []string, error) {
	return id.DeviceScope, id.AllowedTools, nil
}

func TestPATOnlyChallengeAndMissingUserEpoch(t *testing.T) {
	db := storetest.Open(t)
	auth := testAuthenticator{identity: oauth.Identity{UserID: "alice", ClientID: "client", GrantID: "grant"}}
	router := &testRouter{}
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, WithPATOnly())
	testutil.NoError(t, err)
	for _, bearer := range []string{"", "Bearer token"} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		if bearer != "" {
			req.Header.Set("Authorization", bearer)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != `Bearer realm="ha1bara-remote-mcp"` {
			t.Fatalf("bearer %q: status %d challenge %q", bearer, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
}
