package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type multiBearerAuth struct {
	tokens map[string]oauth.Identity
}

func (m multiBearerAuth) Authenticate(_ context.Context, bearer string) (oauth.Identity, error) {
	id, ok := m.tokens[bearer]
	if !ok {
		return oauth.Identity{}, store.ErrInvalid
	}
	return id, nil
}

func (multiBearerAuth) Recheck(_ context.Context, id oauth.Identity) (device.DeviceScope, []string, error) {
	return id.DeviceScope, id.AllowedTools, nil
}

func TestMCPRechecksPATAfterBodyRead(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	_, err = db.CreateDeviceOwned(ctx, "pc", "private-host", owner.ID)
	testutil.NoError(t, err)
	token, raw, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name: "mcp", OwnerUserID: owner.ID, ExpectedUserEpoch: owner.TokenEpoch, DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	router := &testRouter{devices: []device.Info{{ID: "pc", Description: "private-host", OwnerUserID: owner.ID, Online: true}}}
	handler, err := New("https://mcp.example.test", nil, oauth.NewPATOnly(db), db, router, router, nil, slog.New(slog.DiscardHandler), nil, WithPATOnly())
	testutil.NoError(t, err)
	list := func(onRead func()) *httptest.ResponseRecorder {
		const body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", readFunc(func(p []byte) (int, error) {
			onRead()
			return copy(p, body), io.EOF
		}))
		req.Header.Set("Authorization", "Bearer "+raw)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	initial := list(func() {})
	testutil.Requiref(t, initial.Code == http.StatusOK && strings.Contains(initial.Body.String(), "private-host"), "initial list = %d %s", initial.Code, initial.Body)
	narrowed := list(func() {
		_, _, _, err := db.SetAccessTokenDeviceScopeOwned(ctx, token.ID, owner.ID, device.SelectedDevicesScope())
		testutil.NoError(t, err)
	})
	if body := narrowed.Body.String(); narrowed.Code != http.StatusOK || strings.Contains(body, "private-host") || !strings.Contains(body, `"devices":[]`) {
		t.Fatalf("list after scope change = %d %s", narrowed.Code, body)
	}
	revoked := list(func() {
		_, err := db.RevokeAccessTokenOwned(ctx, token.ID, owner.ID)
		testutil.NoError(t, err)
	})
	if revoked.Code != http.StatusUnauthorized || revoked.Header().Get("WWW-Authenticate") != `Bearer realm="ha1bara-remote-mcp"` {
		t.Fatalf("revocation during read = %d %s", revoked.Code, revoked.Body)
	}
	invalid := list(func() { t.Fatal("read the body of a revoked PAT") })
	testutil.Requiref(t, invalid.Code == http.StatusUnauthorized, "revoked PAT = %d", invalid.Code)
}

func TestMCPMultiGrantDeviceScopeAndVisibilityIsolation(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	for _, id := range []string{"dev-pc", "server", "nas", "phone"} {
		_, err := db.CreateDeviceOwned(ctx, id, "Desc "+id, owner.ID)
		testutil.NoError(t, err)
	}
	testutil.NoError(t, db.SetDeviceMCPVisibilityOwned(ctx, "nas", false, owner.ID))

	router := &testRouter{devices: []device.Info{
		{ID: "dev-pc", OwnerUserID: owner.ID, Description: "Desc dev-pc", Online: true},
		{ID: "server", OwnerUserID: owner.ID, Description: "Desc server", Online: true},
		{ID: "nas", OwnerUserID: owner.ID, Description: "Desc nas", Online: true, MCPHidden: true},
		{ID: "phone", OwnerUserID: owner.ID, Description: "Desc phone", Online: true},
	}}

	// Grant A: dev-pc (inherit->visible), server (hidden), phone (inherit->visible); nas forbidden.
	grantA := oauth.Identity{
		UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "gemini", GrantID: "grant-a", AuthType: "oauth",
		DeviceScope: device.DeviceScope{
			Mode: device.DeviceScopeSelected,
			Devices: map[string]device.DeviceScopeRule{
				"dev-pc": {Visibility: device.VisibilityInherit},
				"server": {Visibility: device.VisibilityHidden},
				"phone":  {Visibility: device.VisibilityInherit},
			},
		},
	}
	// Grant B (same client "gemini", independent grant): server (inherit->visible), nas (override visible).
	grantB := oauth.Identity{
		UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "gemini", GrantID: "grant-b", AuthType: "oauth",
		DeviceScope: device.DeviceScope{
			Mode: device.DeviceScopeSelected,
			Devices: map[string]device.DeviceScopeRule{
				"server": {Visibility: device.VisibilityInherit},
				"nas":    {Visibility: device.VisibilityVisible},
			},
		},
	}
	// Single-hidden Grant C: only nas (hidden by default) -> omitted from list_devices, but default-routed when device omitted!
	grantHiddenOnly := oauth.Identity{
		UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "pat:auto", GrantID: "pat:auto", AuthType: "pat",
		DeviceScope: device.SelectedDevicesScope("nas"),
	}
	// Empty selected Grant D: {} -> zero devices permitted.
	grantEmpty := oauth.Identity{
		UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "gemini", GrantID: "grant-empty", AuthType: "oauth",
		DeviceScope: device.SelectedDevicesScope(),
	}
	// Single-visible Grant E: only dev-pc -> list_devices reports default_device="dev-pc".
	grantSingle := oauth.Identity{
		UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "gemini", GrantID: "grant-single", AuthType: "oauth",
		DeviceScope: device.SelectedDevicesScope("dev-pc"),
	}

	auth := multiBearerAuth{tokens: map[string]oauth.Identity{
		"tok-a":      grantA,
		"tok-b":      grantB,
		"tok-hidden": grantHiddenOnly,
		"tok-empty":  grantEmpty,
		"tok-single": grantSingle,
	}}
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router,
		[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}}, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)

	listDiscovery := func(session *mcp.ClientSession) ([]string, string) {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_devices", Arguments: map[string]any{}})
		testutil.NoError(t, err)
		testutil.Require(t, !res.IsError, "list_devices returned error")
		var payload struct {
			DefaultDevice string `json:"default_device"`
			Devices       []struct {
				ID string `json:"id"`
			} `json:"devices"`
		}
		raw, _ := json.Marshal(res.StructuredContent)
		testutil.NoError(t, json.Unmarshal(raw, &payload))
		var ids []string
		for _, d := range payload.Devices {
			ids = append(ids, d.ID)
		}
		slices.Sort(ids)
		return ids, payload.DefaultDevice
	}

	sessA := newHTTPTestMCP(t, handler, "tok-a", "2025-06-18")
	sessB := newHTTPTestMCP(t, handler, "tok-b", "2025-06-18")
	sessHidden := newHTTPTestMCP(t, handler, "tok-hidden", "2025-06-18")
	sessEmpty := newHTTPTestMCP(t, handler, "tok-empty", "2025-06-18")
	sessSingle := newHTTPTestMCP(t, handler, "tok-single", "2025-06-18")

	if got, def := listDiscovery(sessA); !slices.Equal(got, []string{"dev-pc", "phone"}) || def != "" {
		t.Fatalf("Grant A list_devices = %v (default=%q), want [dev-pc phone] without default_device", got, def)
	}
	if got, def := listDiscovery(sessB); !slices.Equal(got, []string{"nas", "server"}) || def != "" {
		t.Fatalf("Grant B list_devices = %v (default=%q), want [nas server] without default_device", got, def)
	}
	if got, def := listDiscovery(sessHidden); len(got) != 0 || def != "" {
		t.Fatalf("Grant C (hidden only) list_devices = %v (default=%q), want [] without default_device", got, def)
	}
	if got, def := listDiscovery(sessEmpty); len(got) != 0 || def != "" {
		t.Fatalf("Grant D (empty selected) list_devices = %v (default=%q), want [] without default_device", got, def)
	}
	if got, def := listDiscovery(sessSingle); !slices.Equal(got, []string{"dev-pc"}) || def != "dev-pc" {
		t.Fatalf("Grant E (single visible) list_devices = %v (default=%q), want [dev-pc] with default_device=dev-pc", got, def)
	}

	// Grant A can explicitly call hidden "server", cannot call forbidden "nas", and omitting device lists only [dev-pc, phone] in candidates.
	resServer, err := sessA.CallTool(ctx, &mcp.CallToolParams{Name: "read_file", Arguments: map[string]any{"device": "server"}})
	testutil.NoError(t, err)
	if resServer.IsError {
		t.Fatalf("Grant A explicit call to allowed hidden server failed: %+v", resServer)
	}
	resForbidden, err := sessA.CallTool(ctx, &mcp.CallToolParams{Name: "read_file", Arguments: map[string]any{"device": "nas"}})
	testutil.NoError(t, err)
	rawForbidden, _ := json.Marshal(resForbidden.StructuredContent)
	if !resForbidden.IsError || strings.Contains(string(rawForbidden), `"id":"server"`) || strings.Contains(string(rawForbidden), `"id":"nas"`) {
		t.Fatalf("Grant A forbidden call leaked hidden/forbidden candidates: %s", rawForbidden)
	}

	// Grant C has 1 permitted hidden device -> omitting device default-routes to "nas"!
	resDefaultHidden, err := sessHidden.CallTool(ctx, &mcp.CallToolParams{Name: "read_file", Arguments: map[string]any{}})
	testutil.NoError(t, err)
	rawDefaultHidden, _ := json.Marshal(resDefaultHidden.StructuredContent)
	if resDefaultHidden.IsError || !strings.Contains(string(rawDefaultHidden), `"device":"nas"`) {
		t.Fatalf("single hidden device default route failed: %s", rawDefaultHidden)
	}

	// Grant D (empty selected {}) rejects both omitted and explicit device calls.
	resEmpty, err := sessEmpty.CallTool(ctx, &mcp.CallToolParams{Name: "read_file", Arguments: map[string]any{"device": "dev-pc"}})
	testutil.NoError(t, err)
	if !resEmpty.IsError {
		t.Fatal("empty selected scope unexpectedly permitted dev-pc")
	}
}
