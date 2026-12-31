package apitest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

const origin = "https://console.example.test"

type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedLog) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedLog) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type onlineRouter struct {
	catalog device.Catalog
	calls   atomic.Int64
}

func (r *onlineRouter) ListOwnedRecords(ctx context.Context, owner string) ([]device.DeviceRecord, error) {
	records, err := r.catalog.ListOwnedRecords(ctx, owner)
	for i := range records {
		records[i].Info.Online, records[i].Info.OfflineSince = true, nil
	}
	return records, err
}

func (r *onlineRouter) GetDevice(ctx context.Context, owner, id string) (device.DeviceRecord, bool, error) {
	record, ok, err := r.catalog.GetDevice(ctx, owner, id)
	if ok {
		record.Info.Online, record.Info.OfflineSince = true, nil
	}
	return record, ok, err
}

func (r *onlineRouter) Call(context.Context, device.ResolvedTarget, string, json.RawMessage) device.CallResult {
	r.calls.Add(1)
	return device.CallResult{Result: device.Result{Value: map[string]any{"ok": true}}}
}

type fixture struct {
	aliceID string
	bobID   string
	db      *store.Store
	manager *tunnelhub.ControlPlane
	queue   *toolpolicy.HumanQueue
	next    *onlineRouter
	guarded *toolpolicy.Router
	authBrowser
	logs  *lockedLog
	debug *slog.LevelVar
}

func newFixture(t *testing.T, configure ...func(*console.Config)) *fixture {
	t.Helper()
	return newFixtureWithDB(t, storetest.Open(t), configure...)
}

func newFixtureWithDB(t *testing.T, db *store.Store, configure ...func(*console.Config)) *fixture {
	t.Helper()
	testutil.NoError(t, db.SetConsoleAuthMode(config.ConsoleAuthModeProxyHeader))
	alice, err := db.BootstrapAdmin(context.Background(), store.User{Username: "alice", DisplayName: "alice", ProxyUsername: "alice", PasswordHash: "fixture-password-hash"})
	testutil.NoError(t, err)
	bob, err := db.CreateUser(context.Background(), store.User{Username: "bob", DisplayName: "bob", ProxyUsername: "bob", PasswordHash: "fixture-password-hash"})
	testutil.NoError(t, err)
	logs := &lockedLog{}
	debug := &slog.LevelVar{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: debug}))
	cfg := console.Config{
		Origin: origin, AgentURL: "wss://agent.example.test/agent/connect",
		Assets: fstest.MapFS{}, DebugLogs: debug, AuthMode: config.ConsoleAuthModeProxyHeader,
		Events: eventstream.NewBroker(eventstream.Hooks{}), PasswordLimiter: testPasswordLimiter(),
	}
	for _, option := range configure {
		option(&cfg)
	}
	testutil.NoError(t, db.SetConsoleAuthMode(cfg.AuthMode))
	t.Cleanup(cfg.Events.Close)
	manager, queue := consoleTestServices(t, db, log)
	next := &onlineRouter{catalog: manager.Catalog()}
	services := asConsoleServices(manager, queue)
	services.ReviewRedactor, err = config.NewReviewRedactor(cfg.Redaction)
	testutil.NoError(t, err)
	review := toolpolicy.NewReviewFunc(db, services.ReviewRedactor, services.ApprovalClient)
	guarded := toolpolicy.NewRouter(db, next, queue, review)
	h, err := console.New(cfg, db, services, log)
	testutil.NoError(t, err)
	return &fixture{
		db: db, manager: manager, queue: queue, next: next, guarded: guarded,
		authBrowser: authBrowser{handler: h, header: "alice", ip: "127.0.0.1"},
		logs:        logs, debug: debug, aliceID: alice.ID, bobID: bob.ID,
	}
}

func testPasswordLimiter() *authlimit.Limiter {
	return authlimit.NewPasswordLimiter()
}

func consoleTestServices(t *testing.T, db *store.Store, log *slog.Logger) (*tunnelhub.ControlPlane, *toolpolicy.HumanQueue) {
	t.Helper()
	queue := toolpolicy.NewHumanQueue(nil)
	t.Cleanup(queue.Close)
	manager, err := tunnelhub.New(tunnelhub.Options{DB: db, Logger: log})
	testutil.NoError(t, err)
	manager.Start()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := manager.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return manager, queue
}

func asConsoleServices(manager *tunnelhub.ControlPlane, queue *toolpolicy.HumanQueue) console.Services {
	approvalClient, _ := oidc.NewApprovalClient([]string{origin})
	return console.Services{
		Devices: manager.DeviceAdmin(), Configs: manager.ConfigService(), Runtime: manager.RuntimeService(),
		Updates: manager.UpdateService(), Approvals: toolpolicy.NewApprovalHub(queue, nil),
		ApprovalClient: approvalClient, ReviewRedactor: config.BuiltinReviewRedactor(),
		HumanApprovals: queue, RevokeUser: manager.RevokeUser,
	}
}

func asBob(r *http.Request) { r.Header.Set("Remote-User", "bob") }

func newJSONRequest(method, path string, body any) *http.Request {
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			panic(err)
		}
		payload = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, origin+path, payload)
	r.Header.Set("Origin", origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func requireStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d; body=%s", w.Code, status, w.Body.String())
	}
}

func acceptJSON(r *http.Request) {
	r.Header.Set("Accept", "application/json")
}

func confirmReauth(r *http.Request) {
	r.Header.Set("X-Console-Reauth-Confirm", "1")
}

func matchDevice(generation string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("If-Match", `"`+generation+`"`) }
}

func decodeJSON[T any](t *testing.T, w *httptest.ResponseRecorder, status int) T {
	t.Helper()
	requireStatus(t, w, status)
	contentType := w.Header().Get("Content-Type")
	if !strings.HasPrefix(contentType, "application/json") && contentType != console.ProblemContentType {
		t.Fatalf("expected a JSON response, got %v", w.Header())
	}
	var data T
	testutil.NoError(t, json.Unmarshal(w.Body.Bytes(), &data))
	return data
}

type secretResponse struct {
	DeviceID, Token, Environment, Config string
}

type deviceResponse struct {
	Devices []struct {
		ID, Generation, Description, Workspace, Shell, Platform string
		AllowedRoots                                            []string
		Enabled, Online                                         bool
		OfflineSince                                            *time.Time
	}
}

func revealAPIPath(t *testing.T, location string) string {
	t.Helper()
	path, _, _ := strings.Cut(location, "?")
	testutil.Requiref(t, strings.HasPrefix(path, "/devices/token/"), "expected a device token reveal URL, got %q", location)
	return "/api/device-secrets/" + strings.TrimPrefix(path, "/devices/token/") + "/claim"
}

func (f *fixture) create(t *testing.T, id, description string) (string, string) {
	t.Helper()
	w := f.json(http.MethodPost, "/api/devices", map[string]string{"id": id, "description": description})
	location := decodeJSON[struct{ SecretPath string }](t, w, http.StatusCreated).SecretPath
	reveal := f.json(http.MethodPost, revealAPIPath(t, location), struct{}{})
	data := decodeJSON[secretResponse](t, reveal, http.StatusOK)
	token := data.Token
	testutil.Requiref(t, data.DeviceID == id && token != "", "create returned an incomplete reveal for %q", id)
	if strings.Contains(w.Body.String(), token) || strings.Contains(location, token) {
		t.Fatal("POST response or redirect leaked the device credential")
	}
	return token, location
}

func (f *fixture) issueGrant(t *testing.T, id string, refreshable bool) store.Grant {
	return f.issueGrantFor(t, id, refreshable, f.aliceID)
}

func (f *fixture) issueGrantFor(t *testing.T, id string, refreshable bool, userID string) store.Grant {
	t.Helper()
	ctx := context.Background()
	if _, err := f.db.Client(ctx, "client"); err != nil {
		c := store.Client{ID: "client", Name: "Trusted <connector>", AuthMethod: "none", SecretHash: "must-not-display-client-secret", RedirectURIs: []string{"https://client.example.test/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}}
		testutil.NoError(t, f.db.Register(ctx, c, 10))
	}
	flow := store.Flow{ID: "flow-" + id, ClientID: "client", RedirectURI: "https://client.example.test/callback", Challenge: "challenge", Scope: "mcp:tools", Resource: "https://mcp.example.test/mcp", BindingHash: "binding"}
	testutil.NoError(t, f.db.SaveFlow(ctx, flow))
	user, err := f.db.UserByID(ctx, userID)
	testutil.NoError(t, err)
	flow, err = f.db.FlowByID(ctx, flow.ID, flow.BindingHash)
	testutil.NoError(t, err)
	attempt, err := f.db.BeginPasswordAttempt(ctx, flow, flow.BindingHash)
	testutil.NoError(t, err)
	testutil.NoError(t, f.db.AuthenticatePasswordFlow(ctx, flow.ID, flow.BindingHash, user.ID, user.PasswordHash, "csrf", user.TokenEpoch, attempt))
	if _, err := f.db.Consent(ctx, flow.ID, flow.BindingHash, "csrf", "code-"+id, true, device.AllDevicesScope()); err != nil {
		t.Fatal(err)
	}
	hash := ""
	if refreshable {
		hash = "refresh-hash-" + id
	}
	grantKey := sha256.Sum256([]byte(id))
	grant, err := f.db.ExchangeCode(ctx, store.ExchangeCodeRequest{
		CodeHash: "code-" + id, ClientID: flow.ClientID, RedirectURI: flow.RedirectURI, CodeChallenge: flow.Challenge,
		Resource: flow.Resource, GrantID: base64.RawURLEncoding.EncodeToString(grantKey[:]), RefreshHash: hash, AccessTTL: 30 * time.Minute,
	})
	testutil.NoError(t, err)
	return grant
}

type runningCall struct {
	cancel context.CancelFunc
	done   chan device.Result
}

func (f *fixture) beginCall(t *testing.T, grant store.Grant, command string) runningCall {
	return f.beginToolCall(t, grant, "pc", "run_command", command)
}

func (f *fixture) beginToolCall(t *testing.T, grant store.Grant, deviceID, tool, command string) runningCall {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	info := device.CallInfo{RequestID: "request-" + grant.GrantID, ClientID: grant.ClientID, GrantID: grant.GrantID, OwnerUserID: grant.UserID, TokenEpoch: grant.Epoch, UserEpoch: grant.UserEpoch, AuthType: "oauth", DeviceScope: grant.DeviceScope}
	ctx = device.WithCallInfo(ctx, info)
	outcome := device.NewResolver(f.next).Resolve(ctx, info, deviceID, device.ResolveOptions{})
	if outcome.Failure != nil {
		t.Fatalf("resolve fixture device %s: %+v", deviceID, outcome.Failure)
	}
	input := map[string]string{"command": command, "cwd": "/private/approval-directory"}
	if tool == "read_file" {
		input = map[string]string{"path": command}
	}
	args, err := json.Marshal(input)
	testutil.NoError(t, err)
	done := make(chan device.Result, 1)
	go func() { done <- f.guarded.Call(ctx, outcome.Target, device.ExecRequest{Name: tool, Args: args}).Result }()
	return runningCall{cancel: cancel, done: done}
}

func pendingCommand(t *testing.T, name, command string) (*fixture, store.Grant, runningCall, toolpolicy.Pending) {
	t.Helper()
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	grant := f.issueGrant(t, name, true)
	testutil.NoError(t, f.db.SetToolPolicies(t.Context(), "pc", map[string]string{"run_command": "ask"}))
	call := f.beginCall(t, grant, command)
	return f, grant, call, waitPending(t, f.queue, 1)[0]
}

func waitPending(t *testing.T, queue *toolpolicy.HumanQueue, count int) []toolpolicy.Pending {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pending := queue.PendingAudit()
		if len(pending) == count {
			return pending
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("pending count = %d, want %d", queue.PendingCount(), count)
	return nil
}

func awaitCall(t *testing.T, call runningCall, wantError bool) device.Result {
	t.Helper()
	select {
	case result := <-call.done:
		if result.IsError != wantError {
			t.Fatalf("tool error = %v, want %v; result=%+v", result.IsError, wantError, result)
		}
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("tool call did not settle")
		return device.Result{}
	}
}
