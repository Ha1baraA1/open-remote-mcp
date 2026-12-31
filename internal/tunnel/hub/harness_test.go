package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/coder/websocket"
)

type (
	HostFacts        = proto.HostFacts
	ExecStats        = proto.ExecStats
	JobProgress      = proto.JobProgress
	AgentConfigHooks = agent.AgentConfigHooks
	AgentUpdateHooks = agent.AgentUpdateHooks
)

const connectPath = proto.ConnectPath

type hubFixture struct {
	*ControlPlane
	db       *store.Store
	identity device.CallInfo
	actor    store.Actor
	tokens   map[string]string
	serve    func() *httptest.Server
}

func testControlPlane(t *testing.T, ids ...string) *hubFixture {
	t.Helper()
	return testControlPlaneWithOptions(t, Options{Logger: jobTestLogger()}, ids...)
}

func testControlPlaneWithOptions(t *testing.T, options Options, ids ...string) *hubFixture {
	t.Helper()
	cp := newTestControlPlane(t, options, ids...)
	cp.Start()
	return cp
}

func newTestControlPlane(t *testing.T, options Options, ids ...string) *hubFixture {
	t.Helper()
	if options.DB == nil {
		options.DB = openHubTestStore(t)
	}
	cp, err := New(options)
	testutil.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := cp.Close(ctx); err != nil {
			t.Errorf("close control plane: %v", err)
		}
	})
	h := &hubFixture{ControlPlane: cp, db: options.DB, serve: sync.OnceValue(func() *httptest.Server {
		server := httptest.NewServer(cp.Handler())
		t.Cleanup(server.Close)
		return server
	})}
	if len(ids) > 0 {
		h.seed(t, ids)
	}
	return h
}

func agentURL(serverURL string) string {
	return "ws" + strings.TrimPrefix(serverURL, "http") + connectPath
}

func jobTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func fastTestReconnect(ctx context.Context, _ time.Duration) error { return ctx.Err() }

func startTestAgent(t *testing.T, ctx context.Context, url, id, token string, facts HostFacts, executor device.Executor, log *slog.Logger, hooks AgentUpdateHooks) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	hooks = completeTestAgentHooks(id, hooks)
	done := make(chan error, 1)
	go func() {
		done <- agent.RunWithOptions(ctx, agentURL(url), id, token, facts, executor, log, hooks, agent.RunOptions{ReconnectWait: fastTestReconnect})
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Agent %s exit: %v", id, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("Agent %s did not stop", id)
		}
	})
	t.Cleanup(stop)
	return stop
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testExecutor func(context.Context, string, json.RawMessage) device.Result

func (f testExecutor) Execute(ctx context.Context, request device.ExecRequest) device.Result {
	return f(ctx, request.Name, request.Args)
}

func testConfigReport(id string) *proto.AgentConfigReport {
	report := tunneltest.NewManaged("/home/" + id).Current()
	return &report
}

func testConfigHooks(id string) *AgentConfigHooks {
	managed := tunneltest.NewManaged("/home/" + id)
	return &AgentConfigHooks{Current: managed.Current, Apply: managed.Apply}
}

func testHostEnv(id string) proto.HostEnv {
	sum := sha256.Sum256([]byte(id))
	sum[6] = sum[6]&0x0f | 0x40
	sum[8] = sum[8]&0x3f | 0x80
	return proto.HostEnv{
		Hostname: id + "-host", OSUser: "test-user",
		InstanceID: fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16]),
	}
}

func testUpdateHooks(id string) AgentUpdateHooks {
	return completeTestAgentHooks(id, AgentUpdateHooks{
		Info:   agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		Config: testConfigHooks(id),
	})
}

func completeTestAgentHooks(id string, hooks AgentUpdateHooks) AgentUpdateHooks {
	if hooks.Info.Variant == "" {
		hooks.Info.Variant = agentrelease.DefaultVariant
	}
	if hooks.HostEnv == (proto.HostEnv{}) {
		hooks.HostEnv = testHostEnv(id)
	}
	if hooks.Confirm == nil && hooks.Info.CanUpdate {
		hooks.Confirm = func(context.Context) error { return nil }
	}
	if hooks.UpdateStatus == nil {
		var mu sync.Mutex
		status := agentconfig.AgentLocalStatus{State: agentconfig.StatusConnecting}
		hooks.UpdateStatus = func(ctx context.Context, _ time.Time, update func(*agentconfig.AgentLocalStatus) error) error {
			mu.Lock()
			defer mu.Unlock()
			if err := ctx.Err(); err != nil {
				return err
			}
			next := status
			if err := update(&next); err != nil {
				return err
			}
			status = next
			return nil
		}
	}
	if hooks.Runtime == nil {
		hooks.Runtime = &agent.AgentRuntimeHooks{
			Current: func() (proto.RuntimeBoot, []string) { return testRuntimeBoot(), nil },
			Apply: func(context.Context, proto.RuntimeSet) (proto.RuntimeState, []string, error) {
				return proto.RuntimeState{}, nil, proto.ErrAgentRuntimeUnavailable
			},
		}
	}
	return hooks
}

func testRuntimeBoot() proto.RuntimeBoot {
	return proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}}
}

func openHubTestStore(t *testing.T) *store.Store {
	t.Helper()
	return openConfigTestDatabase(t, storetest.PostgresDSN(t))
}

func openConfigTestDatabase(t *testing.T, dsn string) *store.Store {
	t.Helper()
	db, err := store.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(store.SanitizeDBError("open tunnel test store", err))
	}
	t.Cleanup(func() { _ = db.Close() })
	ring, err := secretbox.NewKeyring(make([]byte, 32))
	testutil.NoError(t, err)
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(t.Context(), ring))
	return db
}

func (cp *hubFixture) seed(t *testing.T, ids []string) {
	t.Helper()
	db := cp.db
	user, err := db.BootstrapAdmin(t.Context(), store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "test"})
	testutil.NoError(t, err)
	access, _, err := db.CreateAccessToken(t.Context(), store.CreateAccessTokenInput{
		Name: "test", OwnerUserID: user.ID, ExpectedUserEpoch: user.TokenEpoch, DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	cp.tokens = make(map[string]string, len(ids))
	for _, id := range ids {
		token, err := db.CreateDeviceOwned(t.Context(), id, id+" host", user.ID)
		testutil.NoError(t, err)
		cp.tokens[id] = token
	}
	cp.identity = device.CallInfo{
		OwnerUserID: user.ID, UserEpoch: user.TokenEpoch, TokenEpoch: access.Epoch,
		ClientID: store.PATClientPrefix + access.ID, GrantID: access.GrantID, AuthType: "pat", RequestID: "hub-test", DeviceScope: access.DeviceScope,
	}
	cp.actor = createHubTestActor(t, db, user)
}

func createHubTestActor(t *testing.T, db *store.Store, user store.User) store.Actor {
	t.Helper()
	testutil.Require(t, user.ID != "", "control plane test fixture does not have an actor")
	var nonce [16]byte
	rand.Read(nonce[:])
	session := hex.EncodeToString(nonce[:])
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(t.Context(), session, user.ID, "password", user.SessionEpoch, time.Hour))
	return store.Actor{UserID: user.ID, SessionHash: session, SessionEpoch: user.SessionEpoch, Admin: user.Role == "admin"}
}

func (cp *hubFixture) ref(t *testing.T, id string) store.DeviceRef {
	t.Helper()
	d, err := cp.db.Device(t.Context(), id)
	testutil.NoError(t, err)
	return store.DeviceRef{ID: id, Generation: d.Generation}
}

func testGenerations(t *testing.T, db *store.Store) map[string]string {
	t.Helper()
	devices, err := db.Devices(t.Context())
	testutil.NoError(t, err)
	values := make(map[string]string, len(devices))
	for _, d := range devices {
		values[d.ID] = d.Generation
	}
	return values
}

func (cp *hubFixture) callAsync(ctx context.Context, id, name string, args json.RawMessage) <-chan device.Result {
	result := make(chan device.Result, 1)
	go func() { result <- cp.call(ctx, id, name, args) }()
	return result
}

func (cp *hubFixture) call(ctx context.Context, id, name string, args json.RawMessage) device.Result {
	info := device.CallInfoFrom(ctx)
	identity := cp.identity
	if info.OwnerUserID == "" {
		info.OwnerUserID, info.UserEpoch, info.TokenEpoch = identity.OwnerUserID, identity.UserEpoch, identity.TokenEpoch
		info.ClientID, info.GrantID, info.AuthType = identity.ClientID, identity.GrantID, identity.AuthType
		info.DeviceScope = identity.DeviceScope
	}
	if info.RequestID == "" {
		info.RequestID = identity.RequestID
	}
	resolved := device.NewResolver(cp.catalog).Resolve(ctx, info, id, device.ResolveOptions{RequireOnline: true})
	if resolved.Failure != nil {
		return *resolved.Failure
	}
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	return cp.catalog.Call(device.WithCallInfo(ctx, info), resolved.Target, name, args).Result
}

func jsonValue(t *testing.T, result device.Result) map[string]any {
	t.Helper()
	b, err := json.Marshal(result.Value)
	testutil.NoError(t, err)
	var value map[string]any
	testutil.NoError(t, json.Unmarshal(b, &value))
	return value
}

func testRegistration(id string) proto.Register {
	return proto.Register{
		RegisterHead: proto.RegisterHead{
			Proto: proto.Version, DeviceID: id,
			Agent: agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		},
		HostEnv: testHostEnv(id),
		Facts:   proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: "/home/" + id, Shell: "/bin/sh"}},
		Config:  *testConfigReport(id),
		Runtime: testRuntimeBoot(),
	}
}

func dialTestAgent(t *testing.T, url, id, token string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	headers := http.Header{"X-Device-Id": {id}, "Authorization": {"Bearer " + token}}
	c, response, err := websocket.Dial(ctx, agentURL(url), &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		t.Fatal(err)
	}
	c.SetReadLimit(proto.MaxAgentMessage)
	t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

func (cp *hubFixture) connect(t *testing.T, id string) *websocket.Conn {
	t.Helper()
	c, _ := cp.register(t, testRegistration(id))
	return c
}

func connectTestAgent(t *testing.T, cp *hubFixture, url, id, token string) *websocket.Conn {
	t.Helper()
	c, _ := cp.registerAt(t, url, token, testRegistration(id))
	return c
}

func (cp *hubFixture) register(t *testing.T, registration proto.Register) (*websocket.Conn, *proto.RegisterAck) {
	t.Helper()
	return cp.registerAt(t, cp.serve().URL, cp.tokens[registration.DeviceID], registration)
}

func (cp *hubFixture) registerAt(t *testing.T, url, token string, registration proto.Register) (*websocket.Conn, *proto.RegisterAck) {
	t.Helper()
	c := dialTestAgent(t, url, registration.DeviceID, token)
	writeTestFrame(t, c, proto.KindRegister, "", registration)
	env, payload := readTestFrame(t, c)
	ack, ok := payload.(*proto.RegisterAck)
	if env.Type != proto.KindRegisterAck || !ok || ack.Error != nil {
		t.Fatalf("unexpected registration acknowledgement %s: %+v", env.Type, payload)
	}
	awaitPublishedTestConnection(t, cp, registration.DeviceID, ack.ConnID)
	return c, ack
}

func writeTestFrame(t *testing.T, c *websocket.Conn, kind proto.Kind, id string, payload any) {
	t.Helper()
	frame, err := proto.Encode(kind, id, payload)
	testutil.Requiref(t, err == nil, "encode %s: %v", kind, err)
	writeRawTestFrame(t, c, frame)
}

func writeRawTestFrame(t *testing.T, c *websocket.Conn, frame []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	testutil.NoError(t, c.Write(ctx, websocket.MessageText, frame))
}

func readTestFrame(t *testing.T, c *websocket.Conn) (proto.Envelope, any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	env, payload, err := readHubFrame(ctx, c)
	testutil.NoError(t, err)
	return env, payload
}

func readHubFrame(ctx context.Context, c *websocket.Conn) (proto.Envelope, any, error) {
	typ, frame, err := c.Read(ctx)
	if err != nil {
		return proto.Envelope{}, nil, err
	}
	if typ != websocket.MessageText {
		return proto.Envelope{}, nil, errors.New("Hub sent a non-text tunnel frame")
	}
	return proto.Decode(frame, proto.SideHub)
}

func awaitPublishedTestConnection(t *testing.T, cp *hubFixture, id string, epoch uint64) {
	t.Helper()
	testutil.Require(t, epoch != 0, "registration returned no connection generation")
	await(t, func() bool {
		live := cp.registry.Live(id)
		return live.Online && live.Epoch == epoch
	})
}

func receiveBefore[T any](t *testing.T, ctx context.Context, events <-chan T, message string) T {
	t.Helper()
	select {
	case value := <-events:
		return value
	case <-ctx.Done():
		t.Fatalf("%s: %v", message, ctx.Err())
		var zero T
		return zero
	}
}

func await(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for device state")
}

func assertRejectedToken(t *testing.T, srv *httptest.Server, id, token string) {
	t.Helper()
	assertRejectedHandshake(t, srv, id, token, http.StatusUnauthorized)
}

func assertRejectedHandshake(t *testing.T, srv *httptest.Server, id, token string, status int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	headers := http.Header{"X-Device-Id": {id}, "Authorization": {"Bearer " + token}}
	c, response, err := websocket.Dial(ctx, agentURL(srv.URL), &websocket.DialOptions{HTTPHeader: headers})
	if c != nil {
		_ = c.CloseNow()
	}
	if response != nil && response.Body != nil {
		_ = response.Body.Close()
	}
	testutil.Requiref(t, err != nil && response != nil && response.StatusCode == status, "want HTTP %d, got response=%v error=%v", status, response, err)
}

func assertDisconnected(t *testing.T, c *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if env, _, err := readHubFrame(ctx, c); err == nil {
		t.Fatalf("revoked connection remained usable: %s", env.Type)
	} else if ctx.Err() != nil {
		t.Fatal("revoked connection did not close immediately")
	}
}

type testJobHandler struct {
	connected    func(context.Context, string, string, uint64, device.Info, []string, []string) ([]string, []string, error)
	disconnected func(context.Context, string, uint64)
	progress     func(string, uint64, string, JobProgress)
	result       func(context.Context, string, string, uint64, string, device.Result, *ExecStats) bool
	credentials  func(context.Context, string) ([]string, error)
}

func (h *testJobHandler) JobConnected(ctx context.Context, id, hash string, conn uint64, info device.Info, active, pending []string) ([]string, []string, error) {
	if h.connected != nil {
		return h.connected(ctx, id, hash, conn, info, active, pending)
	}
	return nil, nil, nil
}

func (h *testJobHandler) JobDisconnected(ctx context.Context, id, _ string, conn uint64) {
	if h.disconnected != nil {
		h.disconnected(ctx, id, conn)
	}
}

func (h *testJobHandler) JobProgress(id, _ string, conn uint64, jobID string, progress JobProgress) {
	if h.progress != nil {
		h.progress(id, conn, jobID, progress)
	}
}

func (h *testJobHandler) JobResult(ctx context.Context, id, _, hash string, conn uint64, jobID string, result device.Result, stats *ExecStats) bool {
	if h.result != nil {
		return h.result(ctx, id, hash, conn, jobID, result, stats)
	}
	return false
}

func (h *testJobHandler) JobCredentialsChanged(ctx context.Context, id, _ string) ([]string, error) {
	if h.credentials != nil {
		return h.credentials(ctx, id)
	}
	return nil, nil
}
