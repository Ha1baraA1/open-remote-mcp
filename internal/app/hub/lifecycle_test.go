//go:build linux && !android

package hub

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	tunnelproto "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	collectorv1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

func testHubConfig(t *testing.T) config.HubConfig {
	t.Helper()
	t.Setenv("REMOTE_MCP_ADMIN_TOKEN", strings.Repeat("a", 32))
	for _, name := range []string{"REMOTE_MCP_SECRET_ENCRYPTION_KEY", "REMOTE_MCP_OAUTH_KEY"} {
		t.Setenv(name, "")
		t.Setenv(name+"_PREVIOUS", "")
		testutil.NoError(t, os.Unsetenv(name))
	}
	return config.HubConfig{
		PublicURL: "http://127.0.0.1:8080", ConsoleOrigin: "http://127.0.0.1:8083",
		AllowInsecureLoopback: true, MCPAuthMode: config.MCPAuthModePATOnly,
		ConsoleAuth: config.ConsoleAuthConfig{Mode: config.ConsoleAuthModeProxyHeader},
	}
}

func openTestStore(t *testing.T, cfg *config.HubConfig) *store.Store {
	t.Helper()
	db, err := openStore(t.Context(), cfg.ConsoleAuth.Mode)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func lifecycleCaller(t *testing.T, db *store.Store) (context.Context, device.ResolvedTarget) {
	t.Helper()
	owner, err := db.BootstrapAdmin(t.Context(), store.User{ProxyUsername: "alice", DisplayName: "Alice"})
	testutil.NoError(t, err)
	pat, _, err := db.CreateAccessToken(t.Context(), store.CreateAccessTokenInput{
		Name: "lifecycle-test", OwnerUserID: owner.ID, ExpectedUserEpoch: owner.TokenEpoch, DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	call := device.CallInfo{AuthType: "pat", ClientID: store.PATClientPrefix + pat.ID, GrantID: pat.GrantID,
		OwnerUserID: owner.ID, UserEpoch: pat.UserEpoch, TokenEpoch: pat.Epoch, DeviceScope: pat.DeviceScope}
	_, err = db.CreateDeviceOwned(t.Context(), "pc", "PC", owner.ID)
	testutil.NoError(t, err)
	d, err := db.Device(t.Context(), "pc")
	testutil.NoError(t, err)
	target := device.ResolvedTarget{DeviceID: d.ID, OwnerUserID: owner.ID, TokenHash: d.TokenHash, Generation: 1,
		Info: device.Info{ID: d.ID, OwnerUserID: owner.ID, Online: true, Platform: "linux"}}
	return device.WithCallInfo(t.Context(), call), target
}

type drainingToolCaller struct {
	target  device.DeviceRecord
	started chan<- struct{}
	release <-chan struct{}
}

func (d drainingToolCaller) GetDevice(_ context.Context, owner, id string) (device.DeviceRecord, bool, error) {
	return d.target, d.target.Info.ID == id && d.target.Info.OwnerUserID == owner, nil
}

func (d drainingToolCaller) ListOwnedRecords(_ context.Context, owner string) ([]device.DeviceRecord, error) {
	if d.target.Info.OwnerUserID == owner {
		return []device.DeviceRecord{d.target}, nil
	}
	return nil, nil
}

func (d drainingToolCaller) Call(ctx context.Context, _ device.ResolvedTarget, name string, _ json.RawMessage) device.CallResult {
	if name != "read_file" {
		return device.CallResult{Result: device.StatusFailure("unexpected_dispatch", "pending request reached executor")}
	}
	close(d.started)
	select {
	case <-d.release:
		return device.CallResult{Result: device.Result{Value: "completed"}}
	case <-ctx.Done():
		return device.CallResult{Result: device.StatusFailure("cancelled", "active request was cancelled")}
	}
}

func TestHubDrainResolvesWaitingApprovalsAndLetsStartedCallsFinish(t *testing.T) {
	cfg, _, _ := postgresHubLeaseFixture(t)
	db := openTestStore(t, cfg)
	callCtx, target := lifecycleCaller(t, db)
	testutil.NoError(t, db.SetToolPolicies(callCtx, "*", map[string]string{"read_file": "allow", "write_file": "ask"}))
	pending := make(chan struct{})
	queue := toolpolicy.NewHumanQueue(func(_ string, _ int, delta int) {
		if delta == 1 {
			close(pending)
		}
	})
	started, release := make(chan struct{}), make(chan struct{})
	caller := drainingToolCaller{target: device.DeviceRecord{Info: target.Info, TokenHash: target.TokenHash, Epoch: target.Generation}, started: started, release: release}
	router := toolpolicy.NewRouter(db, caller, queue, nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := device.WithCallInfo(r.Context(), device.CallInfoFrom(callCtx))
		result := router.Call(ctx, target, device.ExecRequest{Name: strings.TrimPrefix(r.URL.Path, "/"), Args: json.RawMessage(`{"path":"test"}`)})
		_ = json.NewEncoder(w).Encode(result.Result)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	invoke := func(path string) <-chan device.Result {
		result := make(chan device.Result, 1)
		go func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
			resp, err := server.Client().Do(req)
			if err != nil {
				result <- device.StatusFailure("http_error", err.Error())
				return
			}
			defer resp.Body.Close()
			var body device.Result
			if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&body) != nil {
				body = device.StatusFailure("http_error", "invalid response")
			}
			result <- body
		}()
		return result
	}
	await := func(name string, done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", name)
		}
	}
	active := invoke("/read_file")
	await("active dispatch", started)
	waiting := invoke("/write_file")
	await("human approval", pending)
	releaseCall := sync.OnceFunc(func() { close(release) })
	defer releaseCall()
	shutdown := make(chan struct{})
	life := hubLifecycle{log: slog.New(slog.DiscardHandler), approvals: queue, listeners: hubListeners{{server: server.Config}}}
	go func() {
		defer close(shutdown)
		life.shutdown()
	}()
	select {
	case got := <-waiting:
		testutil.Requiref(t, got.Meta != nil && got.Meta.Status == "denied", "waiting approval response = %+v, want declined approval", got)
	case <-ctx.Done():
		t.Fatal("waiting approval consumed the HTTP drain budget")
	}
	select {
	case got := <-active:
		t.Fatalf("started call ended during approval drain: %+v", got)
	default:
	}
	releaseCall()
	got := <-active
	fields, _ := got.Value.(map[string]any)
	testutil.Requiref(t, !got.IsError && fields["result"] == "completed", "started call did not finish during HTTP drain: %+v", got)
	await("Hub shutdown", shutdown)
}

type stalledShutdownClose struct {
	release  <-chan struct{}
	finished chan<- struct{}
}

func (c stalledShutdownClose) Close() error {
	<-c.release
	close(c.finished)
	return nil
}

func TestHubShutdownDeadlineIncludesDatabaseClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release, dbDone := make(chan struct{}), make(chan struct{})
		defer close(release)
		life := hubLifecycle{
			db:  stalledShutdownClose{release, dbDone},
			log: slog.New(slog.DiscardHandler),
		}
		started := time.Now()
		life.shutdown()
		if elapsed := time.Since(started); elapsed != 62*time.Second {
			t.Fatalf("shutdown with stalled resources took %v, want 62s total", elapsed)
		}
	})
}

func TestHubExportsHTTPEntrySpans(t *testing.T) {
	cfg, _, _ := postgresHubLeaseFixture(t)
	t.Setenv("REMOTE_MCP_OAUTH_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32)))
	t.Setenv("OTEL_TRACES_SAMPLER", "always_on")
	t.Setenv("OTEL_EXPORTER_OTLP_COMPRESSION", "none")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", "none")
	cfg.MCPAuthMode = config.MCPAuthModeOAuthAndPAT
	seen := make(map[string]int)
	var mu sync.Mutex
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		var batch collectorv1.ExportTraceServiceRequest
		if r.Method != http.MethodPost || r.URL.Path != "/v1/traces" || err != nil || proto.Unmarshal(data, &batch) != nil {
			http.Error(w, "invalid trace export", http.StatusBadRequest)
			return
		}
		mu.Lock()
		for _, resource := range batch.ResourceSpans {
			for _, scope := range resource.ScopeSpans {
				for _, span := range scope.Spans {
					seen[span.Name]++
				}
			}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()
	cfg.Telemetry.OTLPEndpoint = collector.URL + "/v1/traces"
	testutil.NoError(t, cfg.Validate())
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	hub := startTestHub(t, ctx, cfg, 8*time.Second)
	for _, endpoint := range []struct {
		address, path string
		want          int
	}{
		{hub.listen.Public, "/.well-known/oauth-authorization-server", http.StatusOK},
		{hub.listen.Agent, tunnelproto.ConnectPath, http.StatusUnauthorized},
		{hub.listen.Console, "/api/session", http.StatusForbidden},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+endpoint.address+endpoint.path, nil)
		testutil.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		testutil.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != endpoint.want {
			t.Errorf("GET %s returned %d, want %d", endpoint.path, resp.StatusCode, endpoint.want)
		}
	}
	hub.stop(t)
	mu.Lock()
	defer mu.Unlock()
	for _, name := range []string{"oauth.http", "agent.connect", "console.http"} {
		if seen[name] != 1 {
			t.Errorf("missing entry span %q: %v", name, seen)
		}
	}
	if seen["unknown"] != 0 {
		t.Errorf("unregistered entry span names: %v", seen)
	}
}
