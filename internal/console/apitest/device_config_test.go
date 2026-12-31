package apitest

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

const configSecret = "super-secret-token-value"

type configFixture struct {
	*fixture
	generation string
	t          *testing.T
	managed    *tunneltest.Managed
	decorate   func(*proto.AgentConfigReport)
	token      string
	url        string
	stop       func()
}

func (c *configFixture) startAgent(t *testing.T) {
	t.Helper()
	previousEpoch := c.manager.LiveSnapshot()["pc"].Epoch
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runErr error
	hooks := agent.AgentUpdateHooks{
		Info:    agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		HostEnv: proto.HostEnv{Hostname: "test-pc", OSUser: "test-user", InstanceID: "10101010-1010-4010-8010-101010101010"},
		UpdateStatus: func(_ context.Context, _ time.Time, update func(*agentconfig.AgentLocalStatus) error) error {
			return update(&agentconfig.AgentLocalStatus{})
		},
		Runtime: &agent.AgentRuntimeHooks{
			Current: func() (proto.RuntimeBoot, []string) {
				return proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}}, c.managed.IsolatedPaths()
			},
			Apply: func(context.Context, proto.RuntimeSet) (proto.RuntimeState, []string, error) {
				t.Error("unexpected runtime change in configuration test")
				return proto.RuntimeState{}, nil, proto.ErrAgentRuntimeUnavailable
			},
		},
		Config: &agent.AgentConfigHooks{
			Current: func() proto.AgentConfigReport {
				report := c.managed.Current()
				if c.decorate != nil {
					c.decorate(&report)
				}
				return report
			},
			Apply: c.managed.Apply,
		},
	}
	executor := configTestExecutor{}
	facts := proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: "/home/pc", Shell: "/bin/sh"}}
	go func() {
		defer close(done)
		runErr = agent.RunWithOptions(ctx, "ws"+strings.TrimPrefix(c.url, "http")+"/agent/connect", "pc", c.token, facts, executor, nil, hooks,
			agent.RunOptions{ReconnectWait: func(ctx context.Context, _ time.Duration) error { return ctx.Err() }})
	}()
	c.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Agent did not stop")
		}
	})
	t.Cleanup(c.stop)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if live := c.manager.LiveSnapshot()["pc"]; live.Online && live.Epoch > previousEpoch {
			break
		}
		select {
		case <-done:
			t.Fatalf("agent stopped before registration: %v", runErr)
		default:
		}
		testutil.Require(t, !time.Now().After(deadline), "agent did not connect")
		time.Sleep(10 * time.Millisecond)
	}
	for {
		w := c.get("/api/devices/pc/config")
		var overview struct {
			Generation string
			CanEdit    bool
		}
		if w.Code == http.StatusOK && json.Unmarshal(w.Body.Bytes(), &overview) == nil && overview.CanEdit {
			c.generation = overview.Generation
			return
		}
		testutil.Require(t, !time.Now().After(deadline), "agent configuration was not reported")
		time.Sleep(10 * time.Millisecond)
	}
}

func (c *configFixture) disconnect(t *testing.T) {
	t.Helper()
	c.stop()
	deadline := time.Now().Add(5 * time.Second)
	for c.manager.LiveSnapshot()["pc"].Online {
		testutil.Require(t, !time.Now().After(deadline), "agent did not disconnect")
		time.Sleep(10 * time.Millisecond)
	}
}

type configTestExecutor struct{}

func (configTestExecutor) Execute(context.Context, device.ExecRequest) device.Result {
	return device.Result{Value: "ok"}
}

func newConfigFixture(t *testing.T, mutate func(*tunneltest.Managed), options ...func(*console.Config)) *configFixture {
	t.Helper()
	f := newFixture(t, options...)
	ring, err := secretbox.NewKeyring(make([]byte, 32))
	testutil.NoError(t, err)
	testutil.NoError(t, f.db.VerifyAndUpgradeSecrets(context.Background(), ring))
	token, _ := f.create(t, "pc", "PC")
	server := httptest.NewServer(f.manager.Handler())
	t.Cleanup(server.Close)
	c := &configFixture{fixture: f, t: t, managed: tunneltest.NewManaged("/home/pc"), token: token, url: server.URL}
	if mutate != nil {
		mutate(c.managed)
	}
	c.startAgent(t)
	return c
}

func (c *configFixture) get(path string, changes ...func(*http.Request)) *httptest.ResponseRecorder {
	return c.request(http.MethodGet, path, nil, append([]func(*http.Request){acceptJSON}, changes...)...)
}

func (c *configFixture) postJSON(path string, body any, changes ...func(*http.Request)) *httptest.ResponseRecorder {
	if data, ok := body.(map[string]any); ok && data["expectedVersion"] != nil && data["stateRevision"] == nil {
		state, err := c.db.ConfigState(c.t.Context(), "pc")
		if err != nil {
			c.t.Fatal(err)
		}
		data = maps.Clone(data)
		data["stateRevision"] = state.StateRevision
		body = data
	}
	raw, _ := json.Marshal(body)
	return c.postRaw(path, "application/json", raw, changes...)
}

func (c *configFixture) postRaw(path, contentType string, raw []byte, changes ...func(*http.Request)) *httptest.ResponseRecorder {
	method := http.MethodPost
	if path == "/api/devices/pc/config" {
		method = http.MethodPut
	}
	r := httptest.NewRequest(method, origin+path, bytes.NewReader(raw))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Accept", "application/json")
	matchDevice(c.generation)(r)
	switch path {
	case "/api/devices/pc/config", "/api/devices/pc/config/rollback", "/api/devices/pc/config/adopt":
		confirmReauth(r)
	}
	return c.serve(r, changes...)
}

type editBody map[string]any

func edit(files, terminal map[string]any) editBody {
	cfg := editBody{"workspace": "/home/pc"}
	if files != nil {
		cfg["files"] = files
	}
	if terminal != nil {
		cfg["terminal"] = terminal
	}
	return cfg
}

func publishBody(expected int, cfg editBody, extra map[string]any) map[string]any {
	body := map[string]any{"expectedVersion": expected, "config": cfg}
	maps.Copy(body, extra)
	return body
}

type outcome struct {
	Version       int64
	StateRevision int64
	Status        string
	Result        string
	Escalations   []struct{ Field string }
}

func TestDeviceConfigPublishPreviewAndSecrets(t *testing.T) {
	c := newConfigFixture(t, nil)
	overview := decodeJSON[struct {
		Online, CanEdit, LocalRestrictionsSet bool
		Status, ManagedState                  string
		Reported                              struct{ Workspace string }
		Capabilities                          struct {
			Shells []struct {
				Path      string
				Supported bool
			}
		}
	}](t, c.get("/api/devices/pc/config"), http.StatusOK)
	if !overview.Online || !overview.CanEdit || overview.LocalRestrictionsSet || overview.Status != "unmanaged" || overview.ManagedState != "absent" ||
		overview.Reported.Workspace != "/home/pc" || len(overview.Capabilities.Shells) != 2 {
		t.Fatalf("baseline overview: %+v", overview)
	}
	// A dry run reports problems and escalations without creating a version.
	check := decodeJSON[struct {
		Valid       bool
		Fields      []config.FieldError
		Escalations []struct{ Field string }
	}](t, c.postJSON("/api/devices/pc/config/check", publishBody(0, edit(map[string]any{"allowed_roots": []string{"/home/pc", "/etc"}}, nil), nil)), http.StatusOK)
	if !check.Valid || len(check.Escalations) != 1 || check.Escalations[0].Field != "files.allowed_roots" {
		t.Fatalf("check: %+v", check)
	}
	invalid := c.postJSON("/api/devices/pc/config/check", publishBody(0, edit(map[string]any{"deny_names": []string{"a/b"}}, nil), nil))
	if invalid.Code != http.StatusOK || !strings.Contains(invalid.Body.String(), `"valid":false`) || !strings.Contains(invalid.Body.String(), "files.deny_names[0]") {
		t.Fatalf("invalid check: %d %s", invalid.Code, invalid.Body.String())
	}
	secretEnv := map[string]any{"env": map[string]any{"GITHUB_TOKEN": map[string]any{"value": configSecret}, "HOME_DIR": map[string]any{"value": "${env:HOME}"}}}
	// Any change to terminal.env widens what commands can do, so it is confirmed like a wider root.
	if w := c.postJSON("/api/devices/pc/config", publishBody(0, edit(nil, secretEnv), nil)); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "terminal.env") {
		t.Fatalf("environment change without confirmation: %d %s", w.Code, w.Body.String())
	}
	confirmed := map[string]any{"confirmEscalation": true}
	first := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(0, edit(map[string]any{"deny_names": []string{".env"}}, secretEnv), confirmed)), http.StatusOK)
	if first.Version != 1 || first.StateRevision <= 1 || first.Status != "applied" || first.Result != "ok" || c.managed.Version() != 1 || c.managed.Config().Terminal.Env["GITHUB_TOKEN"] != configSecret {
		t.Fatalf("first publication: %+v", first)
	}
	for _, path := range []string{"/api/devices/pc/config", "/api/devices/pc/config/versions", "/api/devices/pc/config/versions/1"} {
		if body := c.get(path).Body.String(); strings.Contains(body, configSecret) || !strings.Contains(body, "GITHUB_TOKEN") && path != "/api/devices/pc/config/versions" {
			t.Fatalf("%s leaked or omitted the variable: %s", path, body)
		}
	}
	applied := decodeJSON[struct {
		Status         string
		DesiredVersion int64
		AppliedVersion int64
		Desired        struct {
			Version int64
			Config  struct {
				Terminal struct {
					Env map[string]struct {
						Ref string
						Set bool
					}
				}
			}
			EnvMeta map[string]struct {
				Source  string
				Version int64
			}
		}
	}](t, c.get("/api/devices/pc/config"), http.StatusOK)
	env := applied.Desired.Config.Terminal.Env
	if applied.Status != "applied" || applied.AppliedVersion != 1 || !env["GITHUB_TOKEN"].Set || env["GITHUB_TOKEN"].Ref != "" ||
		env["HOME_DIR"].Ref != "${env:HOME}" || applied.Desired.EnvMeta["GITHUB_TOKEN"].Source != "published" {
		t.Fatalf("applied overview: %+v", applied)
	}
	if logs := c.logs.String(); strings.Contains(logs, configSecret) || !strings.Contains(logs, `"audit_type":"console.device.config.publish"`) || !strings.Contains(logs, `"owner_user_id"`) {
		t.Fatalf("audit log is missing the publication or contains a secret:\n%s", logs)
	}
	// An unchanged variable is kept by reference; a variable that never existed cannot be.
	keep := map[string]any{"env": map[string]any{"GITHUB_TOKEN": map[string]any{"keep": true}, "HOME_DIR": map[string]any{"value": "${env:HOME}"}}}
	second := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(1, edit(map[string]any{"deny_names": []string{".env", ".git"}}, keep), nil)), http.StatusOK)
	if second.Version != 2 || second.Status != "applied" || c.managed.Config().Terminal.Env["GITHUB_TOKEN"] != configSecret {
		t.Fatalf("keep: %+v", second)
	}
	missing := c.postJSON("/api/devices/pc/config", publishBody(2, edit(nil, map[string]any{"env": map[string]any{"NEVER_SET": map[string]any{"keep": true}}}), nil))
	if missing.Code != http.StatusUnprocessableEntity || !strings.Contains(missing.Body.String(), "terminal.env.NEVER_SET") {
		t.Fatalf("keeping an unknown variable: %d %s", missing.Code, missing.Body.String())
	}
	if stale := c.postJSON("/api/devices/pc/config", publishBody(1, edit(nil, nil), nil)); stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), "config_stale") {
		t.Fatalf("stale editor: %d %s", stale.Code, stale.Body.String())
	}
	rolled := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config/rollback", map[string]any{"expectedVersion": 2, "version": 1, "confirmEscalation": true}), http.StatusOK)
	if rolled.Version != 3 || rolled.Status != "applied" || len(c.managed.Config().Files.DenyNames) != 1 || len(rolled.Escalations) != 1 {
		t.Fatalf("rollback: %+v", rolled)
	}
	versions := decodeJSON[struct {
		Versions []struct {
			Version, SourceVersion int64
			Source                 string
			Desired, Applied       bool
			Changes                []config.Change
		}
	}](t, c.get("/api/devices/pc/config/versions"), http.StatusOK)
	if len(versions.Versions) != 3 || versions.Versions[0].Source != "rollback" || versions.Versions[0].SourceVersion != 1 || !versions.Versions[0].Desired ||
		!versions.Versions[0].Applied || len(versions.Versions[0].Changes) == 0 {
		t.Fatalf("history: %+v", versions)
	}
}

func TestDeviceConfigEscalationRequiresConfirmationAndRecentAuthentication(t *testing.T) {
	c := newConfigFixture(t, nil)
	widened := edit(map[string]any{"allowed_roots": []string{"/home/pc", "/etc"}}, nil)
	unconfirmed := c.postJSON("/api/devices/pc/config", publishBody(0, widened, nil))
	if unconfirmed.Code != http.StatusConflict || !strings.Contains(unconfirmed.Body.String(), "escalation_required") || !strings.Contains(unconfirmed.Body.String(), "/etc") {
		t.Fatalf("unconfirmed escalation: %d %s", unconfirmed.Code, unconfirmed.Body.String())
	}
	removeConfirmation := func(r *http.Request) { r.Header.Del("X-Console-Reauth-Confirm") }
	noReauth := c.postJSON("/api/devices/pc/config", publishBody(0, widened, map[string]any{"confirmEscalation": true}), removeConfirmation)
	if noReauth.Code != http.StatusForbidden || !strings.Contains(noReauth.Body.String(), "reauth_required") {
		t.Fatalf("escalation without recent authentication: %d %s", noReauth.Code, noReauth.Body.String())
	}
	testutil.Require(t, c.managed.Version() == 0, "a refused escalation reached the Agent")
	ok := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(0, widened, map[string]any{"confirmEscalation": true})), http.StatusOK)
	testutil.Requiref(t, ok.Status == "applied" && len(ok.Escalations) == 1, "confirmed escalation: %+v", ok)
	logs := c.logs.String()
	if !strings.Contains(logs, `"escalated":true`) || !strings.Contains(logs, `"reauthenticated":false`) || !strings.Contains(logs, `"proxy_identity_confirmed":true`) {
		t.Fatalf("audit log does not record the escalation:\n%s", logs)
	}
	// Narrowing needs identity confirmation but does not require escalation confirmation.
	if w := c.postJSON("/api/devices/pc/config", publishBody(1, edit(nil, nil), nil), removeConfirmation); w.Code != http.StatusForbidden {
		t.Fatalf("write without reauthentication: %d %s", w.Code, w.Body.String())
	}
	narrowed := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(1, edit(map[string]any{"deny_names": []string{".env"}}, nil), nil)), http.StatusOK)
	testutil.Requiref(t, narrowed.Status == "applied", "narrowing: %+v", narrowed)
}

func TestDeviceConfigIsHiddenFromOtherUsersAndValidatesRequests(t *testing.T) {
	c := newConfigFixture(t, nil)
	for _, path := range []string{"/api/devices/pc/config", "/api/devices/pc/config/versions", "/api/devices/pc/config/versions/1"} {
		if w := c.get(path, asBob); w.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	for suffix, body := range map[string]map[string]any{
		"":                   publishBody(0, edit(nil, nil), nil),
		"/check":             publishBody(0, edit(nil, nil), nil),
		"/rollback":          {"expectedVersion": 0, "version": 1},
		"/adopt":             {"expectedVersion": 0},
		"/strip-unsupported": {"version": 1, "expectedVersion": 0},
	} {
		if w := c.postJSON("/api/devices/pc/config"+suffix, body, asBob); w.Code != http.StatusNotFound {
			t.Fatalf("%s: %d %s", suffix, w.Code, w.Body.String())
		}
	}
	for name, tc := range map[string]struct {
		contentType string
		body        string
		status      int
	}{
		"form content type": {"application/x-www-form-urlencoded", `revision=1&settings={}`, http.StatusUnsupportedMediaType},
		"duplicate keys":    {"application/json", `{"expectedVersion":0,"expectedVersion":1,"config":{"workspace":"/home/pc"}}`, http.StatusBadRequest},
		"folded duplicates": {"application/json", `{"expectedVersion":0,"config":{"workspace":"/home/pc","Workspace":"/etc"}}`, http.StatusBadRequest},
		"unknown field":     {"application/json", `{"expectedVersion":0,"stateRevision":1,"config":{"workspace":"/home/pc","protected_paths":[]}}`, http.StatusBadRequest},
		"reauth in body":    {"application/json", `{"expectedVersion":0,"stateRevision":1,"config":{"workspace":"/home/pc"},"reauthConfirm":true}`, http.StatusBadRequest},
		"missing revision":  {"application/json", `{"expectedVersion":0,"config":{"workspace":"/home/pc"}}`, http.StatusBadRequest},
		"null revision":     {"application/json", `{"expectedVersion":0,"stateRevision":null,"config":{"workspace":"/home/pc"}}`, http.StatusBadRequest},
		"trailing data":     {"application/json", `{"expectedVersion":0,"config":{"workspace":"/home/pc"}} {}`, http.StatusBadRequest},
		"missing config":    {"application/json", `{"expectedVersion":0}`, http.StatusBadRequest},
		"oversized":         {"application/json", `{"expectedVersion":0,"config":{"workspace":"/home/pc","files":{"deny_names":["` + strings.Repeat("x", 129<<10) + `"]}}}`, http.StatusRequestEntityTooLarge},
	} {
		if w := c.postRaw("/api/devices/pc/config", tc.contentType, []byte(tc.body)); w.Code != tc.status {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	testutil.Require(t, c.managed.Version() == 0, "an invalid request reached the Agent")
	other := c.postRaw("/api/devices/pc/config", "application/json", []byte(`{}`), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") })
	if other.Code != http.StatusForbidden {
		t.Fatalf("cross-origin write: %d", other.Code)
	}
}

func TestDeviceConfigAdoptAndUnsupportedFields(t *testing.T) {
	c := newConfigFixture(t, func(m *tunneltest.Managed) {
		m.SetState(proto.ManagedAbsent, 0, config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Env: map[string]string{"API_KEY": configSecret}}})
	})
	needed := c.postJSON("/api/devices/pc/config/adopt", map[string]any{"expectedVersion": 0})
	if needed.Code != http.StatusUnprocessableEntity || !strings.Contains(needed.Body.String(), "config_secrets_required") || !strings.Contains(needed.Body.String(), "API_KEY") {
		t.Fatalf("adopt without secrets: %d %s", needed.Code, needed.Body.String())
	}
	unconfirmed := c.postJSON("/api/devices/pc/config/adopt", map[string]any{"expectedVersion": 0, "secrets": map[string]string{"API_KEY": configSecret}})
	if unconfirmed.Code != http.StatusConflict || !strings.Contains(unconfirmed.Body.String(), "escalation_required") {
		t.Fatalf("adopting a supplied secret without confirmation: %d %s", unconfirmed.Code, unconfirmed.Body.String())
	}
	adopted := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config/adopt", map[string]any{
		"expectedVersion": 0, "secrets": map[string]string{"API_KEY": configSecret}, "confirmEscalation": true,
	}), http.StatusOK)
	testutil.Requiref(t, adopted.Version == 1 && adopted.Status == "applied" && c.managed.Version() == 1, "adopt: %+v", adopted)
	// An Agent that no longer declares terminal.env cannot receive a rollback that uses it.
	c.disconnect(t)
	c.managed.Fields = config.ManagedFields()[:len(config.ManagedFields())-1]
	c.startAgent(t)
	rolled := c.postJSON("/api/devices/pc/config/rollback", map[string]any{"expectedVersion": 1, "version": 1})
	if rolled.Code != http.StatusConflict || !strings.Contains(rolled.Body.String(), "unsupported_fields") || !strings.Contains(rolled.Body.String(), "terminal.env") {
		t.Fatalf("rollback to unsupported content: %d %s", rolled.Code, rolled.Body.String())
	}
	testutil.Require(t, c.managed.Version() == 1, "a rollback with unsupported fields reached the Agent")
	strip := decodeJSON[struct {
		Config  map[string]any
		Removed []string
		EnvMeta map[string]any
	}](t, c.postJSON("/api/devices/pc/config/strip-unsupported", map[string]any{"version": 1, "expectedVersion": 1}), http.StatusOK)
	testutil.Requiref(t, len(strip.Removed) == 1 && strip.Removed[0] == "terminal.env", "strip: %+v", strip)
	if strip.EnvMeta == nil || len(strip.EnvMeta) != 0 {
		t.Fatalf("stripped environment must not retain origins: %+v", strip.EnvMeta)
	}
	if body, _ := json.Marshal(strip); strings.Contains(string(body), configSecret) {
		t.Fatal("the stripped draft carried a credential")
	}
	published := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(1, strip.Config, map[string]any{"confirmEscalation": true})), http.StatusOK)
	if published.Version != 2 || published.Status != "applied" || len(c.managed.Config().Terminal.Env) != 0 {
		t.Fatalf("publishing the stripped draft: %+v", published)
	}
}

func TestDeviceConfigOfflineReadOnlySnapshots(t *testing.T) {
	const path = "/api/devices/pc/config"
	for _, tc := range []struct {
		mode string
		code string
	}{
		{proto.ManagedReset, "config_requires_online"},
		{proto.ManagedAbsent, "config_read_only"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			c := newConfigFixture(t, func(m *tunneltest.Managed) { m.SetState(tc.mode, 0, m.Config()) })
			c.disconnect(t)
			if tc.mode == proto.ManagedAbsent {
				testutil.NoError(t, c.db.SetDeviceEnabledOwned(t.Context(), "pc", false, c.aliceID))
			}
			view := decodeJSON[struct {
				Online, CanRead, CanEdit, CanQueue, RequiresOnline bool
				Reported                                           struct{ Workspace string }
			}](t, c.get(path), http.StatusOK)
			if !view.CanRead || view.Reported.Workspace != "/home/pc" || view.Online || view.CanQueue || view.CanEdit || view.RequiresOnline != (tc.mode == proto.ManagedReset) {
				t.Fatalf("wrong snapshot access: %+v", view)
			}
			problem := decodeJSON[console.Problem](t, c.postJSON(path, publishBody(0, edit(nil, nil), nil)), http.StatusConflict)
			if st, err := c.db.ConfigState(t.Context(), "pc"); err != nil || st.DesiredVersion != 0 || problem.Code != tc.code {
				t.Fatalf("read-only publication: %+v desired=%d err=%v", problem, st.DesiredVersion, err)
			}
		})
	}
}

func TestDeviceConfigCanKeepButNotReselectLocalWrapper(t *testing.T) {
	const path, shell = "/api/devices/pc/config", "/opt/local/login-shell"
	c := newConfigFixture(t, nil)
	c.stop()
	local := c.managed.Config()
	local.Terminal.Shell = shell
	c.managed.SetStartup(local)
	c.decorate = func(report *proto.AgentConfigReport) {
		report.Capabilities.Shells = append(report.Capabilities.Shells,
			device.Shell{Path: shell, Family: "custom", Source: proto.StartupShellSource, Supported: true})
	}
	c.startAgent(t)
	keep := edit(map[string]any{"deny_names": []string{"cache"}}, map[string]any{"shell": shell})
	if got := decodeJSON[outcome](t, c.postJSON(path, publishBody(0, keep, nil)), http.StatusOK); got.Status != "applied" {
		t.Fatalf("retaining local shell: %+v", got)
	}
	auto := publishBody(1, edit(nil, nil), map[string]any{"confirmEscalation": true})
	decodeJSON[outcome](t, c.postJSON(path, auto), http.StatusOK)
	preview := c.postJSON(path+"/check", publishBody(2, keep, nil))
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), config.CodeShellMissing) {
		t.Fatalf("selecting undiscovered shell: %d %s", preview.Code, preview.Body.String())
	}
}

func TestDeviceConfigDiagnosticsAndStateRevision(t *testing.T) {
	c := newConfigFixture(t, nil, func(cfg *console.Config) {
		cfg.Redaction.ExtraPatterns = []string{"private-marker"}
	})
	const path = "/api/devices/pc/config"
	first := decodeJSON[outcome](t, c.postJSON(path, publishBody(0, edit(nil, nil), nil)), http.StatusOK)
	c.disconnect(t)
	c.managed.SetStartup(config.ManagedConfig{
		Workspace: "/home/startup", Terminal: config.TerminalConfig{Env: map[string]string{"TOKEN": configSecret}},
	})
	c.managed.SetIsolated("/var/log/pc-private-marker", "/var/log/pc-private-marker")
	c.decorate = func(report *proto.AgentConfigReport) {
		report.State.Fallbacks = []proto.FieldFallback{{
			Field: "terminal.shell", Reason: "shell_unavailable", Configured: "/bin/private-marker", Effective: "/bin/sh",
		}}
	}
	c.managed.Result = proto.ConfigRejected
	c.startAgent(t)
	w := c.get(path)
	view := decodeJSON[struct {
		StateRevision  int64
		DesiredVersion int64
		StartupConfig  struct {
			Workspace string
			Terminal  struct{ Env map[string]struct{ Set bool } }
		}
		StartupDiff   []config.Change
		Fallbacks     []proto.FieldFallback
		IsolatedPaths []string
	}](t, w, http.StatusOK)
	if view.StateRevision <= first.StateRevision || view.DesiredVersion != first.Version ||
		view.StartupConfig.Workspace != "/home/startup" || !view.StartupConfig.Terminal.Env["TOKEN"].Set ||
		len(view.StartupDiff) == 0 || view.StartupDiff[0].Field != "workspace" ||
		len(view.Fallbacks) != 1 || view.Fallbacks[0].Configured != "/bin/[redacted]" || view.Fallbacks[0].Effective != "/bin/sh" ||
		len(view.IsolatedPaths) != 1 || view.IsolatedPaths[0] != "/var/log/pc-[redacted]" {
		t.Fatalf("configuration diagnostics: %s", w.Body.String())
	}
	for _, forbidden := range []string{configSecret, config.EnvHash("TOKEN", configSecret), "startupDrift", "private-marker"} {
		if strings.Contains(w.Body.String(), forbidden) {
			t.Fatalf("overview exposed %q: %s", forbidden, w.Body.String())
		}
	}
	for _, suffix := range []string{"", "/check"} {
		draft := publishBody(int(first.Version), edit(nil, nil), map[string]any{"stateRevision": first.StateRevision})
		problem := decodeJSON[console.Problem](t, c.postJSON(path+suffix, draft), http.StatusConflict)
		if problem.Code != "config_stale" {
			t.Fatalf("route %s accepted a stale state revision: %+v", path+suffix, problem)
		}
	}
	candidate := edit(map[string]any{"deny_names": []string{".env"}}, nil)
	rejected := decodeJSON[outcome](t, c.postJSON(path, publishBody(int(first.Version), candidate, nil)), http.StatusOK)
	after := decodeJSON[struct {
		StateRevision int64
		Attempt       *struct {
			Version int64
			State   string
			At      *time.Time
			Error   *struct{ Result string }
		}
	}](t, c.get(path), http.StatusOK)
	if rejected.Result != proto.ConfigRejected || rejected.StateRevision != after.StateRevision || after.Attempt == nil ||
		after.Attempt.Version != rejected.Version || after.Attempt.State != "rejected" || after.Attempt.At == nil ||
		after.Attempt.Error == nil || after.Attempt.Error.Result != proto.ConfigRejected {
		t.Fatalf("rejection diagnostics: publication=%+v overview=%+v", rejected, after)
	}

	c.stop()
	c.managed.SetState(proto.ManagedIncompatible, 0, config.ManagedConfig{Workspace: "/home/pc"})
	c.decorate = func(report *proto.AgentConfigReport) {
		report.State.Degraded.Message = "canceled loading private-marker"
	}
	c.startAgent(t)
	degraded := decodeJSON[struct{ Degraded *proto.DegradedDetail }](t, c.get(path), http.StatusOK).Degraded
	if degraded == nil || degraded.Code != "undecodable" || degraded.Message != "canceled loading [redacted]" {
		t.Fatalf("degraded report: %+v", degraded)
	}
}

func TestDeviceConfigPreflightCheckForRollbackAndAdopt(t *testing.T) {
	c := newConfigFixture(t, func(m *tunneltest.Managed) {
		cfg := m.Config()
		cfg.Terminal.Env = map[string]string{"LOCAL_SECRET": "value-from-disk"}
		m.SetState(proto.ManagedAbsent, 0, cfg)
	})

	// Adopt preflight check detects terminal.env escalation before secrets are entered.
	adoptCheck := decodeJSON[struct {
		Valid       bool
		Escalations []struct{ Field string }
		Changes     []struct{ Field string }
	}](t, c.postJSON("/api/devices/pc/config/check", map[string]any{
		"expectedVersion": 0,
		"adopt":           true,
	}), http.StatusOK)
	if !adoptCheck.Valid || len(adoptCheck.Escalations) != 1 || adoptCheck.Escalations[0].Field != "terminal.env" {
		t.Fatalf("unexpected adopt preflight check: %+v", adoptCheck)
	}

	// Publish v1 with wider root /etc, then v2 tightening back to /home/pc.
	v1 := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(0, edit(map[string]any{
		"allowed_roots": []string{"/home/pc", "/etc"},
	}, nil), map[string]any{"confirmEscalation": true})), http.StatusOK)
	testutil.Require(t, v1.Version == 1, "expected v1")

	v2 := decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(1, edit(map[string]any{
		"allowed_roots": []string{"/home/pc"},
	}, nil), nil)), http.StatusOK)
	testutil.Require(t, v2.Version == 2, "expected v2")

	// Rollback preflight to v1 reports files.allowed_roots escalation and diff without TierL1 reauth.
	rollbackCheck := decodeJSON[struct {
		Valid          bool
		MatchesDesired bool
		Escalations    []struct{ Field, Detail string }
		Changes        []struct{ Field, Op string }
	}](t, c.postJSON("/api/devices/pc/config/check", map[string]any{
		"expectedVersion": 2,
		"version":         1,
	}), http.StatusOK)
	if !rollbackCheck.Valid || rollbackCheck.MatchesDesired || len(rollbackCheck.Escalations) != 1 ||
		rollbackCheck.Escalations[0].Field != "files.allowed_roots" || len(rollbackCheck.Changes) != 1 {
		t.Fatalf("unexpected rollback preflight check: %+v", rollbackCheck)
	}
}
