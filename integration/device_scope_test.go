package integration

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func jwtGrantID(t *testing.T, access string) string {
	t.Helper()
	parts := strings.Split(access, ".")
	testutil.Requiref(t, len(parts) == 3, "invalid JWT format")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	testutil.NoError(t, err)
	var claims struct {
		GrantID string `json:"grant_id"`
		Scope   any    `json:"device_scope"`
	}
	testutil.NoError(t, json.Unmarshal(raw, &claims))
	testutil.Require(t, claims.GrantID != "" && claims.Scope == nil, "JWT must carry grant_id without embedding device_scope")
	return claims.GrantID
}

func listedDeviceIDs(t *testing.T, client *http.Client, base, access string) []string {
	t.Helper()
	items, err := listDevices(client, base, access)
	testutil.NoError(t, err)
	ids := make([]string, 0, len(items))
	for _, d := range items {
		ids = append(ids, d.ID)
	}
	return ids
}

func TestUnifiedDeviceScopeAndVisibility(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root1, root2 := t.TempDir(), t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(root1, "who.txt"), []byte("from-agent1"), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(root2, "who.txt"), []byte("from-agent2"), 0600))

	cfg := newHubConfig(t, config.MCPAuthModeOAuthAndPAT, config.ConsoleAuthModeProxyHeader)
	base, consoleBase := cfg.PublicURL, cfg.ConsoleOrigin
	h := prepareHub(t, cfg, dir)
	h.env["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
	h.bootstrapProxyAdmin(t, true)
	h.start(t)

	browser := newBrowser(t)
	mcp := &http.Client{Timeout: 10 * time.Second}
	noReauth, withReauth := proxyConsoleHeaders(false), proxyConsoleHeaders(true)

	tok1 := createConsoleDevice(t, browser, consoleBase, "agent1", "Agent One")
	tok2 := createConsoleDevice(t, browser, consoleBase, "agent2", "Agent Two")
	agent1Dir, agent2Dir := t.TempDir(), t.TempDir()
	agent1 := startTestAgent(t, agent1Dir, root1, "agent1", cfg.AgentWSURL, tok1)
	agent2 := startTestAgent(t, agent2Dir, root2, "agent2", cfg.AgentWSURL, tok2)

	issueOAuth := func(state string, scope device.DeviceScope) (tokens, string) {
		t.Helper()
		clientBrowser := newBrowser(t)
		clientID := registerOAuthClient(t, clientBrowser, base, "scope-client-"+state)
		flow := beginAuthorization(t, clientBrowser, base, clientID, state)
		tok := flow.consentScope(t, flow.login(t, testUsername, testPassword, http.StatusOK), scope)
		return tok, clientID
	}

	// 1. Same client & user issuing two independent grants with isolated device scopes + empty selected {}.
	sharedBrowser := newBrowser(t)
	sharedClient := registerOAuthClient(t, sharedBrowser, base, "multi-grant-client")
	flowA := beginAuthorization(t, sharedBrowser, base, sharedClient, "grant-a")
	grantA := flowA.consentScope(t, flowA.login(t, testUsername, testPassword, http.StatusOK), device.SelectedDevicesScope("agent1"))
	flowB := beginAuthorization(t, newBrowser(t), base, sharedClient, "grant-b")
	grantB := flowB.consentScope(t, flowB.login(t, testUsername, testPassword, http.StatusOK), device.SelectedDevicesScope("agent2"))
	grantEmpty, _ := issueOAuth("grant-empty", device.SelectedDevicesScope())
	grantAll, allClient := issueOAuth("grant-all", device.AllDevicesScope())

	waitFor(t, agent1, func() bool { return deviceOnline(mcp, base, grantAll.Access, "agent1", true) })
	waitFor(t, agent2, func() bool { return deviceOnline(mcp, base, grantAll.Access, "agent2", true) })

	if !slices.Equal(listedDeviceIDs(t, mcp, base, grantA.Access), []string{"agent1"}) ||
		!slices.Equal(listedDeviceIDs(t, mcp, base, grantB.Access), []string{"agent2"}) ||
		len(listedDeviceIDs(t, mcp, base, grantEmpty.Access)) != 0 {
		t.Fatal("OAuth grant list_devices isolation or empty selected scope failed")
	}
	// Single-device default routing works independently per grant without device argument.
	resA, err := callTool(t.Context(), mcp, base, grantA.Access, 1, "read_file", map[string]any{"path": "who.txt"})
	resB, errB := callTool(t.Context(), mcp, base, grantB.Access, 2, "read_file", map[string]any{"path": "who.txt"})
	if err != nil || errB != nil || resA.IsError || resB.IsError ||
		!strings.Contains(string(resA.Structured), "from-agent1") || !strings.Contains(string(resB.Structured), "from-agent2") {
		t.Fatalf("per-grant default routing failed: A=%s (%v) B=%s (%v)", resA.Structured, err, resB.Structured, errB)
	}
	expectToolFailure(t, mcp, base, grantA.Access, 3, "read_file", map[string]any{"device": "agent2", "path": "who.txt"}, "denied")
	expectToolFailure(t, mcp, base, grantEmpty.Access, 4, "read_file", map[string]any{"path": "who.txt"}, "device_required")
	expectToolFailure(t, mcp, base, grantEmpty.Access, 5, "submit_job", map[string]any{
		"device": "agent1", "tool": "read_file", "arguments": map[string]any{"path": "who.txt"},
	}, "denied")

	// 2. Visibility matrix: default console hide vs inherit/visible/hidden overrides, default routing, offline_since & candidate filtering.
	setVisible := func(id string, vis bool) {
		t.Helper()
		d := readConsoleDevice(t, browser, consoleBase, id)
		hdr := proxyConsoleHeaders(false)
		hdr["If-Match"] = `"` + d.Generation + `"`
		expectConsoleJSON(t, browser, http.MethodPatch, consoleBase, "/api/devices/"+id, map[string]any{"mcpVisible": vis}, hdr, http.StatusOK, nil)
	}
	setEnabled := func(id string, enabled bool) {
		t.Helper()
		d := readConsoleDevice(t, browser, consoleBase, id)
		hdr := proxyConsoleHeaders(false)
		hdr["If-Match"] = `"` + d.Generation + `"`
		expectConsoleJSON(t, browser, http.MethodPut, consoleBase, "/api/devices/"+id+"/enabled", map[string]bool{"enabled": enabled}, hdr, http.StatusOK, nil)
	}

	setVisible("agent2", false)
	wantAllVisible := []string{"agent1"}
	if got := listedDeviceIDs(t, mcp, base, grantAll.Access); !slices.Equal(got, wantAllVisible) {
		t.Fatalf("console default hidden device leaked into inherit scope: got %v, want %v", got, wantAllVisible)
	}
	// Grant B explicitly forces agent2 visible; Grant Hidden forces agent1 hidden as its sole permitted device.
	grantScopeRevision := func(id string) string {
		t.Helper()
		var out struct {
			Grants []struct {
				ID            string `json:"id"`
				ScopeRevision string `json:"scopeRevision"`
			} `json:"grants"`
		}
		readConsoleJSON(t, browser, consoleBase, "/api/grants", &out)
		for _, item := range out.Grants {
			if item.ID == id {
				return item.ScopeRevision
			}
		}
		t.Fatalf("grant %s missing from /api/grants", id)
		return ""
	}
	grantBId := jwtGrantID(t, grantB.Access)
	expectConsoleJSON(t, browser, http.MethodPut, consoleBase, "/api/grants/"+grantBId+"/device-scope", map[string]any{
		"deviceScope": device.DeviceScope{
			Mode:    device.DeviceScopeSelected,
			Devices: map[string]device.DeviceScopeRule{"agent2": {Visibility: device.VisibilityVisible}},
		},
		"expectedScopeRevision": grantScopeRevision(grantBId),
	}, noReauth, http.StatusOK, nil)
	if !slices.Equal(listedDeviceIDs(t, mcp, base, grantB.Access), []string{"agent2"}) {
		t.Fatal("explicit visible override did not surface default-hidden device")
	}
	setVisible("agent2", true)

	var hiddenPATIssue issuedConsoleSecret
	expectConsoleJSON(t, browser, http.MethodPost, consoleBase, "/api/tokens", patInput{
		Name: "hidden-agent1",
		DeviceScope: device.DeviceScope{
			Mode:    device.DeviceScopeSelected,
			Devices: map[string]device.DeviceScopeRule{"agent1": {Visibility: device.VisibilityHidden}},
		},
	}, withReauth, http.StatusCreated, &hiddenPATIssue)
	hiddenPAT := claimPAT(t, browser, consoleBase, hiddenPATIssue, noReauth)
	if len(listedDeviceIDs(t, mcp, base, hiddenPAT.Token)) != 0 {
		t.Fatal("hidden device appeared in list_devices")
	}
	hiddenRes, err := callTool(t.Context(), mcp, base, hiddenPAT.Token, 6, "read_file", map[string]any{"path": "who.txt"})
	if err != nil || hiddenRes.IsError || !strings.Contains(string(hiddenRes.Structured), "from-agent1") {
		t.Fatalf("single allowed hidden device failed default routing: %s (%v)", hiddenRes.Structured, err)
	}
	expectToolFailure(t, mcp, base, hiddenPAT.Token, 7, "read_file", map[string]any{"device": "agent2", "path": "who.txt"}, "denied")
	unk := expectToolFailure(t, mcp, base, hiddenPAT.Token, 70, "read_file", map[string]any{"device": "missing-agent", "path": "who.txt"}, "unknown_device")
	if len(unk.Candidates) != 0 {
		t.Fatalf("hidden device leaked in routing failure candidates: %+v", unk.Candidates)
	}

	// Stop agent1 briefly: hidden allowed device still reports offline_since without leaking candidates.
	agent1.stop()
	waitFor(t, nil, func() bool { return deviceOnline(mcp, base, grantAll.Access, "agent1", false) })
	offRes, err := callTool(t.Context(), mcp, base, hiddenPAT.Token, 8, "read_file", map[string]any{"path": "who.txt"})
	var offPayload struct {
		Status       string  `json:"status"`
		OfflineSince *string `json:"offline_since"`
	}
	if err != nil || !offRes.IsError || json.Unmarshal(offRes.Structured, &offPayload) != nil ||
		offPayload.Status != "offline" || offPayload.OfflineSince == nil || *offPayload.OfflineSince == "" {
		t.Fatalf("offline hidden device omitted offline_since: %s (%v)", offRes.Structured, err)
	}
	agent1 = startTestAgent(t, agent1Dir, root1, "agent1", cfg.AgentWSURL, tok1)
	waitFor(t, agent1, func() bool { return deviceOnline(mcp, base, grantAll.Access, "agent1", true) })

	// 3. Async jobs, disabled device blocking, SQL pushdown pagination (limit=1), and dynamic narrowing cancellation.
	job1 := callJob(t, mcp, base, grantAll.Access, 9, "submit_job", map[string]any{
		"device": "agent1", "tool": "read_file", "arguments": map[string]any{"path": "who.txt"}, "wait_seconds": 5,
	})
	time.Sleep(15 * time.Millisecond)
	job2 := callJob(t, mcp, base, grantAll.Access, 10, "submit_job", map[string]any{
		"device": "agent2", "tool": "read_file", "arguments": map[string]any{"path": "who.txt"}, "wait_seconds": 5,
	})
	if job1.Job.Status != store.JobSucceeded || job2.Job.Status != store.JobSucceeded {
		t.Fatalf("jobs did not succeed: j1=%+v j2=%+v", job1.Job, job2.Job)
	}

	// Disabling agent2 blocks sync calls, submit_job, get_job, cancel_job, and pushes filtering before LIMIT 1 in list_jobs.
	setEnabled("agent2", false)
	expectToolFailure(t, mcp, base, grantAll.Access, 11, "read_file", map[string]any{"device": "agent2", "path": "who.txt"}, "unknown_device")
	expectToolFailure(t, mcp, base, grantAll.Access, 12, "get_job", map[string]any{"job_id": job2.Job.ID}, "")
	listOut, err := callTool(t.Context(), mcp, base, grantAll.Access, 13, "list_jobs", map[string]any{"limit": 1})
	var page struct {
		Jobs []struct {
			ID string `json:"job_id"`
		} `json:"jobs"`
	}
	if err != nil || listOut.IsError || json.Unmarshal(listOut.Structured, &page) != nil ||
		len(page.Jobs) != 1 || page.Jobs[0].ID != job1.Job.ID {
		t.Fatalf("list_jobs limit=1 failed pushdown filtering when newer job's device was disabled: %s (%v)", listOut.Structured, err)
	}
	// Console owner view still sees disabled device's job.
	var consoleJob struct{ Job consoleJobView }
	readConsoleJSON(t, browser, consoleBase, "/api/jobs/"+job2.Job.ID, &consoleJob)
	testutil.Require(t, consoleJob.Job.ID == job2.Job.ID, "console owner lost visibility of job on disabled device")
	agent2.stop()
	setEnabled("agent2", true)
	agent2 = startTestAgent(t, agent2Dir, root2, "agent2", cfg.AgentWSURL, tok2)
	waitFor(t, agent2, func() bool { return deviceOnline(mcp, base, grantAll.Access, "agent2", true) })

	// 4. Dynamic scope narrowing cancels pending job on removed device while preserving kept device; expansion requires Reauth; refresh preserves scope.
	putConsolePolicy(t, browser, consoleBase, "agent1", "run_command", "ask", proxyConsoleHeaders(false))
	putConsolePolicy(t, browser, consoleBase, "agent2", "run_command", "ask", proxyConsoleHeaders(false))
	pendingKeep := submitPendingJob(t, mcp, base, grantAll.Access, 14, map[string]any{
		"device": "agent1", "tool": "run_command", "arguments": map[string]any{"command": "printf keep"},
	})
	pendingDrop := submitPendingJob(t, mcp, base, grantAll.Access, 15, map[string]any{
		"device": "agent2", "tool": "run_command", "arguments": map[string]any{"command": "printf drop"},
	})
	grantAllID := jwtGrantID(t, grantAll.Access)
	allScopePath := "/api/grants/" + grantAllID + "/device-scope"
	expectConsoleJSON(t, browser, http.MethodPut, consoleBase, allScopePath, map[string]any{
		"deviceScope":           device.SelectedDevicesScope("agent1"),
		"expectedScopeRevision": grantScopeRevision(grantAllID),
	}, noReauth, http.StatusOK, nil)

	// Narrowing took effect immediately on existing JWT without re-issuing token!
	expectToolFailure(t, mcp, base, grantAll.Access, 16, "read_file", map[string]any{"device": "agent2", "path": "who.txt"}, "denied")
	expectToolFailure(t, mcp, base, grantAll.Access, 17, "get_job", map[string]any{"job_id": pendingDrop}, "")
	var dropView, keepView struct{ Job consoleJobView }
	readConsoleJSON(t, browser, consoleBase, "/api/jobs/"+pendingDrop, &dropView)
	readConsoleJSON(t, browser, consoleBase, "/api/jobs/"+pendingKeep, &keepView)
	if !dropView.Job.Status.Terminal() || keepView.Job.Status != store.JobPendingApproval {
		t.Fatalf("narrowing did not isolate job cancellation: drop=%s keep=%s", dropView.Job.Status, keepView.Job.Status)
	}

	// OAuth refresh preserves narrowed scope; Console expansion requires Reauth and then takes effect immediately.
	refreshed := refresh(t, mcp, base, allClient, grantAll.Refresh, http.StatusOK)
	if !slices.Equal(listedDeviceIDs(t, mcp, base, refreshed.Access), []string{"agent1"}) {
		t.Fatal("refreshed OAuth token did not preserve narrowed grant scope")
	}
	narrowedAllRev := grantScopeRevision(grantAllID)
	expectConsoleProblem(t, browser, http.MethodPut, consoleBase, allScopePath, map[string]any{
		"deviceScope":           device.AllDevicesScope(),
		"expectedScopeRevision": narrowedAllRev,
	}, noReauth, http.StatusForbidden, "reauth_required")
	expectConsoleJSON(t, browser, http.MethodPut, consoleBase, allScopePath, map[string]any{
		"deviceScope":           device.SelectedDevicesScope("agent1", "agent2"),
		"expectedScopeRevision": narrowedAllRev,
	}, withReauth, http.StatusOK, nil)
	waitFor(t, agent2, func() bool { return deviceOnline(mcp, base, refreshed.Access, "agent2", true) })
	assertContent(t, mcp, base, refreshed.Access, "agent2", "who.txt", "from-agent2")

	// 5. Device deletion + same-ID recreation isolation + PAT rotation after device deletion.
	var patBothIssue issuedConsoleSecret
	expectConsoleJSON(t, browser, http.MethodPost, consoleBase, "/api/tokens", patInput{
		Name:        "both-pat",
		DeviceScope: device.SelectedDevicesScope("agent1", "agent2"),
	}, withReauth, http.StatusCreated, &patBothIssue)
	patBoth := claimPAT(t, browser, consoleBase, patBothIssue, noReauth)

	agent2.stop()
	dev2 := readConsoleDevice(t, browser, consoleBase, "agent2")
	expectConsoleJSON(t, browser, http.MethodDelete, consoleBase, "/api/devices/agent2", nil, proxyDeviceHeaders(dev2.Generation), http.StatusOK, nil)

	// Recreate agent2 with the exact same ID and new workspace content; previous selected credentials must NOT inherit access.
	root2New := t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(root2New, "who.txt"), []byte("recreated-agent2"), 0600))
	tok2New := createConsoleDevice(t, browser, consoleBase, "agent2", "Recreated Agent Two")
	agent2New := startTestAgent(t, t.TempDir(), root2New, "agent2", cfg.AgentWSURL, tok2New)
	defer agent2New.stop()

	grantAll2, _ := issueOAuth("grant-all-check", device.AllDevicesScope())
	waitFor(t, agent2New, func() bool { return deviceOnline(mcp, base, grantAll2.Access, "agent2", true) })

	for _, cred := range []string{grantB.Access, refreshed.Access, patBoth.Token} {
		expectToolFailure(t, mcp, base, cred, 18, "read_file", map[string]any{"device": "agent2", "path": "who.txt"}, "denied")
	}

	// Rotating PAT whose scope originally included deleted agent2 succeeds and retains remaining agent1 access.
	var rotatedIssue issuedConsoleSecret
	expectConsoleJSON(t, browser, http.MethodPost, consoleBase, "/api/tokens/"+patBoth.TokenID+"/rotate", struct{}{}, withReauth, http.StatusOK, &rotatedIssue)
	rotatedPAT := claimPAT(t, browser, consoleBase, rotatedIssue, noReauth)
	if !slices.Equal(listedDeviceIDs(t, mcp, base, rotatedPAT.Token), []string{"agent1"}) {
		t.Fatal("rotated PAT after device deletion did not retain remaining selected device")
	}
	assertContent(t, mcp, base, rotatedPAT.Token, "agent1", "who.txt", "from-agent1")
}
