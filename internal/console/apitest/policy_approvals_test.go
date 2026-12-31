package apitest

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

type policyGroupResponse struct {
	ID, Name string
	Tools    []struct {
		Name  string
		Cells []policyCellResponse
	}
}

type policyCellResponse struct {
	Scope, Revision                string
	Explicit, Inherited, Effective policyRule
	AgentDisabled, AgentAsk        bool
}

type policyRule struct {
	Mode                     string `json:"mode"`
	OnTimeout                string `json:"onTimeout,omitempty"`
	SyncHumanTimeoutSeconds  *int   `json:"syncHumanTimeoutSeconds"`
	AsyncHumanTimeoutSeconds *int   `json:"asyncHumanTimeoutSeconds"`
}

type policyMatrixResponse struct {
	Scopes           []struct{ ID, Name, Generation string }
	Groups           []policyGroupResponse
	ApprovalDefaults struct{ SyncHumanTimeoutSeconds, AsyncHumanTimeoutSeconds int }
}

type policyChange struct {
	Tool             string `json:"tool"`
	ExpectedRevision string `json:"expectedRevision"`
	policyRule
}

type policyBatch struct {
	Changes []policyChange `json:"changes"`
}

func readPolicies(t *testing.T, f *fixture, actor ...func(*http.Request)) policyMatrixResponse {
	t.Helper()
	return decodeJSON[policyMatrixResponse](t, f.request(http.MethodGet, "/api/policies", nil, actor...), http.StatusOK)
}

func (m policyMatrixResponse) cell(t *testing.T, scope, name string) policyCellResponse {
	t.Helper()
	for _, group := range m.Groups {
		for _, tool := range group.Tools {
			if tool.Name != name {
				continue
			}
			for _, cell := range tool.Cells {
				if cell.Scope == scope && cell.Revision != "" {
					return cell
				}
			}
		}
	}
	t.Fatalf("missing policy or revision for %s/%s", scope, name)
	return policyCellResponse{}
}

func (m policyMatrixResponse) change(t *testing.T, scope, tool, mode string) policyChange {
	t.Helper()
	return policyChange{Tool: tool, ExpectedRevision: m.cell(t, scope, tool).Revision, policyRule: policyRule{Mode: mode}}
}

func policyInput(t *testing.T, f *fixture, scope, tool, mode string, actor ...func(*http.Request)) policyBatch {
	t.Helper()
	return policyBatch{[]policyChange{readPolicies(t, f, actor...).change(t, scope, tool, mode)}}
}

func policyGroupInput(t *testing.T, f *fixture, scope, id, mode string) policyBatch {
	t.Helper()
	matrix := readPolicies(t, f)
	var batch policyBatch
	for _, group := range matrix.Groups {
		if group.ID == id {
			for _, tool := range group.Tools {
				batch.Changes = append(batch.Changes, matrix.change(t, scope, tool.Name, mode))
			}
			return batch
		}
	}
	t.Fatalf("missing policy group %s", id)
	return policyBatch{}
}

func matchPolicyDevice(t *testing.T, f *fixture, id string, actor ...func(*http.Request)) func(*http.Request) {
	t.Helper()
	matrix := readPolicies(t, f, actor...)
	for _, scope := range matrix.Scopes {
		if scope.ID == id && scope.Generation != "" {
			return matchDevice(scope.Generation)
		}
	}
	t.Fatalf("missing generation for device %s", id)
	return nil
}

func putPolicy(t *testing.T, f *fixture, scope string, batch policyBatch) {
	t.Helper()
	path := "/api/policies/" + scope
	headers := []func(*http.Request){confirmReauth}
	if scope == "*" {
		path = "/api/admin/policies"
	} else {
		headers = append(headers, matchPolicyDevice(t, f, scope))
	}
	requireStatus(t, f.json(http.MethodPut, path, batch, headers...), http.StatusNoContent)
}

func resolveDecision(t *testing.T, f *fixture, id, decision string) {
	t.Helper()
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+id+"/resolve", map[string]string{"decision": decision}), http.StatusOK)
}

func TestPolicyGroupsOverridesAndInheritance(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	putPolicy(t, f, "*", policyGroupInput(t, f, "*", "terminal", "ask"))
	putPolicy(t, f, "*", policyGroupInput(t, f, "*", "files", "ask"))
	putPolicy(t, f, "pc", policyInput(t, f, "pc", "write_file", "allow"))
	// Tightening the global baseline also caps a pre-existing device override.
	putPolicy(t, f, "*", policyGroupInput(t, f, "*", "files", "deny"))
	requireStatus(t, f.json(http.MethodPut, "/api/policies/pc", policyInput(t, f, "pc", "write_file", "allow"), matchPolicyDevice(t, f, "pc")), http.StatusBadRequest)
	matrix := readPolicies(t, f)
	modeFor := func(tool string) string {
		t.Helper()
		return matrix.cell(t, "pc", tool).Effective.Mode
	}
	for _, group := range device.ToolGroups() {
		for _, tool := range group.Tools {
			want := "allow"
			if group.ID == "terminal" {
				want = "ask"
			} else if group.ID == "files" {
				want = "deny"
			}
			if got := modeFor(tool); got != want {
				t.Fatalf("%s mode = %q, want %q", tool, got, want)
			}
		}
	}
	putPolicy(t, f, "pc", policyGroupInput(t, f, "pc", "terminal", "deny"))
	putPolicy(t, f, "pc", policyInput(t, f, "pc", "run_command", ""))
	matrix = readPolicies(t, f)
	if command, start, send := modeFor("run_command"), modeFor("session_start"), modeFor("session_send"); command != "ask" || start != "deny" || send != "deny" {
		t.Fatalf("single-tool inheritance affected equivalent surfaces: %q %q %q", command, start, send)
	}
	putPolicy(t, f, "pc", policyGroupInput(t, f, "pc", "terminal", ""))
	matrix = readPolicies(t, f)
	if command, start, send := modeFor("run_command"), modeFor("session_start"), modeFor("session_send"); command != "ask" || start != "ask" || send != "ask" {
		t.Fatalf("group inheritance did not restore global rules: %q %q %q", command, start, send)
	}
	for _, body := range []json.RawMessage{
		json.RawMessage(`{"group":"terminal","mode":"deny"}`),
		json.RawMessage(`{"tool":"read_file","mode":"deny"}`),
		json.RawMessage(`{"changes":[{"tool":"run_command","mode":"deny","mode":"allow","syncHumanTimeoutSeconds":null,"asyncHumanTimeoutSeconds":null,"expectedRevision":"old"}]}`),
	} {
		requireStatus(t, f.json(http.MethodPut, "/api/admin/policies", body), http.StatusBadRequest)
	}
	if len(matrix.Scopes) != 2 || matrix.Scopes[0].ID != "*" || matrix.Scopes[1].ID != "pc" {
		t.Fatalf("expected global and device policy columns, got %+v", matrix.Scopes)
	}
	catalog := device.ToolGroups()
	if len(matrix.Groups) != len(catalog) {
		t.Fatalf("policy matrix returned %d groups, expected %d", len(matrix.Groups), len(catalog))
	}
	for index, want := range catalog {
		group := matrix.Groups[index]
		if group.ID != want.ID || group.Name == "" || len(group.Tools) != len(want.Tools) {
			t.Fatalf("policy matrix omitted group %s or its tools: %+v", want.ID, group)
		}
		for index, name := range want.Tools {
			if tool := group.Tools[index]; tool.Name != name || len(tool.Cells) != len(matrix.Scopes) {
				t.Fatalf("policy matrix omitted tool %s or its scope values: %+v", name, tool)
			}
		}
	}
}

func TestPolicyRelaxationRequiresReauthEvenWhenClearingOverride(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	const path = "/api/policies/pc"
	match := matchPolicyDevice(t, f, "pc")
	deny := policyInput(t, f, "pc", "read_file", "deny")
	requireStatus(t, f.json(http.MethodPut, path, deny, match), http.StatusNoContent)
	for _, mode := range []string{"ask", "allow", ""} {
		body := policyInput(t, f, "pc", "read_file", mode)
		problem := decodeJSON[struct {
			Code   string
			Reauth struct{ Mode string }
		}](t, f.json(http.MethodPut, path, body, match), http.StatusForbidden)
		if problem.Code != "reauth_required" || problem.Reauth.Mode != "proxy_header" {
			t.Fatalf("policy relaxation did not provide a Reauth challenge: %+v", problem)
		}
	}
	rules, err := f.db.ToolPoliciesOwned(t.Context(), f.aliceID)
	testutil.Requiref(t, err == nil && len(rules) == 1 && rules[0].Mode == "deny", "unconfirmed requests changed the policy: %v (%v)", rules, err)
	putPolicy(t, f, "pc", policyInput(t, f, "pc", "read_file", ""))
	rules, err = f.db.ToolPoliciesOwned(t.Context(), f.aliceID)
	testutil.Requiref(t, err == nil && len(rules) == 0, "confirmed override removal failed: %v (%v)", rules, err)
}

func TestPolicyAutosaveUpdatesAuthoritativeMatrix(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Windows host")
	f.create(t, "spare", "Another host")
	ctx := context.Background()
	pc, err := f.db.Device(ctx, "pc")
	testutil.NoError(t, err)
	workspace := `C:\workspace`
	report := proto.Register{
		RegisterHead: proto.RegisterHead{Proto: proto.Version, DeviceID: "pc", Agent: agentrelease.Agent{
			Version: "v1.0.0", OS: "windows", Arch: "amd64", Variant: agentrelease.DefaultVariant,
		}},
		HostEnv: proto.HostEnv{Hostname: "test-host", OSUser: "test-user", InstanceID: "11111111-2222-4333-8444-555555555555"},
		Facts: proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: workspace, Shell: `C:\pwsh.exe`},
			AskTools: []string{"read_file"}},
		Config:  tunneltest.NewManaged(workspace).Current(),
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
	}
	testutil.NoError(t, f.db.RecordReport(ctx, pc.OwnerUserID, pc.TokenHash, report))
	input := policyInput(t, f, "*", "session_start", "deny")
	forbidden := f.json(http.MethodPut, "/api/admin/policies", input, func(r *http.Request) { r.Header.Del("Origin") })
	requireStatus(t, forbidden, http.StatusForbidden)
	if rules, err := f.db.ToolPolicies(ctx); err != nil || len(rules) != 0 {
		t.Fatalf("rejected autosave changed rules: %v (%v)", rules, err)
	}

	saved := f.json(http.MethodPut, "/api/admin/policies", input)
	requireStatus(t, saved, http.StatusNoContent)
	admin := decodeJSON[policyMatrixResponse](t, f.request(http.MethodGet, "/api/admin/policies", nil), http.StatusOK)
	if saved.Header().Get("Location") != "" {
		t.Fatalf("autosave requested a top-level navigation: %v", saved.Header())
	}
	if len(admin.Scopes) != 1 || admin.Scopes[0].ID != "*" || admin.cell(t, "*", "session_start").Explicit.Mode != "deny" ||
		admin.cell(t, "*", "session_send").Explicit.Mode != "" {
		t.Fatal("global autosave changed the wrong tools or exposed a device scope")
	}
	personal := readPolicies(t, f)
	host, spare := personal.cell(t, "pc", "session_start"), personal.cell(t, "spare", "session_start")
	if len(personal.Scopes) != 3 || !host.AgentDisabled || host.Effective.Mode != "deny" ||
		spare.AgentDisabled || spare.Explicit.Mode != "" || spare.Inherited.Mode != "deny" || spare.Effective.Mode != "deny" {
		t.Fatalf("Agent denial and Hub inheritance were not distinguished: %+v vs %+v", host, spare)
	}
	read := personal.cell(t, "pc", "read_file")
	testutil.Require(t, read.AgentAsk && read.Effective.Mode == "ask", "missing offline Agent ask")
	input.Changes[0].ExpectedRevision = admin.cell(t, "*", "session_start").Revision
	noAccept := f.json(http.MethodPut, "/api/admin/policies", input, func(r *http.Request) { r.Header.Del("Accept") })
	requireStatus(t, noAccept, http.StatusNoContent)
	if noAccept.Header().Get("Location") != "" || noAccept.Body.Len() != 0 {
		t.Fatalf("policy update without Accept requested navigation or returned a body: %s", noAccept.Body.String())
	}
}

func TestPolicyChangesInvalidateOnlyAffectedApprovals(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	f.create(t, "spare", "Another host")
	grant := f.issueGrant(t, "policy", true)
	ctx := context.Background()
	testutil.NoError(t, f.db.SetToolPolicies(ctx, "*", map[string]string{"run_command": "ask", "read_file": "ask"}))
	testutil.NoError(t, f.db.SetToolPolicies(ctx, "spare", map[string]string{"run_command": "ask"}))
	pc := f.beginToolCall(t, grant, "pc", "run_command", "pc")
	spare := f.beginToolCall(t, grant, "spare", "run_command", "spare")
	other := f.beginToolCall(t, grant, "pc", "read_file", "other")
	pending := waitPending(t, f.queue, 3)
	var pcID, spareID, otherID string
	for _, request := range pending {
		switch {
		case request.DeviceID == "spare":
			spareID = request.ID
		case request.ToolName == "read_file":
			otherID = request.ID
		default:
			pcID = request.ID
		}
	}
	testutil.Requiref(t, pcID != "" && spareID != "" && otherID != "", "unexpected pending approvals: %+v", pending)

	// Replacing an override by the same inherited mode changes no effective policy.
	putPolicy(t, f, "spare", policyInput(t, f, "spare", "run_command", ""))
	waitPending(t, f.queue, 3)
	putPolicy(t, f, "spare", policyInput(t, f, "spare", "run_command", "ask"))
	waitPending(t, f.queue, 3)

	// A global deny also invalidates a pre-existing explicit device override.
	putPolicy(t, f, "*", policyInput(t, f, "*", "run_command", "deny"))
	awaitCall(t, pc, true)
	awaitCall(t, spare, true)
	waitPending(t, f.queue, 1)
	decision := map[string]string{"decision": "approve"}
	unavailable := f.json(http.MethodPost, "/api/approvals/"+pcID+"/resolve", decision)
	data := decodeJSON[struct{ Code string }](t, unavailable, http.StatusNotFound)
	if data.Code != "approval_unavailable" {
		t.Fatalf("invalidated approval returned %s", unavailable.Body.String())
	}

	// Removing the override leaves unrelated approvals untouched.
	putPolicy(t, f, "spare", policyInput(t, f, "spare", "run_command", ""))
	remaining := waitPending(t, f.queue, 1)
	testutil.Requiref(t, remaining[0].ID == otherID, "unrelated approval removed: %+v", remaining)
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+spareID+"/resolve", decision), http.StatusNotFound)
	resolveDecision(t, f, otherID, "approve")
	awaitCall(t, other, false)
}

func TestFailedPolicyChangePreservesPendingApproval(t *testing.T) {
	f, _, call, pending := pendingCommand(t, "policy", "failed-update")
	response := f.json(http.MethodPut, "/api/policies/pc", policyInput(t, f, "pc", "run_command", "invalid"), matchPolicyDevice(t, f, "pc"))
	requireStatus(t, response, http.StatusBadRequest)
	remaining := waitPending(t, f.queue, 1)
	testutil.Require(t, remaining[0].ID == pending.ID, "failed policy update replaced the pending approval")
	resolveDecision(t, f, pending.ID, "approve")
	awaitCall(t, call, false)
	testutil.Require(t, f.next.calls.Load() == 1, "approval did not survive the failed policy update")
}

func TestApprovalAPIEscapesArgumentsAndResolvesOnce(t *testing.T) {
	command := `printf '<example>approval-private-marker</example>'`
	f, grant, call, pending := pendingCommand(t, "family", command)
	type approvalResponse struct {
		Approvals []struct {
			ID, DeviceID, ToolName, ClientID, OwnerUserID, OwnerDisplayName, Arguments string
			ExpiresAt                                                                  time.Time
			Scope                                                                      device.ApprovalScope
			CredentialBound                                                            bool
		}
	}
	response := f.request(http.MethodGet, "/api/approvals", nil, acceptJSON)
	data := decodeJSON[approvalResponse](t, response, http.StatusOK)
	if len(data.Approvals) != 1 || strings.Contains(response.Body.String(), `<example`) || strings.Contains(response.Body.String(), `"subject"`) {
		t.Fatal("expected one approval with parameters escaped for JSON transport")
	}
	approval := data.Approvals[0]
	if approval.ID != pending.ID || approval.DeviceID != "pc" || approval.ToolName != "run_command" ||
		approval.ClientID != grant.ClientID || approval.OwnerUserID != grant.UserID || approval.OwnerDisplayName != "alice" ||
		!approval.ExpiresAt.Equal(pending.ExpiresAt) {
		t.Fatal("approval API omitted required metadata")
	}
	pc, err := f.db.Device(t.Context(), "pc")
	testutil.NoError(t, err)
	record, found, err := f.next.GetDevice(t.Context(), grant.UserID, "pc")
	testutil.Requiref(t, err == nil && found, "read approval device: exists=%t, %v", found, err)
	if approval.Scope != record.Info.ApprovalScope() || !approval.CredentialBound ||
		pending.Scope != (device.ApprovalScope{}) || strings.Contains(response.Body.String(), pc.TokenHash) {
		t.Fatal("approval API did not present the scope safely")
	}
	var args struct{ Command, Cwd string }
	if err := json.Unmarshal([]byte(approval.Arguments), &args); err != nil || args.Command != command || args.Cwd != "/private/approval-directory" {
		t.Fatalf("approval API changed the arguments: %+v (%v)", args, err)
	}
	assertPendingCount := func(want int) {
		t.Helper()
		session := f.request(http.MethodGet, "/api/session", nil, acceptJSON)
		data := decodeJSON[struct {
			DisplayName          string
			PendingApprovalCount int
		}](t, session, http.StatusOK)
		if data.DisplayName != "alice" || data.PendingApprovalCount != want || strings.Contains(session.Body.String(), "approval-private-marker") {
			t.Fatalf("session returned incorrect or unsafe approval data: %s", session.Body.String())
		}
	}
	assertPendingCount(1)
	decision := map[string]string{"decision": "approve"}
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+pending.ID+"/resolve", decision, func(r *http.Request) { r.Header.Del("Origin") }), http.StatusForbidden)
	testutil.Require(t, f.queue.PendingCountForUser(f.aliceID) == 1 && f.next.calls.Load() == 0, "rejected decision forwarded the call")
	resolveDecision(t, f, pending.ID, "approve")
	awaitCall(t, call, false)
	testutil.Require(t, f.next.calls.Load() == 1, "approved call was not forwarded once")
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+pending.ID+"/resolve", decision), http.StatusNotFound)
	denied := f.beginCall(t, grant, "do-not-execute")
	pending = waitPending(t, f.queue, 1)[0]
	resolveDecision(t, f, pending.ID, "deny")
	awaitCall(t, denied, true)
	testutil.Require(t, f.next.calls.Load() == 1, "denied call reached execution")
	cancelled := f.beginCall(t, grant, "cancelled-private-marker")
	waitPending(t, f.queue, 1)
	cancelled.cancel()
	awaitCall(t, cancelled, true)
	waitPending(t, f.queue, 0)
	response = f.request(http.MethodGet, "/api/approvals", nil, acceptJSON)
	data = decodeJSON[approvalResponse](t, response, http.StatusOK)
	if len(data.Approvals) != 0 || strings.Contains(response.Body.String(), "cancelled-private-marker") {
		t.Fatal("cancelled approval remained in the queue response")
	}
	assertPendingCount(0)
	if strings.Contains(f.logs.String(), "approval-private-marker") || strings.Contains(f.logs.String(), "/private/approval-directory") {
		t.Fatal("approval parameters reached the audit log")
	}
}

func TestGrantRevocationCancelsOnlyItsApprovals(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	grantA := f.issueGrant(t, "family-a", true)
	grantB := f.issueGrant(t, "code-only-b", false)
	testutil.NoError(t, f.db.SetToolPolicies(context.Background(), "pc", map[string]string{"run_command": "ask"}))
	callA, callB := f.beginCall(t, grantA, "a-private"), f.beginCall(t, grantB, "b-private")
	waitPending(t, f.queue, 2)
	response := f.request(http.MethodGet, "/api/grants", nil, acceptJSON)
	data := decodeJSON[struct {
		Grants []struct {
			ID, OwnerUserID, OwnerDisplayName string
			Refreshable                       bool
			LastUsedAt                        time.Time
			Client                            struct{ ID, Name string }
		}
	}](t, response, http.StatusOK)
	if len(data.Grants) != 2 || strings.Contains(response.Body.String(), "must-not-display-client-secret") || strings.Contains(response.Body.String(), "Trusted <connector>") {
		t.Fatalf("grant metadata unsafe or incomplete: %s", response.Body.String())
	}
	wantRefreshable := map[string]bool{grantA.GrantID: true, grantB.GrantID: false}
	for _, grant := range data.Grants {
		if refreshable, ok := wantRefreshable[grant.ID]; !ok || grant.Refreshable != refreshable || grant.LastUsedAt.IsZero() ||
			grant.Client.ID != "client" || grant.Client.Name != "Trusted <connector>" || grant.OwnerUserID != f.aliceID ||
			grant.OwnerDisplayName != "alice" {
			t.Fatalf("incorrect grant metadata: %+v", grant)
		}
		delete(wantRefreshable, grant.ID)
	}
	requireStatus(t, f.json(http.MethodDelete, "/api/grants/"+grantA.GrantID, nil), http.StatusOK)
	awaitCall(t, callA, true)
	pending := waitPending(t, f.queue, 1)[0]
	testutil.Require(t, pending.GrantID == grantB.GrantID, "revocation removed the independent authorization's approval")
	if _, err := f.db.AuthenticateOAuthAccess(context.Background(), grantA.Epoch, grantA.UserID, grantA.UserEpoch, grantA.ClientID, grantA.GrantID); err == nil {
		t.Fatal("revoked grant remained valid")
	}
	if _, err := f.db.AuthenticateOAuthAccess(context.Background(), grantB.Epoch, grantB.UserID, grantB.UserEpoch, grantB.ClientID, grantB.GrantID); err != nil {
		t.Fatalf("independent code-only authorization was invalidated: %v", err)
	}
	resolveDecision(t, f, pending.ID, "approve")
	awaitCall(t, callB, false)
	requireStatus(t, f.json(http.MethodDelete, "/api/grants/"+grantB.GrantID, nil), http.StatusOK)
	if _, err := f.db.AuthenticateOAuthAccess(context.Background(), grantB.Epoch, grantB.UserID, grantB.UserEpoch, grantB.ClientID, grantB.GrantID); err == nil {
		t.Fatal("code-only authorization remained valid after console revocation")
	}
}

type blockingPolicyCaller struct {
	device.Catalog
	started chan struct{}
}

func (c blockingPolicyCaller) Call(ctx context.Context, _ device.ResolvedTarget, _ string, _ json.RawMessage) device.CallResult {
	close(c.started)
	<-ctx.Done()
	return device.CallResult{Result: device.StatusFailure(device.StatusCancelled, "call cancelled")}
}

func (f *fixture) beginCapabilityCall(t *testing.T, router *toolpolicy.Router, id string, manifest device.CapabilityManifest, args string) runningCall {
	t.Helper()
	grant := f.issueGrant(t, id, true)
	info := device.CallInfo{
		RequestID: "request-" + grant.GrantID, ClientID: grant.ClientID, GrantID: grant.GrantID,
		OwnerUserID: grant.UserID, TokenEpoch: grant.Epoch, UserEpoch: grant.UserEpoch,
		AuthType: "oauth", DeviceScope: grant.DeviceScope,
	}
	ctx, cancel := context.WithCancel(device.WithCallInfo(t.Context(), info))
	t.Cleanup(cancel)
	outcome := device.NewResolver(f.next).Resolve(ctx, info, "pc", device.ResolveOptions{RequireOnline: true})
	if outcome.Failure != nil {
		t.Fatalf("resolve pc: %+v", outcome.Failure)
	}
	req := device.ExecRequest{
		Name: device.CapabilityToolName(manifest.Name),
		Args: json.RawMessage(`{"contract_hash":"` + manifest.ContractHash + `","arguments":` + args + `}`),
	}
	done := make(chan device.Result, 1)
	go func() { done <- router.Call(ctx, outcome.Target, req).Result }()
	return runningCall{cancel: cancel, done: done}
}

func TestCapabilityHumanApprovalPreview(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	reg := testDeviceRegistration("pc", "/work", "/bin/sh")
	m := device.CapabilityManifest{
		Name: "logs", Summary: "Read logs", MaxTimeoutSeconds: 30, ContractHash: strings.Repeat("a", 64),
		ParamsSummary: []string{"cursor", "limit?", "password?"},
		InputSchema:   json.RawMessage(`{"type":"object","properties":{"cursor":{"type":"integer","minimum":1,"maximum":9223372036854775807},"limit":{"type":"integer","minimum":1,"maximum":500,"default":100},"password":{"type":"string","minLength":1,"maxLength":50,"default":"device-secret"}},"required":["cursor"],"additionalProperties":false}`),
	}
	reg.Facts.Capabilities = []device.CapabilityManifest{m}
	recordDeviceReport(t, f, reg)
	putPolicy(t, f, "pc", policyInput(t, f, "pc", "cap.logs", "ask"))
	call := f.beginCapabilityCall(t, f.guarded, "preview", m, `{"cursor":9223372036854775807}`)
	pending := waitPending(t, f.queue, 1)[0]
	data := decodeJSON[struct {
		Approvals []struct {
			Arguments          string
			ArgumentsTruncated bool
		}
	}](t, f.request(http.MethodGet, "/api/approvals", nil, acceptJSON), http.StatusOK)
	testutil.Require(t, len(data.Approvals) == 1, "missing approval")
	got := data.Approvals[0]
	if got.ArgumentsTruncated || got.Arguments != `{"arguments":{"cursor":9223372036854775807},"defaults":{"limit":100,"password":"[redacted]"}}` {
		t.Fatalf("unexpected approval projection: %+v", got)
	}
	_, approved := f.queue.ResolvePendingForUser(t.Context(), f.aliceID, pending.ID, true)
	testutil.Require(t, approved, "failed to approve original request")
	awaitCall(t, call, false)
}

func TestCapabilityPolicyAcrossDeviceReports(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	reg := testDeviceRegistration("pc", "/work", "/bin/sh")
	reg.Facts.Capabilities = []device.CapabilityManifest{{
		Name: "logs", Summary: "Read logs", MaxTimeoutSeconds: 30, ContractHash: strings.Repeat("a", 64),
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
	}}
	recordDeviceReport(t, f, reg)

	// A new host report must not mask the Hub's allow -> ask transition for an older call.
	putPolicy(t, f, "pc", policyInput(t, f, "pc", "cap.logs", "allow"))
	blocked := blockingPolicyCaller{Catalog: f.next, started: make(chan struct{})}
	active := f.beginCapabilityCall(t, toolpolicy.NewRouter(f.db, blocked, f.queue, nil), "started", reg.Facts.Capabilities[0], "{}")
	testutil.Receive(t, blocked.started, 3*time.Second, "capability was not dispatched")
	reg.Facts.Capabilities[0].RequireApproval = true
	reg.Facts.Capabilities[0].ContractHash = strings.Repeat("b", 64)
	recordDeviceReport(t, f, reg)
	putPolicy(t, f, "pc", policyInput(t, f, "pc", "cap.logs", "ask"))
	result := awaitCall(t, active, true)
	testutil.Requiref(t, result.Meta.Status == device.StatusCancelled, "in-flight call = %+v", result)

	// Approval was requested for the replacement contract, which is now withdrawn.
	waiting := f.beginCapabilityCall(t, f.guarded, "waiting", reg.Facts.Capabilities[0], "{}")
	pending := waitPending(t, f.queue, 1)[0]
	reg.Facts.Capabilities = nil
	recordDeviceReport(t, f, reg)
	_, approved := f.queue.ResolvePendingForUser(t.Context(), f.aliceID, pending.ID, true)
	result = awaitCall(t, waiting, true)
	if approved || result.Meta.Status != device.ApprovalContextChanged || f.next.calls.Load() != 0 {
		t.Fatalf("removed capability: approved=%v result=%+v calls=%d", approved, result, f.next.calls.Load())
	}
}

func TestPolicyUpdatePreservesHostForcedPendingApprovalsUntilDenied(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Host with local ask and capabilities")
	f.create(t, "spare", "Host without local ask")
	ctx := t.Context()

	pcRow, err := f.db.Device(ctx, "pc")
	testutil.NoError(t, err)
	spareRow, err := f.db.Device(ctx, "spare")
	testutil.NoError(t, err)

	capRestart := device.CapabilityManifest{
		Name:              "k3s_restart",
		Summary:           "Restart deployment",
		ParamsSummary:     []string{"deployment"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"deployment":{"type":"string","minLength":1,"maxLength":64}},"required":["deployment"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 60,
		RequireApproval:   true,
		ContractHash:      strings.Repeat("a", 64),
	}
	capLogs := device.CapabilityManifest{
		Name:              "k3s_logs",
		Summary:           "Read logs",
		ParamsSummary:     []string{"pod"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":64}},"required":["pod"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 60,
		RequireApproval:   false,
		ContractHash:      strings.Repeat("b", 64),
	}

	testutil.NoError(t, f.db.RecordReport(ctx, pcRow.OwnerUserID, pcRow.TokenHash, proto.Register{
		RegisterHead: proto.RegisterHead{
			Proto: proto.Version, DeviceID: "pc",
			Agent: agentrelease.Agent{Version: "v1.0.0", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		},
		HostEnv: proto.HostEnv{Hostname: "pc-host", OSUser: "ops", InstanceID: "11111111-2222-4333-8444-555555555555"},
		Facts: proto.HostFacts{
			ResolvedPaths: proto.ResolvedPaths{Workspace: "/work", Shell: "/bin/sh"},
			AskTools:      []string{"read_file"},
			Capabilities:  []device.CapabilityManifest{capRestart, capLogs},
		},
		Config:  tunneltest.NewManaged("/work").Current(),
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
	}))
	testutil.NoError(t, f.db.RecordReport(ctx, spareRow.OwnerUserID, spareRow.TokenHash, proto.Register{
		RegisterHead: proto.RegisterHead{
			Proto: proto.Version, DeviceID: "spare",
			Agent: agentrelease.Agent{Version: "v1.0.0", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		},
		HostEnv: proto.HostEnv{Hostname: "spare-host", OSUser: "ops", InstanceID: "22222222-2222-4333-8444-555555555555"},
		Facts: proto.HostFacts{
			ResolvedPaths: proto.ResolvedPaths{Workspace: "/work", Shell: "/bin/sh"},
		},
		Config:  tunneltest.NewManaged("/work").Current(),
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
	}))

	// 1. Global (*) update ask -> allow:
	// "spare" (no local ask) transitions effective ask -> allow and MUST invalidate its pending approval;
	// "pc" (host ask_tools=["read_file"]) remains effective ask and MUST preserve + dispatch on human approve.
	testutil.NoError(t, f.db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "ask"}))
	grantA := f.issueGrant(t, "global-pc", true)
	grantB := f.issueGrant(t, "global-spare", true)
	pcRead := f.beginToolCall(t, grantA, "pc", "read_file", "notes.txt")
	spareRead := f.beginToolCall(t, grantB, "spare", "read_file", "notes.txt")
	var pcReadID string
	for _, item := range waitPending(t, f.queue, 2) {
		if item.DeviceID == "pc" {
			pcReadID = item.ID
		}
	}
	testutil.Require(t, pcReadID != "", "missing pending read_file approval on pc")

	putPolicy(t, f, "*", policyInput(t, f, "*", "read_file", "allow"))
	awaitCall(t, spareRead, true)
	remaining := waitPending(t, f.queue, 1)
	testutil.Requiref(t, remaining[0].ID == pcReadID, "host ask_tools approval falsely invalidated: %+v", remaining)
	resolveDecision(t, f, pcReadID, "approve")
	awaitCall(t, pcRead, false)

	// Tightening global (*) read_file -> deny MUST immediately invalidate pc's host-ask pending approval.
	grantC := f.issueGrant(t, "global-pc-deny", true)
	pcReadDeny := f.beginToolCall(t, grantC, "pc", "read_file", "secret.txt")
	waitPending(t, f.queue, 1)
	putPolicy(t, f, "*", policyInput(t, f, "*", "read_file", "deny"))
	awaitCall(t, pcReadDeny, true)
	waitPending(t, f.queue, 0)

	// 2. Device ("pc") capability update default ask -> auto (onTimeout="deny"):
	// cap.k3s_logs (RequireApproval=false) transitions effective ask -> auto and MUST invalidate;
	// cap.k3s_restart (RequireApproval=true) remains effective ask and MUST preserve + dispatch on human approve.
	restartCall := f.beginCapabilityCall(t, f.guarded, "cap-restart", capRestart, `{"deployment":"web"}`)
	logsCall := f.beginCapabilityCall(t, f.guarded, "cap-logs", capLogs, `{"pod":"web-0"}`)
	var restartID string
	for _, item := range waitPending(t, f.queue, 2) {
		if item.ToolName == "cap.k3s_restart" {
			restartID = item.ID
		}
	}
	testutil.Require(t, restartID != "", "missing pending cap.k3s_restart approval")

	matrix := readPolicies(t, f)
	autoBatch := policyBatch{Changes: []policyChange{
		{
			Tool: "cap.k3s_restart", ExpectedRevision: matrix.cell(t, "pc", "cap.k3s_restart").Revision,
			policyRule: policyRule{Mode: "auto", OnTimeout: "deny"},
		},
		{
			Tool: "cap.k3s_logs", ExpectedRevision: matrix.cell(t, "pc", "cap.k3s_logs").Revision,
			policyRule: policyRule{Mode: "auto", OnTimeout: "deny"},
		},
	}}
	putPolicy(t, f, "pc", autoBatch)
	awaitCall(t, logsCall, true)
	remainingCap := waitPending(t, f.queue, 1)
	testutil.Requiref(t, remainingCap[0].ID == restartID, "RequireApproval capability falsely invalidated: %+v", remainingCap)
	resolveDecision(t, f, restartID, "approve")
	awaitCall(t, restartCall, false)

	// Tightening cap.k3s_restart -> deny MUST immediately invalidate its pending approval.
	restartDenyCall := f.beginCapabilityCall(t, f.guarded, "cap-restart-deny", capRestart, `{"deployment":"web"}`)
	waitPending(t, f.queue, 1)
	putPolicy(t, f, "pc", policyInput(t, f, "pc", "cap.k3s_restart", "deny"))
	awaitCall(t, restartDenyCall, true)
	waitPending(t, f.queue, 0)
}
