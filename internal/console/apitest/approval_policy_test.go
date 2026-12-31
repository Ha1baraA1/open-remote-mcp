package apitest

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestPolicyApprovalDeadlineInheritanceAndReauthentication(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	gen := matchPolicyDevice(t, f, "pc")
	const admin, personal = "/api/admin/policies", "/api/policies/pc"
	global := policyInput(t, f, "*", "read_file", "auto")
	global.Changes[0].OnTimeout = "deny"
	global.Changes[0].AsyncHumanTimeoutSeconds = new(600)
	requireStatus(t, f.json(http.MethodPut, admin, global), http.StatusNoContent)

	override := policyInput(t, f, "pc", "read_file", "")
	override.Changes[0].SyncHumanTimeoutSeconds = new(30)
	requireStatus(t, f.json(http.MethodPatch, personal, override, gen), http.StatusNoContent)
	cell := readPolicies(t, f).cell(t, "pc", "read_file")
	if cell.Explicit.Mode != "" || *cell.Explicit.SyncHumanTimeoutSeconds != 30 || cell.Explicit.AsyncHumanTimeoutSeconds != nil ||
		cell.Inherited.Mode != "auto" || cell.Inherited.OnTimeout != "deny" || *cell.Inherited.SyncHumanTimeoutSeconds != 90 ||
		cell.Effective.Mode != "auto" || cell.Effective.OnTimeout != "deny" ||
		*cell.Effective.SyncHumanTimeoutSeconds != 30 || *cell.Effective.AsyncHumanTimeoutSeconds != 600 {
		t.Fatalf("unexpected inherited policy: %+v", cell)
	}
	clear := policyInput(t, f, "pc", "read_file", "")
	requireStatus(t, f.json(http.MethodPut, personal, clear, gen), http.StatusNoContent)
	cell = readPolicies(t, f).cell(t, "pc", "read_file")
	if cell.Explicit != (policyRule{}) || *cell.Effective.SyncHumanTimeoutSeconds != 90 || *cell.Effective.AsyncHumanTimeoutSeconds != 600 {
		t.Fatalf("clearing the device timeout lost the global timeout: %+v", cell)
	}

	global.Changes[0].ExpectedRevision = readPolicies(t, f).cell(t, "*", "read_file").Revision
	global.Changes[0].OnTimeout = "allow"
	response := f.json(http.MethodPut, admin, global)
	requireProblemCode(t, response.Code, http.StatusForbidden, response.Body.Bytes(), "reauth_required")
	requireStatus(t, f.json(http.MethodPut, admin, global, confirmReauth), http.StatusNoContent)
	for _, rule := range []policyRule{{SyncHumanTimeoutSeconds: new(30)}, {AsyncHumanTimeoutSeconds: new(599)}} {
		batch := policyInput(t, f, "pc", "read_file", "")
		batch.Changes[0].policyRule = rule
		response = f.json(http.MethodPatch, personal, batch, gen)
		requireProblemCode(t, response.Code, http.StatusForbidden, response.Body.Bytes(), "reauth_required")
	}
	// A longer explicit deadline is stricter. Clearing it would restore the shorter inherited deadline.
	override = policyInput(t, f, "pc", "read_file", "")
	override.Changes[0].AsyncHumanTimeoutSeconds = new(601)
	requireStatus(t, f.json(http.MethodPatch, personal, override, gen), http.StatusNoContent)
	response = f.json(http.MethodPut, personal, policyInput(t, f, "pc", "read_file", ""), gen)
	requireProblemCode(t, response.Code, http.StatusForbidden, response.Body.Bytes(), "reauth_required")
}

func TestPolicyBatchAllowsAutoForCommandButRejectsSessionSend(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	gen := matchPolicyDevice(t, f, "pc")
	matrix := readPolicies(t, f)
	global := matrix.change(t, "*", "session_send", "auto")
	global.OnTimeout = "deny"
	requireStatus(t, f.json(http.MethodPut, "/api/admin/policies", policyBatch{[]policyChange{global}}, confirmReauth), http.StatusBadRequest)
	blocked := matrix.change(t, "pc", "session_send", "auto")
	blocked.OnTimeout = "allow"
	command := matrix.change(t, "pc", "run_command", "auto")
	command.OnTimeout = "deny"
	body := policyBatch{[]policyChange{command, blocked}}
	requireStatus(t, f.json(http.MethodPatch, "/api/policies/pc", body, gen, confirmReauth), http.StatusBadRequest)
	rules, err := f.db.ToolPolicies(t.Context())
	testutil.NoError(t, err)
	testutil.Require(t, len(rules) == 0, "blocked auto approval partially changed policies")
	requireStatus(t, f.json(http.MethodPatch, "/api/policies/pc", policyBatch{[]policyChange{command}}, gen, confirmReauth), http.StatusNoContent)
	testutil.Require(t, readPolicies(t, f).cell(t, "pc", "run_command").Effective.Mode == "auto", "command policy was not applied")
}

func TestPolicyMatrixExposesOnlyModelAndFencesDefaultChanges(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	const settings = "/api/admin/settings"
	initial := decodeJSON[struct{ ApprovalDefaultsRevision string }](t, f.request(http.MethodGet, settings, nil), http.StatusOK)
	draft := policyInput(t, f, "pc", "read_file", "ask")
	for _, tc := range []struct {
		actor []func(*http.Request)
		model string
	}{{nil, "alice-model"}, {[]func(*http.Request){asBob}, "bob-model"}} {
		before := readUpstreams(t, f, tc.actor...)
		rules := decodeJSON[store.ApprovalUpstreamList](t, f.json(http.MethodPatch, upstreamsPath, map[string]any{
			"expectedRevision": before.Revision,
			"saveRuleSet":      map[string]string{"name": "Review", "instructions": "private-instructions"},
		}, append(tc.actor, confirmReauth)...), http.StatusOK)
		patch := map[string]any{
			"expectedRevision": rules.Revision,
			"save": map[string]any{
				"name": "private-name", "protocol": "openai_responses", "baseUrl": "https://gateway.example.test/private-path",
				"model": tc.model, "active": true, "ruleSetId": rules.RuleSets[0].ID,
			},
		}
		requireStatus(t, f.json(http.MethodPatch, upstreamsPath, patch, append(tc.actor, confirmReauth)...), http.StatusOK)
		response := f.request(http.MethodGet, "/api/policies", nil, tc.actor...)
		view := decodeJSON[struct {
			ApprovalUpstream map[string]json.RawMessage
		}](t, response, http.StatusOK).ApprovalUpstream
		if len(view) != 2 || string(view["configured"]) != "true" || string(view["model"]) != `"`+tc.model+`"` ||
			strings.Contains(response.Body.String(), "private-name") || strings.Contains(response.Body.String(), "private-path") ||
			strings.Contains(response.Body.String(), "private-instructions") {
			t.Fatal("policy matrix exposed private settings or omitted the owner's model")
		}
	}
	for _, path := range []string{settings, "/api/admin/policies"} {
		response := f.request(http.MethodGet, path, nil)
		requireStatus(t, response, http.StatusOK)
		if strings.Contains(response.Body.String(), "approvalUpstream") || strings.Contains(response.Body.String(), "alice-model") {
			t.Fatalf("%s exposed personal upstream configuration", path)
		}
	}
	// Changing only the upstream leaves the policy draft valid.
	gen := matchPolicyDevice(t, f, "pc")
	requireStatus(t, f.json(http.MethodPut, "/api/policies/pc", draft, gen), http.StatusNoContent)
	editor := readPolicies(t, f)
	stale := policyBatch{[]policyChange{editor.change(t, "pc", "read_file", "deny"), editor.change(t, "pc", "write_file", "deny")}}
	requireStatus(t, f.json(http.MethodPatch, settings, map[string]any{
		"approvalDefaults": map[string]int{"syncHumanTimeoutSeconds": 40, "asyncHumanTimeoutSeconds": 1200},
		"expectedRevision": initial.ApprovalDefaultsRevision,
	}, confirmReauth), http.StatusOK)
	response := f.json(http.MethodPatch, "/api/policies/pc", stale, gen)
	requireProblemCode(t, response.Code, http.StatusConflict, response.Body.Bytes(), "policy_conflict")
	matrix := readPolicies(t, f)
	read := matrix.cell(t, "pc", "read_file")
	if read.Explicit.Mode != "ask" || matrix.cell(t, "pc", "write_file").Explicit.Mode != "" ||
		matrix.ApprovalDefaults.SyncHumanTimeoutSeconds != 40 || matrix.ApprovalDefaults.AsyncHumanTimeoutSeconds != 1200 ||
		*read.Effective.SyncHumanTimeoutSeconds != 40 || *read.Effective.AsyncHumanTimeoutSeconds != 1200 {
		t.Fatal("stale draft applied or the new approval defaults were not inherited")
	}
}

func TestApprovalHistoryIsPrivateFinalAndReadOnly(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	grant := f.issueGrant(t, "history", true)
	attachJobs(t, f, jobs.NewService(f.db, nil, jobs.Config{}))
	rule := policyInput(t, f, "pc", "read_file", "auto")
	rule.Changes[0].OnTimeout = "deny"
	rule.Changes[0].SyncHumanTimeoutSeconds = new(60)
	putPolicy(t, f, "pc", rule)
	call := f.beginToolCall(t, grant, "pc", "read_file", "private-file-name")
	pending := waitPending(t, f.queue, 1)[0]
	view := decodeJSON[struct {
		Approvals []struct {
			ID, ReasonCode, OnTimeout string
			ExpiresAt                 time.Time
		}
	}](t, f.request(http.MethodGet, "/api/approvals", nil), http.StatusOK)
	if len(view.Approvals) != 1 || view.Approvals[0].ID != pending.ID || view.Approvals[0].ReasonCode != "not_configured" ||
		view.Approvals[0].OnTimeout != "deny" || !view.Approvals[0].ExpiresAt.Equal(pending.CreatedAt.Add(time.Minute)) {
		t.Fatalf("missing human fallback metadata: %+v", view)
	}

	const path = "/api/approvals/history"
	type page struct {
		Items []struct {
			ID, Mode, ToolName, DeviceID, ClientID, RequestID                       string
			ExecutionID, ExecutionStatus                                            string
			Model, ModelDecision, ReasonCode, OnTimeout, Source, Outcome, DecidedBy string
			HumanTimeoutSeconds                                                     int
			CreatedAt, HumanStartedAt, ResolvedAt                                   time.Time
		}
		NextCursor string
	}
	history := func(query string, actor ...func(*http.Request)) page {
		t.Helper()
		w := f.request(http.MethodGet, path+query, nil, actor...)
		result := decodeJSON[page](t, w, http.StatusOK)
		for _, forbidden := range []string{`"ownerUserId"`, `"arguments"`, "private-job-argument", "private-file-name", `"grantId"`, `"scope"`, `"apiKey"`} {
			testutil.Requiref(t, !strings.Contains(w.Body.String(), forbidden), "approval history exposed %s", forbidden)
		}
		return result
	}
	testutil.Require(t, len(history("").Items) == 0, "pending requests appeared in history")
	rule.Changes[0].ExpectedRevision = readPolicies(t, f).cell(t, "pc", "read_file").Revision
	rule.Changes[0].SyncHumanTimeoutSeconds = new(30)
	putPolicy(t, f, "pc", rule)
	unchanged := waitPending(t, f.queue, 1)[0]
	testutil.Require(t, unchanged.ID == pending.ID && unchanged.ExpiresAt == pending.ExpiresAt, "deadline edit altered an in-flight approval")
	resolveDecision(t, f, pending.ID, "approve")
	awaitCall(t, call, false)

	putPolicy(t, f, "pc", policyInput(t, f, "pc", "read_file", "ask"))
	job := createConsoleJob(t, f, grant, "pc", "read_file", "job_history")
	resolveDecision(t, f, job.ID, "deny")
	first := history("?limit=1")
	if len(first.Items) != 1 || first.NextCursor == "" || first.Items[0].ID != job.ID || first.Items[0].Mode != "async" ||
		first.Items[0].ExecutionID != job.ID || first.Items[0].ExecutionStatus != "denied" ||
		first.Items[0].Source != "human" || first.Items[0].Outcome != "denied" || first.Items[0].DecidedBy != f.aliceID ||
		first.Items[0].ReasonCode != "" || first.Items[0].OnTimeout != "" {
		t.Fatalf("unexpected first history page: %+v", first)
	}
	last := history("?limit=1&cursor=" + url.QueryEscape(first.NextCursor))
	if len(last.Items) != 1 || last.NextCursor != "" {
		t.Fatalf("unexpected last history page: %+v", last)
	}
	row := last.Items[0]
	if row.ID != pending.ID || row.Mode != "sync" || row.DeviceID != "pc" || row.ToolName != "read_file" ||
		row.ExecutionID != "" || row.ExecutionStatus != "" ||
		row.ClientID != grant.ClientID || row.RequestID != pending.RequestID || row.DecidedBy != f.aliceID ||
		row.Source != "human" || row.Outcome != "approved" || row.Model != "" || row.ModelDecision != "" ||
		row.ReasonCode != "not_configured" || row.OnTimeout != "deny" || row.HumanTimeoutSeconds != 60 ||
		row.CreatedAt.IsZero() || !row.HumanStartedAt.Equal(pending.CreatedAt) || row.ResolvedAt.Before(row.HumanStartedAt) ||
		row.ResolvedAt.After(first.Items[0].ResolvedAt) {
		t.Fatalf("unexpected final approval: %+v", row)
	}
	testutil.Require(t, len(history("", asBob).Items) == 0, "another account read the approval history")
	for _, query := range []string{"?cursor=bad", "?limit=0", "?limit=101", "?userId=" + f.aliceID,
		"?id=x&q=x", "?id=x&cursor=1:x", "?q=" + strings.Repeat("x", 129), "?q=%00", "?id=%ff"} {
		requireStatus(t, f.request(http.MethodGet, path+query, nil, asBob), http.StatusBadRequest)
	}
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+job.ID+"/resolve", map[string]string{"decision": "approve"}), http.StatusNotFound)
	testutil.Require(t, len(history("").Items) == 2, "replaying a decision added a history entry")

	// A completed approval can precede the call record and cannot predict its outcome.
	record := store.ToolCall{
		ID: "call_" + pending.RequestID, RequestID: pending.RequestID, OwnerUserID: f.aliceID,
		DeviceID: "pc", ToolName: "read_file", AuthType: "oauth", ClientID: grant.ClientID, GrantID: grant.GrantID,
		IsError: true, OutcomeSource: "executor", OutcomeReason: "tool_error",
		CreatedAt: pending.CreatedAt, ExpiresAt: time.Now().Add(time.Hour),
	}
	testutil.NoError(t, f.db.InsertToolCall(t.Context(), record))
	exact := "?id=" + url.QueryEscape(pending.ID)
	for _, query := range []string{exact, "?q=" + url.QueryEscape(pending.RequestID), "?q=READ_FILE&cursor=" + url.QueryEscape(first.NextCursor)} {
		matches := history(query).Items
		if len(matches) != 1 || matches[0].ID != pending.ID || matches[0].Outcome != "approved" ||
			matches[0].ExecutionID != record.ID || matches[0].ExecutionStatus != "failed" {
			t.Fatalf("unexpected execution for %s: %+v", query, matches)
		}
		testutil.Require(t, len(history(query, asBob).Items) == 0, "another account found a matching approval")
	}
	testutil.Require(t, len(history("?q=%25").Items) == 0, "a literal search behaved as a wildcard")
	type execution struct {
		ID       string
		Approval struct{ ID, Outcome, Source string }
	}
	sync := decodeJSON[struct{ Call execution }](t, f.request(http.MethodGet,
		"/api/jobs/calls/"+url.PathEscape(record.ID), nil, acceptJSON), http.StatusOK)
	if sync.Call.ID != record.ID || sync.Call.Approval.ID != pending.ID ||
		sync.Call.Approval.Outcome != "approved" || sync.Call.Approval.Source != "human" {
		t.Fatalf("unexpected approval for sync call: %+v", sync)
	}
	detail := decodeJSON[struct{ Job execution }](t, f.request(http.MethodGet,
		"/api/jobs/"+job.ID, nil, acceptJSON), http.StatusOK)
	if detail.Job.Approval.ID != job.ID || detail.Job.Approval.Outcome != "denied" || detail.Job.Approval.Source != "human" {
		t.Fatalf("unexpected approval for async job: %+v", detail)
	}
}
