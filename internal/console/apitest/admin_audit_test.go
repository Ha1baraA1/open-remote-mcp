package apitest

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

func TestAdministratorAuditUsesSafeMetadata(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, err := f.db.CreateDeviceOwned(ctx, "bob-pc", "device-description-private-marker", f.bobID)
	testutil.NoError(t, err)
	d, err := f.db.DeviceOwned(ctx, "bob-pc", f.bobID)
	testutil.NoError(t, err)
	workspace := "/home/private-workspace"
	report := proto.Register{
		RegisterHead: proto.RegisterHead{Proto: proto.Version, DeviceID: d.ID, Agent: agentrelease.Agent{
			Version: "v1.0.0", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant,
		}},
		HostEnv: proto.HostEnv{Hostname: "host-private-marker", OSUser: "os-user-private-marker", InstanceID: "11111111-2222-4333-8444-555555555555"},
		Facts:   proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: workspace, Shell: "/bin/sh"}},
		Config:  tunneltest.NewManaged(workspace).Current(),
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
	}
	testutil.NoError(t, f.db.RecordReport(ctx, d.OwnerUserID, d.TokenHash, report))
	grant := f.issueGrantFor(t, "bob-audit-grant", true, f.bobID)
	testutil.NoError(t, f.db.SetToolRules(ctx, d.ID, map[string]store.ToolRule{
		"run_command": {Mode: "auto", OnTimeout: "allow"},
	}))
	job, _, err := f.db.CreateJob(ctx, store.Job{
		ID: "job_bob_audit", DeviceID: d.ID, ToolName: "run_command", Status: store.JobPendingApproval,
		ArgsJSON: json.RawMessage(`{"command":"argument-private-marker"}`),
		GrantID:  grant.GrantID, ClientID: grant.ClientID, AuthType: "oauth", OwnerUserID: f.bobID,
		UserEpoch: grant.UserEpoch, TokenEpoch: grant.Epoch, DeviceTokenHash: d.TokenHash, TimeoutSeconds: 30,
	}, store.JobCreateOptions{QueueTTL: time.Minute, RetentionTTL: time.Hour, MaxPending: 10,
		TargetInfo: device.Info{Platform: report.Agent.OS, Workspace: workspace, AllowedRoots: report.Facts.AllowedRoots},
		MaxActive:  10, MaxArgsBytes: 4096, MaxQueuedArgumentBytes: 4096,
		MaxPendingPerUser: 10, MaxActivePerUser: 10, MaxQueuedArgumentBytesPerUser: 4096})
	testutil.NoError(t, err)
	_, changed, err := f.db.ResolveJobApproval(ctx, job.ID, store.JobApproval{
		OwnerUserID: f.bobID, GrantID: job.GrantID, ExpectedRevision: job.Revision, QueueTTL: time.Minute,
		Source: device.ApprovalAuto, Review: &store.ModelReview{ReasonCode: "input_restricted"},
	})
	testutil.NoError(t, err)
	testutil.Require(t, changed, "restricted job did not enter human approval")
	attachJobs(t, f, jobs.NewService(f.db, nil, jobs.Config{}))
	bob, err := f.db.UserByID(ctx, f.bobID)
	testutil.NoError(t, err)
	token, secret, err := f.db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name: "audit token", OwnerUserID: f.bobID, ExpectedUserEpoch: bob.TokenEpoch,
		DeviceScope: device.SelectedDevicesScope(d.ID), AllowedTools: []string{"run_command"},
	})
	testutil.NoError(t, err)
	cases := []struct{ path, id string }{
		{"/api/admin/audit/devices", d.ID},
		{"/api/admin/audit/jobs", job.ID},
		{"/api/admin/audit/approvals", job.ID},
		{"/api/admin/audit/tokens", token.ID},
		{"/api/admin/audit/grants", grant.GrantID},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			response := f.request(http.MethodGet, tc.path, nil, acceptJSON)
			requireStatus(t, response, http.StatusOK)
			body := response.Body.String()
			testutil.Requiref(t, strings.Contains(body, tc.id) && strings.Contains(body, f.bobID), "audit omitted owner metadata: %s", body)
			for _, private := range []string{"device-description-private-marker", "argument-private-marker", secret,
				d.TokenHash, "must-not-display-client-secret", "allowedDevices", "deviceScope", "device_scope", "allowedTools", "arguments", "result", `"subject"`,
				"host-private-marker", "os-user-private-marker", "private-workspace", report.HostEnv.InstanceID} {
				testutil.Requiref(t, !strings.Contains(body, private), "audit leaked private field %q", private)
			}
			if tc.path == "/api/admin/audit/devices" && (!strings.Contains(body, `"platform":"linux"`) ||
				!strings.Contains(body, `"offlineSince":"`) ||
				!strings.Contains(body, `"ownerDisplayName":"bob"`)) {
				t.Fatalf("device audit omitted persisted liveness or ownerDisplayName: %s", body)
			}
			if tc.path == "/api/admin/audit/jobs" {
				decoded := decodeJSON[struct {
					Jobs []struct {
						ClientID   string `json:"clientId"`
						ClientName string `json:"clientName"`
					} `json:"jobs"`
				}](t, response, http.StatusOK)
				if len(decoded.Jobs) == 0 || decoded.Jobs[0].ClientName != "Trusted <connector>" {
					t.Fatalf("%s omitted readable clientName: %+v", tc.path, decoded)
				}
			}
			if tc.path == "/api/admin/audit/approvals" {
				decoded := decodeJSON[struct {
					Approvals []struct {
						ClientID   string `json:"clientId"`
						ClientName string `json:"clientName"`
						OnTimeout  string `json:"onTimeout"`
					} `json:"approvals"`
				}](t, response, http.StatusOK)
				if len(decoded.Approvals) != 1 || decoded.Approvals[0].ClientName != "Trusted <connector>" || decoded.Approvals[0].OnTimeout != "deny" {
					t.Fatalf("unexpected approval audit metadata: %+v", decoded)
				}
			}
			requireStatus(t, f.request(http.MethodGet, tc.path, nil, acceptJSON, asBob), http.StatusForbidden)
		})
	}
	filtered := f.request(http.MethodGet, "/api/admin/audit/jobs?userId="+f.aliceID, nil, acceptJSON)
	requireStatus(t, filtered, http.StatusOK)
	testutil.Require(t, !strings.Contains(filtered.Body.String(), job.ID), "audit job owner filter included another user's job")

	matchedFilter := f.request(http.MethodGet, "/api/admin/audit/jobs?status=pending_approval&device=bob-pc&userId="+f.bobID, nil, acceptJSON)
	requireStatus(t, matchedFilter, http.StatusOK)
	testutil.Requiref(t, strings.Contains(matchedFilter.Body.String(), job.ID), "audit job combined status/device/userId filter omitted matching job: %s", matchedFilter.Body.String())

	mismatchStatus := f.request(http.MethodGet, "/api/admin/audit/jobs?status=failed&device=bob-pc&userId="+f.bobID, nil, acceptJSON)
	requireStatus(t, mismatchStatus, http.StatusOK)
	testutil.Require(t, !strings.Contains(mismatchStatus.Body.String(), job.ID), "audit job status filter included non-matching status")

	invalidDevice := f.request(http.MethodGet, "/api/admin/audit/jobs?device=INVALID_ID!", nil, acceptJSON)
	requireStatus(t, invalidDevice, http.StatusBadRequest)
}

func TestAdministratorAuditCredentialSnapshots(t *testing.T) {
	now := time.Now().UTC()
	f := newFixture(t, func(cfg *console.Config) { cfg.Now = func() time.Time { return now } })
	ctx := context.Background()
	user, err := f.db.UserByID(ctx, f.bobID)
	testutil.NoError(t, err)
	input := store.CreateAccessTokenInput{
		Name: "temporary", OwnerUserID: f.bobID, ExpectedUserEpoch: user.TokenEpoch,
		DeviceScope: device.AllDevicesScope(), TTL: time.Hour,
	}
	temporary, _, err := f.db.CreateAccessToken(ctx, input)
	testutil.NoError(t, err)
	input.Name, input.TTL = "permanent", 0
	permanent, _, err := f.db.CreateAccessToken(ctx, input)
	testutil.NoError(t, err)

	now = *temporary.ExpiresAt
	tokens := decodeJSON[struct {
		Tokens []struct {
			ID                    string
			ExpiresAt, LastUsedAt *time.Time
		}
	}](t, f.request(http.MethodGet, "/api/admin/audit/tokens", nil, acceptJSON), http.StatusOK).Tokens
	if len(tokens) != 1 || tokens[0].ID != permanent.ID || tokens[0].ExpiresAt != nil || tokens[0].LastUsedAt != nil {
		t.Fatalf("expected only the unused, non-expiring PAT at the expiry boundary, got %+v", tokens)
	}

	grant := f.issueGrantFor(t, "audit-refresh", true, f.bobID)
	revoked := f.issueGrantFor(t, "audit-revoked", false, f.bobID)
	testutil.NoError(t, f.db.RevokeOAuthGrantOwned(ctx, revoked.GrantID, f.bobID))
	beforeRefresh := time.Now()
	_, err = f.db.RotateRefresh(ctx, "refresh-hash-audit-refresh", "audit-next", grant.ClientID, grant.Resource, time.Minute)
	testutil.NoError(t, err)
	grants := decodeJSON[struct {
		Grants []struct {
			ID                   string
			IssuedAt, LastUsedAt time.Time
		}
	}](t, f.request(http.MethodGet, "/api/admin/audit/grants", nil, acceptJSON), http.StatusOK).Grants
	if len(grants) != 1 || grants[0].ID != grant.GrantID || !grants[0].IssuedAt.Before(beforeRefresh) || grants[0].LastUsedAt.Before(beforeRefresh) {
		t.Fatalf("expected a single active grant with refresh time even without tool calls, got %+v", grants)
	}
}

func TestAdminSelfLockoutGuardrails(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// Add a second admin so self-lockout is tested independently of last-admin checks where applicable.
	testutil.NoError(t, f.db.SetUserRole(ctx, f.bobID, "admin"))

	// TierL1 reauth header is still strictly required before business rejection.
	requireStatus(t, f.json(http.MethodPut, "/api/admin/users/"+f.aliceID+"/role", map[string]string{"role": "user"}, func(r *http.Request) {
		r.Header.Del("X-Console-Reauth-Confirm")
	}), http.StatusForbidden)
	requireStatus(t, f.json(http.MethodPut, "/api/admin/users/"+f.aliceID+"/status", map[string]string{"status": "disabled"}, func(r *http.Request) {
		r.Header.Del("X-Console-Reauth-Confirm")
	}), http.StatusForbidden)

	// Even with valid TierL1 confirmation, an administrator cannot demote or disable their own account.
	requireStatus(t, f.json(http.MethodPut, "/api/admin/users/"+f.aliceID+"/role", map[string]string{"role": "user"}, confirmReauth), http.StatusBadRequest)
	requireStatus(t, f.json(http.MethodPut, "/api/admin/users/"+f.aliceID+"/status", map[string]string{"status": "disabled"}, confirmReauth), http.StatusBadRequest)

	// Modifying another account's role/status succeeds and emits noticeCode "user_updated".
	demoteBob := decodeJSON[struct {
		OK         bool   `json:"ok"`
		NoticeCode string `json:"noticeCode"`
	}](t, f.json(http.MethodPut, "/api/admin/users/"+f.bobID+"/role", map[string]string{"role": "user"}, confirmReauth), http.StatusOK)
	testutil.Requiref(t, demoteBob.OK && demoteBob.NoticeCode == "user_updated", "unexpected role update response: %+v", demoteBob)
}

func TestInstanceRoutesAndProxyConfirmation(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/api/dashboard", "/api/maintenance"} {
		requireStatus(t, f.request(http.MethodGet, path, nil, acceptJSON), http.StatusNotFound)
	}
	for _, path := range []string{"/maintenance/pause", "/devices/release-source"} {
		requireStatus(t, f.request(http.MethodPost, path, nil, acceptJSON), http.StatusNotFound)
	}
	requireStatus(t, f.request(http.MethodGet, "/api/admin/settings", nil, acceptJSON), http.StatusOK)
	requireStatus(t, f.request(http.MethodGet, "/api/admin/settings", nil, acceptJSON, asBob), http.StatusForbidden)
	input := map[string]bool{"allowSelfRegistration": true}
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", input, func(r *http.Request) {
		r.Header.Del("X-Console-Reauth-Confirm")
	}), http.StatusForbidden)
	// Proxy mode never enables the builtin registration endpoint.
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", input, confirmReauth), http.StatusBadRequest)
	enabled, err := f.db.SelfRegistrationEnabled(context.Background())
	testutil.Requiref(t, err == nil && !enabled, "registration changed in proxy mode: enabled=%v err=%v", enabled, err)
}
