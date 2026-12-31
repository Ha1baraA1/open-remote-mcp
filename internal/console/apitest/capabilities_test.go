package apitest

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func reportConsoleCapabilities(t *testing.T, f *fixture, id string, manifests ...device.CapabilityManifest) string {
	t.Helper()
	ctx := t.Context()
	row, err := f.db.Device(ctx, id)
	testutil.NoError(t, err)
	managed := config.ManagedConfig{Workspace: "/srv/" + id}.Normalize()
	reg := proto.Register{
		RegisterHead: proto.RegisterHead{
			Proto:    proto.Version,
			DeviceID: id,
			Agent:    agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: "standard"},
		},
		HostEnv: proto.HostEnv{Hostname: id + "-host", OSUser: "ops", InstanceID: "bfabb4b6-0ece-43da-93d8-52bafbe192ee"},
		Facts: proto.HostFacts{
			ResolvedPaths: proto.ResolvedPaths{Workspace: managed.Workspace, Shell: "/bin/sh"},
			Capabilities:  manifests,
		},
		Config: proto.AgentConfigReport{
			Capabilities: proto.AgentCapabilities{ConfigSchema: config.ManagedSchema, ManagedFields: config.ManagedFields()},
			State:        proto.AgentConfigState{ManagedState: proto.ManagedAbsent, ContentHash: managed.Hash(), Effective: managed.Report()},
		},
		IsolatedPaths: []string{"/agent-state"},
		Runtime:       proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
	}
	testutil.NoError(t, f.db.RecordReport(ctx, f.aliceID, row.TokenHash, reg))
	return row.Generation
}

func TestConsoleCapabilitiesPoliciesDevicesAndTokens(t *testing.T) {
	f := newFixture(t)
	f.create(t, "nas", "Home NAS")
	f.create(t, "laptop", "Work laptop")

	manifests := []device.CapabilityManifest{
		{
			Name:              "k3s_logs",
			Summary:           "Read recent pod logs",
			ParamsSummary:     []string{"namespace", "pod", "tail?"},
			InputSchema:       json.RawMessage(`{"type":"object","properties":{"namespace":{"type":"string","minLength":1,"maxLength":63},"pod":{"type":"string","minLength":1,"maxLength":128},"tail":{"type":"integer","minimum":1,"maximum":500}},"required":["namespace","pod"],"additionalProperties":false}`),
			MaxTimeoutSeconds: 30,
			ContractHash:      strings.Repeat("a", 64),
		},
		{
			Name:              "k3s_restart",
			Summary:           "Restart a deployment",
			ParamsSummary:     []string{"deployment"},
			InputSchema:       json.RawMessage(`{"type":"object","properties":{"deployment":{"type":"string","minLength":1,"maxLength":128}},"required":["deployment"],"additionalProperties":false}`),
			MaxTimeoutSeconds: 60,
			RequireApproval:   true,
			ContractHash:      strings.Repeat("b", 64),
		},
	}

	nasGeneration := reportConsoleCapabilities(t, f, "nas", manifests[1], manifests[0])

	// 1. GET /api/devices exposes read-only capabilities with default effectiveMode "ask".
	type devCap struct {
		Name              string   `json:"name"`
		Summary           string   `json:"summary"`
		Params            []string `json:"params"`
		MaxTimeoutSeconds int      `json:"maxTimeoutSeconds"`
		RequireApproval   bool     `json:"requireApproval"`
		EffectiveMode     string   `json:"effectiveMode"`
	}
	readDeviceCaps := func() map[string][]devCap {
		t.Helper()
		payload := decodeJSON[struct {
			Devices []struct {
				ID           string   `json:"id"`
				Capabilities []devCap `json:"capabilities"`
			} `json:"devices"`
		}](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK)
		out := make(map[string][]devCap, len(payload.Devices))
		for _, d := range payload.Devices {
			out[d.ID] = d.Capabilities
		}
		return out
	}
	capsByDev := readDeviceCaps()
	testutil.Requiref(t, len(capsByDev["nas"]) == 2 && len(capsByDev["laptop"]) == 0, "device capabilities = %+v", capsByDev)
	testutil.Requiref(t, capsByDev["nas"][0].Name == "k3s_logs" && capsByDev["nas"][0].EffectiveMode == "ask" && !capsByDev["nas"][0].RequireApproval,
		"nas k3s_logs = %+v", capsByDev["nas"][0])
	testutil.Requiref(t, capsByDev["nas"][1].Name == "k3s_restart" && capsByDev["nas"][1].EffectiveMode == "ask" && capsByDev["nas"][1].RequireApproval,
		"nas k3s_restart = %+v", capsByDev["nas"][1])

	// 2. The same capability name can describe a different operation on each device.
	laptopLogs := manifests[0]
	laptopLogs.Summary = "Export laptop logs to disk"
	laptopLogs.ContractHash = strings.Repeat("c", 64)
	reportConsoleCapabilities(t, f, "laptop", laptopLogs)
	type cellView struct {
		Scope       string         `json:"scope"`
		Summary     string         `json:"summary"`
		Inherited   store.ToolRule `json:"inherited"`
		Effective   store.ToolRule `json:"effective"`
		Revision    string         `json:"revision"`
		AgentAsk    bool           `json:"agentAsk"`
		Unsupported bool           `json:"unsupported"`
	}
	type matrixView struct {
		Groups []struct {
			ID    string `json:"id"`
			Tools []struct {
				Name    string     `json:"name"`
				Title   string     `json:"title"`
				Summary string     `json:"summary"`
				Cells   []cellView `json:"cells"`
			} `json:"tools"`
		} `json:"groups"`
	}
	matrix := decodeJSON[matrixView](t, f.request(http.MethodGet, "/api/policies", nil), http.StatusOK)
	testutil.Requiref(t, len(matrix.Groups) == 4 && matrix.Groups[3].ID == "capabilities", "policy groups = %+v", matrix.Groups)
	capGroup := matrix.Groups[3]
	testutil.Requiref(t, len(capGroup.Tools) == 2 && capGroup.Tools[0].Name == "cap.k3s_logs" && capGroup.Tools[0].Title == "k3s_logs", "cap group tools = %+v", capGroup.Tools)

	findCell := func(toolIdx int, scope string) cellView {
		for _, c := range capGroup.Tools[toolIdx].Cells {
			if c.Scope == scope {
				return c
			}
		}
		t.Fatalf("missing cell %s", scope)
		return cellView{}
	}
	testutil.Require(t, capGroup.Tools[0].Summary == "", "tool row must not carry a shared summary")
	for _, c := range []cellView{findCell(0, "*"), findCell(1, "laptop")} {
		testutil.Requiref(t, c.Unsupported && c.Summary == "", "unsupported capability cell = %+v", c)
	}
	nasLogsCell := findCell(0, "nas")
	laptopLogsCell := findCell(0, "laptop")
	testutil.Requiref(t, nasLogsCell.Summary == manifests[0].Summary && !laptopLogsCell.Unsupported && laptopLogsCell.Summary == laptopLogs.Summary,
		"device summaries: nas %q, laptop %q", nasLogsCell.Summary, laptopLogsCell.Summary)
	nasRestartCell := findCell(1, "nas")
	testutil.Requiref(t, !nasLogsCell.Unsupported && nasLogsCell.Inherited.Mode == "ask" && nasLogsCell.Effective.Mode == "ask" && !nasLogsCell.AgentAsk,
		"nas logs cell = %+v", nasLogsCell)
	testutil.Requiref(t, !nasRestartCell.Unsupported && nasRestartCell.AgentAsk, "nas restart cell = %+v", nasRestartCell)

	// 3. Relaxing default ask -> allow requires TierL1 reauth; once confirmed, devices endpoint reflects effectiveMode.
	relaxBody := map[string]any{
		"changes": []map[string]any{
			{
				"tool": "cap.k3s_logs", "mode": "allow",
				"syncHumanTimeoutSeconds": nil, "asyncHumanTimeoutSeconds": nil,
				"expectedRevision": nasLogsCell.Revision,
			},
			{
				"tool": "cap.k3s_restart", "mode": "allow",
				"syncHumanTimeoutSeconds": nil, "asyncHumanTimeoutSeconds": nil,
				"expectedRevision": nasRestartCell.Revision,
			},
		},
	}
	unconfirmed := f.json(http.MethodPatch, "/api/policies/nas", relaxBody, matchDevice(nasGeneration))
	requireProblemCode(t, unconfirmed.Code, http.StatusForbidden, unconfirmed.Body.Bytes(), "reauth_required")
	requireStatus(t, f.json(http.MethodPatch, "/api/policies/nas", relaxBody, confirmReauth, matchDevice(nasGeneration)), http.StatusNoContent)

	afterCaps := readDeviceCaps()["nas"]
	testutil.Requiref(t, afterCaps[0].EffectiveMode == "allow", "k3s_logs effectiveMode = %q, want allow", afterCaps[0].EffectiveMode)
	testutil.Requiref(t, afterCaps[1].EffectiveMode == "ask", "k3s_restart with requireApproval must stay ask, got %q", afterCaps[1].EffectiveMode)

	// 4. GET /api/tokens includes capabilities group with run_capability + declared cap.* names; POST accepts them.
	tokensView := decodeJSON[struct {
		ToolGroups []struct {
			ID    string   `json:"id"`
			Tools []string `json:"tools"`
		} `json:"toolGroups"`
	}](t, f.request(http.MethodGet, "/api/tokens", nil), http.StatusOK)
	capTokenGroupIdx := slices.IndexFunc(tokensView.ToolGroups, func(g struct {
		ID    string   `json:"id"`
		Tools []string `json:"tools"`
	}) bool {
		return g.ID == "capabilities"
	})
	testutil.Requiref(t, capTokenGroupIdx >= 0, "capabilities group missing from /api/tokens: %+v", tokensView.ToolGroups)
	wantTools := []string{device.ToolRunCapability, "cap.k3s_logs", "cap.k3s_restart"}
	testutil.Requiref(t, slices.Equal(tokensView.ToolGroups[capTokenGroupIdx].Tools, wantTools),
		"token capabilities tools = %v, want %v", tokensView.ToolGroups[capTokenGroupIdx].Tools, wantTools)

	requireStatus(t, f.json(http.MethodPost, "/api/tokens", map[string]any{
		"name":         "cap-pat",
		"deviceScope":  device.SelectedDevicesScope("nas"),
		"allowedTools": []string{"cap.k3s_logs"},
	}, confirmReauth), http.StatusCreated)
	requireStatus(t, f.json(http.MethodPost, "/api/tokens", map[string]any{
		"name":         "cap-wildcard-pat",
		"deviceScope":  device.SelectedDevicesScope("nas"),
		"allowedTools": []string{device.ToolRunCapability},
	}, confirmReauth), http.StatusCreated)
}

func TestConsoleDevicePatchWithUnavailableCapabilityPolicies(t *testing.T) {
	ctx := t.Context()
	dsn := storetest.PostgresDSN(t)
	db, err := store.Open(ctx, dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { testutil.NoError(t, db.Close()) })
	f := newFixtureWithDB(t, db)
	f.create(t, "nas", "Home NAS")
	generation := reportConsoleCapabilities(t, f, "nas", device.CapabilityManifest{
		Name: "backup", Summary: "Back up home files",
		InputSchema:       json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		MaxTimeoutSeconds: 60, ContractHash: strings.Repeat("a", 64),
	})
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{"cap.backup": "deny"}))
	patch := func(description, wantMode string) {
		t.Helper()
		w := f.json(http.MethodPatch, "/api/devices/nas", map[string]string{"description": description}, matchDevice(generation))
		body := decodeJSON[struct {
			NoticeCode string
			Device     struct {
				Description  string
				Capabilities []struct{ Name, EffectiveMode string }
			}
		}](t, w, http.StatusOK)
		caps := body.Device.Capabilities
		testutil.Requiref(t, body.NoticeCode == "description_saved" && body.Device.Description == description &&
			len(caps) == 1 && caps[0].Name == "backup" && caps[0].EffectiveMode == wantMode, "PATCH response = %+v", body)
	}
	patch("First edit", "deny")

	// Break only the follow-up policy read in this test's private schema.
	raw, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { testutil.NoError(t, raw.Close()) })
	_, err = raw.ExecContext(ctx, `ALTER TABLE tool_policies RENAME TO unavailable_tool_policies`)
	testutil.NoError(t, err)
	patch("Committed edit", "unavailable")
	row, err := db.Device(ctx, "nas")
	testutil.NoError(t, err)
	testutil.Require(t, row.Description == "Committed edit", "description must remain committed")
	testutil.Require(t, strings.Contains(f.logs.String(), "device capability policies unavailable"), "policy read failure missing from logs")
	requireStatus(t, f.request(http.MethodGet, "/api/devices", nil), http.StatusServiceUnavailable)
}
