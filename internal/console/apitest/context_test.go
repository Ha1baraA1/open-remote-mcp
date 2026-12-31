package apitest

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type userContextResponse struct {
	Instructions     string     `json:"instructions"`
	MaxBytes         int        `json:"maxBytes"`
	RecommendedChars int        `json:"recommendedChars"`
	UpdatedAt        *time.Time `json:"updatedAt"`
}

type deviceContextResponse struct {
	Context          string     `json:"context"`
	MaxBytes         int        `json:"maxBytes"`
	RecommendedBytes int        `json:"recommendedBytes"`
	UpdatedAt        *time.Time `json:"updatedAt"`
}

type deviceReviewRulesResponse struct {
	DeviceID         string     `json:"deviceId"`
	Instructions     string     `json:"instructions"`
	Revision         string     `json:"revision"`
	MaxRunes         int        `json:"maxRunes"`
	RecommendedBytes int        `json:"recommendedBytes"`
	UpdatedAt        *time.Time `json:"updatedAt"`
}

type contextDeviceRow struct {
	ID             string   `json:"id"`
	Generation     string   `json:"generation"`
	Description    string   `json:"description"`
	HasContext     bool     `json:"hasContext"`
	HasReviewRules bool     `json:"hasReviewRules"`
	Platform       string   `json:"platform"`
	Workspace      string   `json:"workspace"`
	AllowedRoots   []string `json:"allowedRoots"`
}

type deviceListResponse struct {
	Devices          []contextDeviceRow `json:"devices"`
	HasGlobalContext bool               `json:"hasGlobalContext"`
}

type devicePatchResponse struct {
	Device     contextDeviceRow `json:"device"`
	NoticeCode string           `json:"noticeCode"`
}

func withIfMatch(value string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("If-Match", value) }
}

func TestUserGlobalContextAPI(t *testing.T) {
	f := newFixture(t)
	path := "/api/context"
	initial := decodeJSON[userContextResponse](t, f.request(http.MethodGet, path, nil), http.StatusOK)
	testutil.Requiref(t, initial.Instructions == "" && initial.MaxBytes == store.MaxUserInstructionsBytes && initial.RecommendedChars == limits.RecommendedGlobalInstructionsChars && initial.UpdatedAt == nil, "initial context = %+v", initial)
	testutil.Require(t, !decodeJSON[deviceListResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK).HasGlobalContext, "initial hasGlobalContext must be false")

	const marker = "MARKER-GLOBAL-CONTEXT"
	saved := decodeJSON[userContextResponse](t,
		f.json(http.MethodPut, path, map[string]string{"instructions": "  " + marker + "\r\nline2  \r\n\r\n"}), http.StatusOK)
	testutil.Requiref(t, saved.Instructions == "  "+marker+"\nline2" && saved.MaxBytes == store.MaxUserInstructionsBytes && saved.UpdatedAt != nil, "saved context = %+v", saved)
	testutil.Require(t, decodeJSON[deviceListResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK).HasGlobalContext, "hasGlobalContext must be true after save")
	fetched := decodeJSON[userContextResponse](t, f.request(http.MethodGet, path, nil), http.StatusOK)
	testutil.Requiref(t, fetched.Instructions == saved.Instructions && fetched.UpdatedAt != nil, "fetched context = %+v", fetched)

	bob := decodeJSON[userContextResponse](t, f.request(http.MethodGet, path, nil, asBob), http.StatusOK)
	testutil.Requiref(t, bob.Instructions == "" && bob.UpdatedAt == nil, "Bob inherited Alice's instructions: %+v", bob)
	bobPut := decodeJSON[userContextResponse](t, f.json(http.MethodPut, path, map[string]string{"instructions": "Bob global"}, asBob), http.StatusOK)
	testutil.Requiref(t, bobPut.Instructions == "Bob global", "Bob saved context = %+v", bobPut)
	aliceAfter := decodeJSON[userContextResponse](t, f.request(http.MethodGet, path, nil), http.StatusOK)
	testutil.Requiref(t, aliceAfter.Instructions == saved.Instructions, "Bob's write changed Alice's context")

	for _, body := range []any{
		map[string]string{"instructions": strings.Repeat("中", 2730) + "abc"},
		map[string]string{"instructions": "bad\x00value"},
		map[string]any{"instructions": nil},
		map[string]any{},
		map[string]any{"instructions": "x", "extra": true},
	} {
		w := f.json(http.MethodPut, path, body)
		decodeDeviceProblem(t, w, http.StatusBadRequest)
		if strings.Contains(w.Body.String(), "MARKER-") || strings.Contains(w.Body.String(), "bad") {
			t.Fatalf("invalid update response echoed input: %s", w.Body.String())
		}
	}
	boundary := strings.Repeat("p", store.MaxUserInstructionsBytes) + "\r\n"
	boundarySaved := decodeJSON[userContextResponse](t, f.json(http.MethodPut, path, map[string]string{"instructions": boundary}), http.StatusOK)
	testutil.Requiref(t, len(boundarySaved.Instructions) == store.MaxUserInstructionsBytes, "boundary context length = %d", len(boundarySaved.Instructions))

	cleared := decodeJSON[userContextResponse](t, f.json(http.MethodPut, path, map[string]string{"instructions": " \r\n "}), http.StatusOK)
	testutil.Requiref(t, cleared.Instructions == "" && cleared.UpdatedAt == nil, "cleared context = %+v", cleared)
	if got := decodeJSON[userContextResponse](t, f.request(http.MethodGet, path, nil), http.StatusOK); got.Instructions != "" || got.UpdatedAt != nil {
		t.Fatalf("cleared context read back = %+v", got)
	}

	// Console reads originals even when output redaction is enabled.
	cfg, cfgRev := f.db.GlobalOutputRedactionSnapshot()
	cfg.Enabled = true
	cfg.Rules = []config.OutputRule{{Pattern: `secret-\d+`, Exceptions: []string{}}}
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", map[string]any{"outputRedaction": cfg, "expectedRevision": cfgRev}, confirmReauth), http.StatusOK)
	raw := decodeJSON[userContextResponse](t, f.json(http.MethodPut, path, map[string]string{"instructions": "keep secret-987 " + marker}), http.StatusOK)
	testutil.Requiref(t, raw.Instructions == "keep secret-987 "+marker, "Console normalized or redacted the original: %+v", raw)
	if got := decodeJSON[userContextResponse](t, f.request(http.MethodGet, path, nil), http.StatusOK); got.Instructions != raw.Instructions {
		t.Fatalf("Console GET did not echo the original: %+v", got)
	}

	logs := f.logs.String()
	testutil.Requiref(t, strings.Contains(logs, "console.account.context") && !strings.Contains(logs, marker) && !strings.Contains(logs, "secret-987"),
		"context audit missing or contained body: %s", logs)
}

func TestDeviceContextAPI(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary")
	row, err := f.db.Device(t.Context(), "pc")
	testutil.NoError(t, err)
	generation := row.Generation

	list := decodeJSON[deviceListResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK)
	testutil.Requiref(t, len(list.Devices) == 1, "device list = %+v", list.Devices)
	remote := list.Devices[0]
	testutil.Requiref(t, remote.ID == "pc" && remote.Description == "Primary" && !remote.HasContext && remote.Generation == generation, "remote row = %+v", remote)

	decodeDeviceProblem(t, f.json(http.MethodPatch, "/api/devices/1bad", map[string]string{"description": "x"}), http.StatusNotFound)

	// Device descriptions accept an empty value, forbid newlines, and have a 256 byte limit.
	patchedRemote := decodeJSON[devicePatchResponse](t,
		f.json(http.MethodPatch, "/api/devices/pc", map[string]string{"description": " \r\n "}, matchDevice(generation)), http.StatusOK)
	testutil.Requiref(t, patchedRemote.NoticeCode == "description_saved" && patchedRemote.Device.Description == "", "empty remote description = %+v", patchedRemote)
	for _, badDesc := range []string{strings.Repeat("x", 257), "line1\nline2"} {
		tooLongRemote := decodeDeviceProblem(t,
			f.json(http.MethodPatch, "/api/devices/pc", map[string]string{"description": badDesc}, matchDevice(generation)), http.StatusBadRequest)
		testutil.Requiref(t, tooLongRemote.Code == "device_description_invalid", "invalid remote description = %+v", tooLongRemote)
	}
	boundaryRemote := decodeJSON[devicePatchResponse](t,
		f.json(http.MethodPatch, "/api/devices/pc", map[string]string{"description": strings.Repeat("p", 256) + "\r\n"}, matchDevice(generation)), http.StatusOK)
	testutil.Requiref(t, len(boundaryRemote.Device.Description) == 256, "normalized remote description length = %d", len(boundaryRemote.Device.Description))

	contextPath := "/api/devices/pc/context"
	initial := decodeJSON[deviceContextResponse](t, f.request(http.MethodGet, contextPath, nil), http.StatusOK)
	testutil.Requiref(t, initial.Context == "" && initial.MaxBytes == store.MaxDeviceContextBytes && initial.RecommendedBytes == limits.RecommendedDeviceContextBytes && initial.UpdatedAt == nil, "initial device context = %+v", initial)
	const deviceMarker = "MARKER-DEVICE-CONTEXT secret-987"
	for _, change := range [][]func(*http.Request){{}, {withIfMatch(`"wrong"`)}} {
		w := f.json(http.MethodPut, contextPath, map[string]string{"context": deviceMarker}, change...)
		p := decodeDeviceProblem(t, w, http.StatusPreconditionFailed)
		testutil.Requiref(t, p.Code == "device_changed", "precondition problem = %+v", p)
	}
	saved := decodeJSON[deviceContextResponse](t,
		f.json(http.MethodPut, contextPath, map[string]string{"context": "## Business\r\n" + deviceMarker + "\r\n"}, matchDevice(generation)), http.StatusOK)
	testutil.Requiref(t, saved.Context == "## Business\n"+deviceMarker && saved.MaxBytes == store.MaxDeviceContextBytes && saved.UpdatedAt != nil, "saved device context = %+v", saved)
	listWithContext := f.request(http.MethodGet, "/api/devices", nil)
	listed := decodeJSON[deviceListResponse](t, listWithContext, http.StatusOK)
	testutil.Requiref(t, listed.Devices[0].HasContext && !strings.Contains(listWithContext.Body.String(), "MARKER-DEVICE-CONTEXT"), "device list context marker = %+v", listed.Devices[0])

	cfg, cfgRev := f.db.GlobalOutputRedactionSnapshot()
	cfg.Enabled = true
	cfg.Rules = []config.OutputRule{{Pattern: `secret-\d+`, Exceptions: []string{}}}
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", map[string]any{"outputRedaction": cfg, "expectedRevision": cfgRev}, confirmReauth), http.StatusOK)
	readBack := decodeJSON[deviceContextResponse](t, f.request(http.MethodGet, contextPath, nil), http.StatusOK)
	testutil.Requiref(t, readBack.Context == saved.Context, "Console device context was redacted: %+v", readBack)

	for _, invalid := range []string{strings.Repeat("x", store.MaxDeviceContextBytes+1), "bad\x00value"} {
		p := decodeDeviceProblem(t, f.json(http.MethodPut, contextPath, map[string]string{"context": invalid}, matchDevice(generation)), http.StatusBadRequest)
		testutil.Requiref(t, p.Code == "context_invalid", "invalid device context = %+v", p)
	}
	decodeDeviceProblem(t, f.json(http.MethodPut, contextPath, map[string]any{"context": nil}, matchDevice(generation)), http.StatusBadRequest)
	decodeDeviceProblem(t, f.json(http.MethodPut, contextPath, map[string]string{"context": "x"}, asBob, matchDevice(generation)), http.StatusNotFound)
	decodeDeviceProblem(t, f.request(http.MethodGet, contextPath, nil, asBob), http.StatusNotFound)
	decodeDeviceProblem(t, f.request(http.MethodGet, "/api/devices/missing/context", nil), http.StatusNotFound)
	decodeDeviceProblem(t, f.request(http.MethodGet, "/api/devices/1bad/context", nil), http.StatusNotFound)

	cleared := decodeJSON[deviceContextResponse](t,
		f.json(http.MethodPut, contextPath, map[string]string{"context": ""}, matchDevice(generation)), http.StatusOK)
	testutil.Requiref(t, cleared.Context == "" && cleared.UpdatedAt == nil, "cleared device context = %+v", cleared)
	afterClear := decodeJSON[deviceListResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK)
	testutil.Requiref(t, !afterClear.Devices[0].HasContext, "cleared device still reports hasContext")

	logs := f.logs.String()
	testutil.Requiref(t, strings.Contains(logs, "console.device.context") && strings.Contains(logs, "console.device.patch") &&
		!strings.Contains(logs, "MARKER-DEVICE-CONTEXT") && !strings.Contains(logs, "secret-987"),
		"device audit missing or contained text: %s", logs)
}

func TestDeviceReviewRulesAPI(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Prod host")
	row, err := f.db.Device(t.Context(), "pc")
	testutil.NoError(t, err)
	generation := row.Generation
	rulesPath := "/api/devices/pc/review-rules"

	initial := decodeJSON[deviceReviewRulesResponse](t, f.request(http.MethodGet, rulesPath, nil), http.StatusOK)
	testutil.Requiref(t, initial.DeviceID == "pc" && initial.Instructions == "" && initial.Revision != "" &&
		initial.MaxRunes == limits.MaxDeviceReviewRuleRunes && initial.RecommendedBytes == limits.RecommendedDeviceReviewRuleBytes && initial.UpdatedAt == nil,
		"initial review rules = %+v", initial)

	// Missing reauth fails TierL1; missing/wrong If-Match fails precondition; wrong revision fails 409.
	decodeDeviceProblem(t, f.json(http.MethodPut, rulesPath, map[string]string{"instructions": "Escalate writes", "expectedRevision": initial.Revision}, matchDevice(generation)), http.StatusForbidden)
	decodeDeviceProblem(t, f.json(http.MethodPut, rulesPath, map[string]string{"instructions": "Escalate writes", "expectedRevision": initial.Revision}, confirmReauth), http.StatusPreconditionFailed)
	conflict := decodeDeviceProblem(t, f.json(http.MethodPut, rulesPath, map[string]string{"instructions": "Escalate writes", "expectedRevision": "stale-rev"}, confirmReauth, matchDevice(generation)), http.StatusConflict)
	testutil.Requiref(t, conflict.Code == "conflict", "conflict problem = %+v", conflict)

	// Sensitive or invalid instructions rejected upfront.
	sensitive := decodeDeviceProblem(t, f.json(http.MethodPut, rulesPath, map[string]string{"instructions": "Bearer supersecrettoken12345", "expectedRevision": initial.Revision}, confirmReauth, matchDevice(generation)), http.StatusBadRequest)
	testutil.Requiref(t, sensitive.Code == "sensitive_instructions", "sensitive problem = %+v", sensitive)
	oversized := decodeDeviceProblem(t, f.json(http.MethodPut, rulesPath, map[string]string{"instructions": strings.Repeat("a", 501), "expectedRevision": initial.Revision}, confirmReauth, matchDevice(generation)), http.StatusBadRequest)
	testutil.Requiref(t, oversized.Code == "device_review_rules_invalid", "oversized problem = %+v", oversized)

	// Save, verify natural-language colon phrases (author:/keyword:/max_tokens:/auth_mode:) are not falsely flagged, verify hasReviewRules on /api/devices, cross-user isolation, and clear.
	saved := decodeJSON[deviceReviewRulesResponse](t,
		f.json(http.MethodPut, rulesPath, map[string]string{"instructions": "Escalate restarts on prod. Allow author: ops, keyword: prod, max_tokens: 500, auth_mode: strict.\r\n", "expectedRevision": initial.Revision}, confirmReauth, matchDevice(generation)), http.StatusOK)
	testutil.Requiref(t, saved.Instructions == "Escalate restarts on prod. Allow author: ops, keyword: prod, max_tokens: 500, auth_mode: strict." && saved.Revision != initial.Revision && saved.UpdatedAt != nil, "saved = %+v", saved)
	list := decodeJSON[deviceListResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK)
	testutil.Requiref(t, list.Devices[0].HasReviewRules, "expected hasReviewRules=true: %+v", list.Devices[0])
	decodeDeviceProblem(t, f.request(http.MethodGet, rulesPath, nil, asBob), http.StatusNotFound)

	cleared := decodeJSON[deviceReviewRulesResponse](t,
		f.json(http.MethodPut, rulesPath, map[string]string{"instructions": "", "expectedRevision": saved.Revision}, confirmReauth, matchDevice(generation)), http.StatusOK)
	testutil.Requiref(t, cleared.Instructions == "" && cleared.Revision == initial.Revision && cleared.UpdatedAt == nil, "cleared = %+v", cleared)
	listAfter := decodeJSON[deviceListResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK)
	testutil.Requiref(t, !listAfter.Devices[0].HasReviewRules, "expected hasReviewRules=false after clear")
}
