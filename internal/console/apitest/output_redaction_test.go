package apitest

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestAdminOutputRedaction(t *testing.T) {
	f := newFixture(t)
	const path = "/api/admin/settings"
	const preview = path + "/preview-redaction"
	type settings struct {
		Redaction config.OutputRedactionConfig `json:"outputRedaction"`
		Revision  string                       `json:"outputRedactionRevision"`
	}
	getFull := func() settings {
		return decodeJSON[settings](t, f.request(http.MethodGet, path, nil, acceptJSON), http.StatusOK)
	}
	get := func() config.OutputRedactionConfig {
		return getFull().Redaction
	}
	cfg := get()
	if cfg.Enabled || !cfg.Phones || !cfg.PublicIPs || cfg.PrivateIPs || cfg.Exceptions == nil || cfg.Rules == nil {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	cfg.Rules = []config.OutputRule{{Pattern: `project-[0-9]+`, Exceptions: []string{"project-0"}}}
	input := map[string]any{"outputRedaction": cfg, "sample": "TOKEN=private-sample project-0 project-123 127.0.0.2 8.8.8.8"}
	requireStatus(t, f.json(http.MethodPost, preview, input, asBob), http.StatusForbidden)
	out := decodeJSON[map[string]string](t, f.json(http.MethodPost, preview, input), http.StatusOK)
	if out["preview"] != "TOKEN=[redacted] project-0 [redacted] 127.0.0.2 [redacted]" || f.db.OutputRedactor() != nil || len(get().Rules) != 0 {
		t.Fatalf("preview changed settings or leaked sample: %#v", out)
	}
	cfg.Enabled = true
	initialRev := getFull().Revision
	patch := map[string]any{"outputRedaction": cfg, "expectedRevision": initialRev}
	requireStatus(t, f.json(http.MethodPatch, path, patch, asBob, confirmReauth), http.StatusForbidden)
	requireStatus(t, f.json(http.MethodPatch, path, patch), http.StatusForbidden)
	requireStatus(t, f.json(http.MethodPatch, path, patch, confirmReauth), http.StatusOK)
	requireStatus(t, f.json(http.MethodPatch, path, patch, confirmReauth), http.StatusConflict)
	if !reflect.DeepEqual(get(), cfg) || f.db.OutputRedactor().Scrub("project-123") != "[redacted]" {
		t.Fatal("saved policy did not become active")
	}
	bad := cfg
	bad.Rules = []config.OutputRule{{Pattern: "invalid-pattern(", Exceptions: []string{}}}
	currentRev := getFull().Revision
	unknownField := struct {
		config.OutputRedactionConfig
		Keys []string `json:"extraKeys"`
	}{cfg, []string{}}
	for _, body := range []any{
		map[string]any{"outputRedaction": bad, "expectedRevision": currentRev},
		map[string]any{"outputRedaction": unknownField, "expectedRevision": currentRev},
		map[string]any{"outputRedaction": cfg},
		map[string]any{"outputRedaction": map[string]bool{"enabled": false}, "expectedRevision": currentRev},
		map[string]any{"outputRedaction": cfg, "expectedRevision": currentRev, "agentReleaseUrl": ""},
	} {
		w := f.json(http.MethodPatch, path, body, confirmReauth)
		requireStatus(t, w, http.StatusBadRequest)
		if strings.Contains(w.Body.String(), "invalid-pattern") || !reflect.DeepEqual(get(), cfg) {
			t.Fatal("invalid update exposed or changed rules")
		}
	}
	log := f.logs.String()
	if !strings.Contains(log, "console.settings.output_redaction") || strings.Contains(log, "private-sample") || strings.Contains(log, "project-") || strings.Contains(log, "invalid-pattern") {
		t.Fatalf("unexpected redaction audit: %s", log)
	}
}

func TestDeviceOutputRedaction(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	_, err := f.db.CreateDeviceOwned(ctx, "bob-pc", "", f.bobID)
	if err != nil {
		t.Fatal(err)
	}
	d, err := f.db.Device(ctx, "bob-pc")
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/devices/bob-pc/output-redaction"
	const preview = path + "/preview"
	type response struct {
		Settings config.OutputRedactionConfig `json:"outputRedaction"`
		Baseline struct {
			Enabled, Phones, PublicIPs bool
			RuleCount                  int
		} `json:"baseline"`
		Revision string `json:"revision"`
	}
	get := func() response {
		w := f.request(http.MethodGet, path, nil, acceptJSON, asBob)
		if strings.Contains(w.Body.String(), "admin-") {
			t.Fatalf("baseline details leaked: %s", w.Body)
		}
		return decodeJSON[response](t, w, http.StatusOK)
	}
	defaults := get()
	if defaults.Baseline.Enabled || defaults.Settings.Enabled || defaults.Settings.Phones || defaults.Settings.PublicIPs || defaults.Settings.Rules == nil {
		t.Fatalf("unexpected overlay defaults: %+v", defaults)
	}
	global := f.db.OutputRedactionSettings()
	global.Enabled = true
	global.Rules = []config.OutputRule{{Name: "admin-name", Pattern: `admin-\d+`, Exceptions: []string{"admin-1"}}}
	_, globalRev := f.db.GlobalOutputRedactionSnapshot()
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", map[string]any{"outputRedaction": global, "expectedRevision": globalRev}, confirmReauth), http.StatusOK)
	bobSnap := get()
	b := bobSnap.Baseline
	if !b.Enabled || !b.Phones || !b.PublicIPs || b.RuleCount != 1 {
		t.Fatalf("missing inherited summary: %+v", b)
	}
	cfg := defaults.Settings
	cfg.Enabled = true
	cfg.Exceptions = []string{"8.8.8.8"}
	cfg.Rules = []config.OutputRule{{Name: "bob-internal", Pattern: `bob-\d+`, Exceptions: []string{"bob-0"}}}
	body := map[string]any{"outputRedaction": cfg, "expectedRevision": bobSnap.Revision}
	sample := map[string]any{"outputRedaction": cfg, "sample": "admin-2 bob-7 bob-0 8.8.8.8"}
	requireStatus(t, f.request(http.MethodGet, path, nil, acceptJSON), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPost, preview, sample), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPut, path, body, confirmReauth, matchDevice(d.Generation)), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPut, path, body, asBob, matchDevice(d.Generation)), http.StatusForbidden)
	requireStatus(t, f.json(http.MethodPut, path, body, asBob, confirmReauth), http.StatusPreconditionFailed)
	requireStatus(t, f.json(http.MethodPut, path, body, asBob, confirmReauth, matchDevice("stale")), http.StatusPreconditionFailed)
	out := decodeJSON[map[string]string](t, f.json(http.MethodPost, preview, sample, asBob), http.StatusOK)
	if out["baselinePreview"] != "[redacted] bob-7 bob-0 [redacted]" || out["preview"] != "[redacted] [redacted] bob-0 [redacted]" || out["revision"] != bobSnap.Revision || get().Settings.Enabled {
		t.Fatalf("wrong preview or draft persisted: %+v", out)
	}
	put := func(body any) int {
		return f.json(http.MethodPut, path, body, asBob, confirmReauth, matchDevice(d.Generation)).Code
	}
	if put(body) != http.StatusOK || !reflect.DeepEqual(get().Settings, cfg) || f.db.DeviceOutputRedactor(f.bobID, d.ID).Scrub(sample["sample"].(string)) != out["preview"] {
		t.Fatal("device save differs from preview")
	}
	if put(body) != http.StatusConflict {
		t.Fatal("stale expectedRevision should fail with 409 conflict")
	}
	savedRev := get().Revision
	bad := cfg
	bad.Rules = []config.OutputRule{{Pattern: "(", Exceptions: []string{}}}
	for _, invalid := range []any{
		map[string]any{"outputRedaction": bad, "expectedRevision": savedRev},
		map[string]any{"outputRedaction": cfg},
		map[string]any{"outputRedaction": cfg, "expectedRevision": savedRev, "baseline": global},
		map[string]any{"outputRedaction": map[string]bool{"enabled": false}, "expectedRevision": savedRev},
	} {
		if put(invalid) != http.StatusBadRequest || !reflect.DeepEqual(get().Settings, cfg) {
			t.Fatal("invalid update accepted or changed device settings")
		}
	}
	inventory := f.request(http.MethodGet, "/api/devices", nil, acceptJSON, asBob).Body.String()
	if !strings.Contains(inventory, `"redactionMode":"combined"`) || strings.Contains(inventory, "bob-internal") {
		t.Fatalf("device inventory: %s", inventory)
	}
	cfg.Enabled = false
	if put(map[string]any{"outputRedaction": cfg, "expectedRevision": savedRev}) != http.StatusOK || f.db.DeviceOutputRedactor(f.bobID, d.ID).Scrub(sample["sample"].(string)) != out["baselinePreview"] {
		t.Fatal("disable should only remove device layer")
	}
	log := f.logs.String()
	if !strings.Contains(log, "console.device.output_redaction") || strings.Contains(log, "bob-internal") || strings.Contains(log, "bob-7") || strings.Contains(log, "admin-name") {
		t.Fatalf("unexpected audit: %s", log)
	}
}

func TestOutputRedactionReturnsRuleIndexedFieldProblems(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	_, err := f.db.CreateDeviceOwned(ctx, "bob-pc", "", f.bobID)
	testutil.NoError(t, err)
	d, err := f.db.Device(ctx, "bob-pc")
	testutil.NoError(t, err)

	cfg := f.db.OutputRedactionSettings()
	cfg.Enabled = true
	cfg.Rules = []config.OutputRule{
		{Name: "valid-rule", Pattern: `proj-[0-9]+`, Exceptions: []string{}},
		{Name: "broken-rule", Pattern: `unclosed-secret-(`, Exceptions: []string{}},
		{Name: "empty-rule", Pattern: `   `, Exceptions: []string{}},
	}

	previewW := f.json(http.MethodPost, "/api/devices/bob-pc/output-redaction/preview", map[string]any{
		"outputRedaction": cfg,
		"sample":          "proj-123",
	}, asBob)
	if strings.Contains(previewW.Body.String(), "unclosed-secret") {
		t.Fatalf("preview error leaked pattern literal: %s", previewW.Body.String())
	}
	previewProb := decodeJSON[console.Problem](t, previewW, http.StatusBadRequest)
	if previewProb.Code != "output_redaction_invalid" || len(previewProb.Errors) != 2 ||
		previewProb.Errors[0].Field != "rules[1].pattern" || previewProb.Errors[0].Code != config.CodeInvalid ||
		previewProb.Errors[1].Field != "rules[2].pattern" || previewProb.Errors[1].Code != config.CodeRequired {
		t.Fatalf("unexpected preview field problems: %+v", previewProb)
	}

	bobView, err := f.db.DeviceOutputRedactionSnapshot(ctx, "bob-pc", f.bobID)
	testutil.NoError(t, err)
	saveW := f.json(http.MethodPut, "/api/devices/bob-pc/output-redaction", map[string]any{
		"outputRedaction":  cfg,
		"expectedRevision": bobView.Revision,
	}, asBob, confirmReauth, matchDevice(d.Generation))
	saveProb := decodeJSON[console.Problem](t, saveW, http.StatusBadRequest)
	if saveProb.Code != "output_redaction_invalid" || len(saveProb.Errors) != 2 ||
		saveProb.Errors[0].Field != "rules[1].pattern" || saveProb.Errors[1].Field != "rules[2].pattern" {
		t.Fatalf("unexpected save field problems: %+v", saveProb)
	}
}
