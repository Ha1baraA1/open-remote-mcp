package apitest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestOfflineDeviceVersionAndTarget(t *testing.T) {
	const version = "v1.2.4-rc.1"
	publishedAt := time.Date(2026, time.December, 8, 9, 10, 11, 0, time.UTC)
	asset := agentrelease.Asset{
		OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant,
		Path: agentrelease.AssetRelPath("linux", "amd64", agentrelease.DefaultVariant),
		Size: 4096, SHA256: strings.Repeat("a", 64),
	}
	manifest, err := json.Marshal(agentrelease.Manifest{
		Schema: agentrelease.SchemaVersion, Version: version, PublishedAt: publishedAt,
		Commit: strings.Repeat("f", 40), TunnelProto: proto.Version, Assets: []agentrelease.Asset{asset},
	})
	testutil.NoError(t, err)
	hash := sha256.Sum256(manifest)
	sourceServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			_ = json.NewEncoder(w).Encode(agentrelease.Index{
				Schema: agentrelease.SchemaVersion, GeneratedAt: publishedAt,
				Releases: []agentrelease.IndexEntry{{
					Version: version, PublishedAt: publishedAt, Prerelease: true,
					TunnelProto: proto.Version, Targets: []string{asset.TargetKey()},
					ManifestPath: version + "/release.json", ManifestSize: int64(len(manifest)),
					ManifestSHA256: hex.EncodeToString(hash[:]),
				}},
			})
		case "/" + version + "/release.json":
			_, _ = w.Write(manifest)
		default:
			t.Errorf("unexpected release request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(sourceServer.Close)
	source, err := agentrelease.NewSource(sourceServer.URL, agentrelease.SourceOptions{
		ExpectedTunnelProto: proto.Version, Transport: sourceServer.Client().Transport,
	})
	testutil.NoError(t, err)
	f := newFixture(t, func(cfg *console.Config) { cfg.AgentReleases = source })
	f.create(t, "pc", "Available Agent")
	f.create(t, "nas", "Other compatible Agent")
	agent := testDeviceRegistration("pc", "/workspace", "/bin/sh")
	matchPC := recordDeviceReport(t, f, agent).Generation
	matchNAS := recordDeviceReport(t, f, testDeviceRegistration("nas", "/workspace", "/bin/sh")).Generation
	requireStatus(t, f.json(http.MethodPut, "/api/devices/pc/enabled", map[string]bool{"enabled": false}, matchDevice(matchPC)), http.StatusOK)

	type versionSummary struct {
		Version     string    `json:"version"`
		PublishedAt time.Time `json:"publishedAt"`
		Prerelease  bool      `json:"prerelease"`
		SelectionID string    `json:"selectionId"`
	}
	var selectionID string
	for _, request := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/api/devices/pc/releases", nil},
		{http.MethodPost, "/api/updates/compatible-versions", map[string][]string{"deviceIds": {"pc", "nas"}}},
	} {
		response := f.json(request.method, request.path, request.body)
		data := decodeJSON[struct{ Versions []versionSummary }](t, response, http.StatusOK)
		if len(data.Versions) != 1 || data.Versions[0].Version != version || data.Versions[0].PublishedAt != publishedAt ||
			!data.Versions[0].Prerelease || data.Versions[0].SelectionID == "" ||
			!strings.Contains(response.Body.String(), `"publishedAt"`) || strings.Contains(response.Body.String(), `"published_at"`) {
			t.Fatalf("versions returned incomplete metadata: %s", response.Body.String())
		}
		selectionID = data.Versions[0].SelectionID
	}

	path := "/api/devices/pc/update-target"
	in := map[string]any{"version": version, "selectionId": selectionID}
	if p := decodeDeviceProblem(t, f.json(http.MethodPut, path, in), http.StatusForbidden); p.Code != "reauth_required" {
		t.Fatalf("update did not require reauthentication: %+v", p)
	}
	requireStatus(t, f.json(http.MethodPut, path, in, matchDevice(matchPC), confirmReauth), http.StatusOK)
	assertTarget := func(id, want string) store.Device {
		t.Helper()
		row, err := f.db.Device(t.Context(), id)
		testutil.NoError(t, err)
		var got string
		if row.AgentUpdate != nil {
			got = row.AgentUpdate.Version
		}
		testutil.Requiref(t, got == want, "target version for %q = %q, want %q", id, got, want)
		return row
	}
	pc := assertTarget("pc", version)
	if pc.AgentUpdate.ManifestSHA256 != hex.EncodeToString(hash[:]) {
		t.Fatalf("saved target lost the reviewed manifest identity: %+v", pc.AgentUpdate)
	}
	batch := map[string]any{"deviceIds": []string{"pc", "nas"}, "version": version, "selectionId": selectionID}
	batch["generations"] = map[string]string{"pc": "stale", "nas": matchNAS}
	requireStatus(t, f.json(http.MethodPut, "/api/updates/targets", batch, confirmReauth), http.StatusPreconditionFailed)
	assertTarget("nas", "")
	batch["generations"] = map[string]string{"pc": matchPC, "nas": matchNAS}
	requireStatus(t, f.json(http.MethodPut, "/api/updates/targets", batch, confirmReauth), http.StatusOK)
	assertTarget("nas", version)

	for _, invalid := range []any{
		struct{}{}, map[string]string{"version": ""}, map[string]string{"version": "../v1.3.0"}, map[string]int{"version": 1},
		map[string]string{"version": version, "selectionId": "invalid"},
		map[string]any{"version": nil, "selectionId": selectionID},
		map[string]any{"version": nil, "selectionId": nil},
	} {
		p := decodeDeviceProblem(t, f.json(http.MethodPut, path, invalid, confirmReauth), http.StatusBadRequest)
		testutil.Requiref(t, p.Code == "invalid_request", "invalid update target returned %+v", p)
	}
	decodeDeviceProblem(t, f.json(http.MethodPut, path, map[string]any{"version": nil}, confirmReauth, func(r *http.Request) {
		r.Header.Set("Origin", "https://untrusted.example.test")
	}), http.StatusForbidden)
	assertTarget("pc", version)

	response := f.request(http.MethodGet, "/api/devices", nil)
	list := decodeJSON[struct {
		UpdatesConfigured bool
		ReleaseSourceURL  string `json:"releaseSourceUrl"`
		Devices           []struct {
			ID, Platform, TargetVersion string
			Online                      bool
			Agent                       *struct{ Version, Variant string }
			UpdateStatus                *struct{ TargetVersion, Phase string }
		}
	}](t, response, http.StatusOK)
	if !list.UpdatesConfigured || list.ReleaseSourceURL != source.URL() || strings.Contains(response.Body.String(), pc.AgentUpdate.URL) {
		t.Fatalf("unexpected release configuration or exposed download URL: %s", response.Body)
	}
	found := false
	for _, row := range list.Devices {
		if row.ID != "pc" {
			continue
		}
		found = true
		if row.Online || row.Platform != "linux" || row.TargetVersion != version || row.Agent == nil || row.Agent.Version != agent.Agent.Version ||
			row.Agent.Variant != agent.Agent.Variant || row.UpdateStatus == nil || row.UpdateStatus.TargetVersion != version || row.UpdateStatus.Phase != "idle" {
			t.Fatalf("offline version or target lost: %+v", row)
		}
	}
	testutil.Require(t, found, "disabled device was omitted from inventory")
	cleared := decodeJSON[console.ActionResult](t, f.json(http.MethodPut, path, map[string]any{"version": nil}, matchDevice(matchPC), confirmReauth), http.StatusOK)
	if !cleared.OK || cleared.NoticeCode != "device_update_cleared" || !reflect.DeepEqual(assertTarget("pc", "").Agent, &agent.Agent) {
		t.Fatalf("clear changed more than the approved target: %+v", cleared)
	}
}

func TestAgentReleaseSourceSettings(t *testing.T) {
	const defaultSource = "https://registry.example.test/repos/raw/releases/agent"
	const overrideSource = "https://registry.example.test/repos/raw/canary/agent"
	source, err := agentrelease.NewSource(defaultSource, agentrelease.SourceOptions{ExpectedTunnelProto: proto.Version})
	testutil.NoError(t, err)
	f := newFixture(t, func(cfg *console.Config) { cfg.AgentReleases = source })
	assertSource := func(want string) {
		t.Helper()
		w := f.request(http.MethodGet, "/api/devices", nil)
		data := decodeJSON[struct {
			UpdatesConfigured bool
			ReleaseSourceURL  string `json:"releaseSourceUrl"`
		}](t, w, http.StatusOK)
		if !data.UpdatesConfigured || data.ReleaseSourceURL != want || !strings.Contains(w.Body.String(), `"releaseSourceUrl"`) {
			t.Fatalf("expected configured source %s, got %s", want, w.Body)
		}
	}
	assertSource(defaultSource)
	path := "/api/admin/settings"
	body := func(source string) map[string]string { return map[string]string{"agentReleaseUrl": source} }
	for _, value := range []string{"http://registry.example.test/path", overrideSource + "?token=hidden"} {
		decodeDeviceProblem(t, f.json(http.MethodPatch, path, body(value), confirmReauth), http.StatusBadRequest)
	}
	assertSource(defaultSource)
	requireStatus(t, f.json(http.MethodPatch, path, body(overrideSource), confirmReauth), http.StatusOK)
	assertSource(overrideSource)
	const customOriginSource = "https://other.example.test/releases"
	requireStatus(t, f.json(http.MethodPatch, path, body(customOriginSource), confirmReauth), http.StatusOK)
	assertSource(customOriginSource)
	requireStatus(t, f.json(http.MethodPatch, path, body(""), confirmReauth), http.StatusOK)
	assertSource(defaultSource)
}

func TestUpdateTargetsBindReviewedSourceAndManifest(t *testing.T) {
	const version = "v1.2.4"
	publishedAt := time.Date(2026, time.December, 8, 9, 10, 11, 0, time.UTC)
	type publication struct {
		index    []byte
		manifest []byte
	}
	release := func(assetDigest string) publication {
		t.Helper()
		asset := agentrelease.Asset{
			OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant,
			Path: agentrelease.AssetRelPath("linux", "amd64", agentrelease.DefaultVariant),
			Size: 4096, SHA256: assetDigest,
		}
		manifest, err := json.Marshal(agentrelease.Manifest{
			Schema: agentrelease.SchemaVersion, Version: version, PublishedAt: publishedAt,
			Commit: strings.Repeat("f", 40), TunnelProto: proto.Version, Assets: []agentrelease.Asset{asset},
		})
		testutil.NoError(t, err)
		hash := sha256.Sum256(manifest)
		index, err := json.Marshal(agentrelease.Index{
			Schema: agentrelease.SchemaVersion, GeneratedAt: publishedAt,
			Releases: []agentrelease.IndexEntry{{
				Version: version, PublishedAt: publishedAt, TunnelProto: proto.Version, Targets: []string{asset.TargetKey()},
				ManifestPath: version + "/release.json", ManifestSize: int64(len(manifest)), ManifestSHA256: hex.EncodeToString(hash[:]),
			}},
		})
		testutil.NoError(t, err)
		return publication{index, manifest}
	}
	old := release(strings.Repeat("a", 64))
	new := release(strings.Repeat("b", 64))
	var replaceManifest atomic.Bool
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		root, relative, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		data := old
		if root == "canary" && replaceManifest.Load() {
			data = new
		}
		if root != "stable" && root != "canary" {
			t.Errorf("unexpected publication root %q", root)
			http.NotFound(w, r)
			return
		}
		switch relative {
		case "index.json":
			_, _ = w.Write(data.index)
		case version + "/release.json":
			_, _ = w.Write(data.manifest)
		default:
			t.Errorf("unexpected release request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(registry.Close)
	source, err := agentrelease.NewSource(registry.URL+"/stable", agentrelease.SourceOptions{
		ExpectedTunnelProto: proto.Version, Transport: registry.Client().Transport,
	})
	testutil.NoError(t, err)
	f := newFixture(t, func(cfg *console.Config) { cfg.AgentReleases = source })
	ids := []string{"pc", "nas"}
	generations := make(map[string]string)
	for _, id := range ids {
		f.create(t, id, id)
		generations[id] = recordDeviceReport(t, f, testDeviceRegistration(id, "/workspace", "/bin/sh")).Generation
	}
	const single = "/api/devices/pc/update-target"
	const batch = "/api/updates/targets"
	review := func(method, path string, body any) string {
		t.Helper()
		result := decodeJSON[struct {
			Versions []struct{ Version, SelectionID string }
		}](t, f.json(method, path, body), http.StatusOK)
		if len(result.Versions) != 1 || result.Versions[0].Version != version || result.Versions[0].SelectionID == "" {
			t.Fatalf("catalog did not identify the reviewed build: %+v", result.Versions)
		}
		return result.Versions[0].SelectionID
	}
	reviewSingle := func() string { return review(http.MethodGet, "/api/devices/pc/releases", nil) }
	reviewBatch := func() string {
		return review(http.MethodPost, "/api/updates/compatible-versions", map[string][]string{"deviceIds": ids})
	}
	assertTarget := func(id, wantDigest string) {
		t.Helper()
		row, err := f.db.Device(t.Context(), id)
		testutil.NoError(t, err)
		if wantDigest == "" && row.AgentUpdate == nil {
			return
		}
		if row.AgentUpdate == nil || row.AgentUpdate.SHA256 != wantDigest || !strings.HasPrefix(row.AgentUpdate.URL, registry.URL+"/canary/") {
			t.Fatalf("%s target = %+v, want canary build %q", id, row.AgentUpdate, wantDigest)
		}
	}
	put := func(path, selection string) *httptest.ResponseRecorder {
		t.Helper()
		body := map[string]any{"version": version}
		if selection != "" {
			body["selectionId"] = selection
		}
		if path == batch {
			body["deviceIds"] = ids
			body["generations"] = generations
			return f.json(http.MethodPut, path, body, confirmReauth)
		}
		return f.json(http.MethodPut, path, body, matchDevice(generations["pc"]), confirmReauth)
	}
	stale := func(path, selection string) {
		t.Helper()
		if p := decodeDeviceProblem(t, put(path, selection), http.StatusConflict); p.Code != "agent_release_selection_changed" {
			t.Fatalf("stale release returned %q", p.Code)
		}
	}

	// A version label alone must not schedule a build from a newly selected source.
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", map[string]string{"agentReleaseUrl": registry.URL + "/canary"}, confirmReauth), http.StatusOK)
	for _, path := range []string{single, batch} {
		requireStatus(t, put(path, ""), http.StatusBadRequest)
	}
	assertTarget("pc", "")
	assertTarget("nas", "")
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", map[string]string{"agentReleaseUrl": ""}, confirmReauth), http.StatusOK)
	stable := reviewSingle()
	testutil.Require(t, stable == reviewBatch(), "single and batch catalogs returned different identities for the same release")
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", map[string]string{"agentReleaseUrl": registry.URL + "/canary"}, confirmReauth), http.StatusOK)
	stale(single, stable)
	stale(batch, stable)
	assertTarget("pc", "")
	assertTarget("nas", "")

	canary := reviewBatch()
	testutil.Require(t, canary != stable && canary == reviewSingle(), "switching source did not invalidate the previous selection")
	requireStatus(t, put(single, canary), http.StatusOK)
	requireStatus(t, put(batch, canary), http.StatusOK)
	replaceManifest.Store(true)
	stale(single, canary)
	stale(batch, canary)
	assertTarget("pc", strings.Repeat("a", 64))
	assertTarget("nas", strings.Repeat("a", 64))

	reviewed := reviewSingle()
	testutil.Require(t, reviewed != canary && reviewed == reviewBatch(), "replacement manifest did not yield a new selection")
	requireStatus(t, put(batch, reviewed), http.StatusOK)
	assertTarget("pc", strings.Repeat("b", 64))
	assertTarget("nas", strings.Repeat("b", 64))
}

func TestBatchAgentVersionsRequireEligibleDevices(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Updating Agent")
	f.create(t, "legacy", "Agent without update support")
	recordDeviceReport(t, f, testDeviceRegistration("pc", "/workspace", "/bin/sh"))
	for _, request := range []struct{ method, path string }{
		{http.MethodPost, "/api/updates/compatible-versions"},
		{http.MethodPut, "/api/updates/targets"},
	} {
		for _, test := range []struct {
			selection []string
			status    int
			code      string
		}{
			{[]string{}, http.StatusBadRequest, "agent_batch_invalid_devices"},
			{[]string{"pc", "pc"}, http.StatusBadRequest, "agent_batch_invalid_devices"},
			{[]string{"pc", "legacy"}, http.StatusConflict, "agent_batch_devices_changed"},
			{[]string{"pc", "removed"}, http.StatusNotFound, "not_found"},
			{[]string{"pc"}, http.StatusServiceUnavailable, "agent_updates_unconfigured"},
		} {
			in := map[string]any{"deviceIds": test.selection}
			if request.method == http.MethodPut {
				in["version"] = "v1.2.4"
				in["selectionId"] = strings.Repeat("a", 64)
			}
			w := f.json(request.method, request.path, in, confirmReauth)
			if p := decodeDeviceProblem(t, w, test.status); p.Code != test.code {
				t.Errorf("selection %q: code = %q, want %q", test.selection, p.Code, test.code)
			}
		}
	}
}

func TestBatchClearDeviceUpdateTargets(t *testing.T) {
	const version = "v1.4.0"
	publishedAt := time.Date(2026, time.December, 8, 9, 10, 11, 0, time.UTC)
	asset := agentrelease.Asset{
		OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant,
		Path: agentrelease.AssetRelPath("linux", "amd64", agentrelease.DefaultVariant),
		Size: 4096, SHA256: strings.Repeat("a", 64),
	}
	manifest, err := json.Marshal(agentrelease.Manifest{
		Schema: agentrelease.SchemaVersion, Version: version, PublishedAt: publishedAt,
		Commit: strings.Repeat("f", 40), TunnelProto: proto.Version, Assets: []agentrelease.Asset{asset},
	})
	testutil.NoError(t, err)
	hash := sha256.Sum256(manifest)
	sourceServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			_ = json.NewEncoder(w).Encode(agentrelease.Index{
				Schema: agentrelease.SchemaVersion, GeneratedAt: publishedAt,
				Releases: []agentrelease.IndexEntry{{
					Version: version, PublishedAt: publishedAt,
					TunnelProto: proto.Version, Targets: []string{asset.TargetKey()},
					ManifestPath: version + "/release.json", ManifestSize: int64(len(manifest)),
					ManifestSHA256: hex.EncodeToString(hash[:]),
				}},
			})
		case "/" + version + "/release.json":
			_, _ = w.Write(manifest)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(sourceServer.Close)
	source, err := agentrelease.NewSource(sourceServer.URL, agentrelease.SourceOptions{
		ExpectedTunnelProto: proto.Version, Transport: sourceServer.Client().Transport,
	})
	testutil.NoError(t, err)

	f := newFixture(t, func(cfg *console.Config) { cfg.AgentReleases = source })
	ids := []string{"pc", "nas"}
	generations := make(map[string]string)
	for _, id := range ids {
		f.create(t, id, id)
		generations[id] = recordDeviceReport(t, f, testDeviceRegistration(id, "/workspace", "/bin/sh")).Generation
	}

	catalog := decodeJSON[struct {
		Versions []struct{ SelectionID string }
	}](t, f.json(http.MethodPost, "/api/updates/compatible-versions", map[string]any{"deviceIds": ids}), http.StatusOK)
	testutil.Require(t, len(catalog.Versions) == 1, "expected 1 compatible version")

	saved := decodeJSON[console.ActionResult](t, f.json(http.MethodPut, "/api/updates/targets", map[string]any{
		"deviceIds":   ids,
		"generations": generations,
		"version":     version,
		"selectionId": catalog.Versions[0].SelectionID,
	}, confirmReauth), http.StatusOK)
	testutil.Requiref(t, saved.NoticeCode == "agent_targets_saved", "unexpected save notice: %+v", saved)

	// A same-sized selection after reauthentication must not reuse the old device set.
	f.create(t, "spare", "Spare")
	recordDeviceReport(t, f, testDeviceRegistration("spare", "/workspace", "/bin/sh"))
	swapped := f.json(http.MethodPut, "/api/updates/targets", map[string]any{
		"deviceIds": []string{"pc", "spare"}, "generations": generations, "version": nil,
	}, confirmReauth)
	assertConsoleProblem(t, swapped, http.StatusPreconditionFailed, "device_changed")
	for _, id := range ids {
		row, err := f.db.Device(t.Context(), id)
		testutil.NoError(t, err)
		testutil.Requiref(t, row.AgentUpdate != nil && row.AgentUpdate.Version == version, "selection change cleared %s", id)
	}

	// Null version with selectionId present must be rejected.
	requireStatus(t, f.json(http.MethodPut, "/api/updates/targets", map[string]any{
		"deviceIds":   ids,
		"generations": generations,
		"version":     nil,
		"selectionId": catalog.Versions[0].SelectionID,
	}, confirmReauth), http.StatusBadRequest)

	cleared := decodeJSON[console.ActionResult](t, f.json(http.MethodPut, "/api/updates/targets", map[string]any{
		"deviceIds":   ids,
		"generations": generations,
		"version":     nil,
	}, confirmReauth), http.StatusOK)
	testutil.Requiref(t, cleared.NoticeCode == "agent_targets_cleared", "unexpected clear notice: %+v", cleared)
	for _, id := range ids {
		row, err := f.db.Device(t.Context(), id)
		testutil.NoError(t, err)
		testutil.Requiref(t, row.AgentUpdate == nil, "device %s target not cleared: %+v", id, row.AgentUpdate)
	}
}
