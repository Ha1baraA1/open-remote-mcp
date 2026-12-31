package agentrelease

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

var (
	sampleTime  = time.Date(2026, time.December, 8, 10, 0, 0, 0, time.UTC)
	sampleAgent = Agent{Version: "v1.1.0", OS: "linux", Arch: "amd64", Variant: DefaultVariant, CanUpdate: true}
)

func sampleAsset(agent Agent) Asset {
	return Asset{
		OS: agent.OS, Arch: agent.Arch, Variant: agent.Variant,
		Path: AssetRelPath(agent.OS, agent.Arch, agent.Variant), SHA256: strings.Repeat("a", 64), Size: 100,
	}
}

func sampleInstaller() InstallerAsset {
	return InstallerAsset{
		OS: "windows", Arch: "arm64", Variant: DefaultVariant, Format: "zip",
		Path: "windows/arm64/agent.zip", SHA256: strings.Repeat("b", 64), Size: 200,
	}
}

func sampleManifest(version string, proto int, assets ...Asset) Manifest {
	if len(assets) == 0 {
		assets = []Asset{sampleAsset(sampleAgent)}
	}
	return Manifest{
		Schema: SchemaVersion, Version: version, Commit: strings.Repeat("f", 40),
		PublishedAt: sampleTime, TunnelProto: proto, Assets: assets,
	}
}

func sampleEntry(m Manifest, raw []byte) IndexEntry {
	digest := sha256.Sum256(raw)
	targets := make([]string, len(m.Assets))
	for i, asset := range m.Assets {
		targets[i] = asset.TargetKey()
	}
	return IndexEntry{
		Version: m.Version, PublishedAt: m.PublishedAt, TunnelProto: m.TunnelProto,
		ManifestPath: m.Version + "/release.json", ManifestSHA256: hex.EncodeToString(digest[:]),
		ManifestSize: int64(len(raw)), Targets: targets,
	}
}

func sampleIndex(entries ...IndexEntry) Index {
	return Index{Schema: SchemaVersion, GeneratedAt: sampleTime, Releases: append([]IndexEntry{}, entries...)}
}

func jsonBytes(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	testutil.NoError(t, err)
	return raw
}

func TestParseIndex(t *testing.T) {
	old := sampleManifest("v0.9.0", 1)
	newer := sampleManifest("v0.10.0", 1)
	olderEntry := sampleEntry(old, jsonBytes(t, old))
	newerEntry := sampleEntry(newer, jsonBytes(t, newer))
	idx := sampleIndex(olderEntry, newerEntry)
	body := jsonBytes(t, idx)
	parsed, err := ParseIndex(body)
	testutil.Requiref(t, err == nil && reflect.DeepEqual(parsed.Releases, []IndexEntry{newerEntry, olderEntry}), "parsed index = %+v, error = %v", parsed, err)

	for _, tc := range []struct {
		name string
		from string
		to   string
	}{
		{"unknown field", `"schema":1`, `"schema":1,"unexpected":true`},
		{"duplicate key", `"schema":1`, `"schema":1,"SCHEMA":1`},
		{"previous schema", `"schema":1`, `"schema":2`},
		{"generated time", `"generated_at":"2026-12-08T10:00:00Z"`, `"generated_at":"invalid"`},
		{"version", `"v0.9.0"`, `"v0.9.0-01"`},
		{"protocol", `"tunnel_proto":1`, `"tunnel_proto":0`},
		{"manifest path", `"v0.9.0/release.json"`, `"../v0.9.0/release.json"`},
		{"manifest hash", olderEntry.ManifestSHA256, strings.ToUpper(olderEntry.ManifestSHA256)},
		{"unknown target", `["linux/amd64/standard"]`, `["linux/ppc64/standard"]`},
		{"duplicate target", `["linux/amd64/standard"]`, `["linux/amd64/standard","linux/amd64/standard"]`},
		{"empty targets", `["linux/amd64/standard"]`, "[]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutil.Require(t, bytes.Contains(body, []byte(tc.from)), "test token missing from the fixture")
			if _, err := ParseIndex(bytes.Replace(body, []byte(tc.from), []byte(tc.to), 1)); err == nil {
				t.Fatal("accepted invalid index")
			}
		})
	}
	if _, err := ParseIndex(jsonBytes(t, sampleIndex(olderEntry, olderEntry))); err == nil {
		t.Error("accepted a duplicate version")
	}
	if _, err := ParseIndex(append(bytes.Clone(body), []byte("{}")...)); err == nil {
		t.Error("accepted trailing JSON")
	}
	if _, err := ParseIndex(append(bytes.Clone(body), bytes.Repeat([]byte(" "), MaxIndexBytes-len(body)+1)...)); err == nil {
		t.Error("accepted an oversized index")
	}
}

func TestParseManifest(t *testing.T) {
	const version = "v1.2.0"
	m := sampleManifest(version, 1)
	m.Installers = []InstallerAsset{sampleInstaller()}
	raw := jsonBytes(t, m)
	parsed, err := ParseManifest(raw, version)
	testutil.Requiref(t, err == nil && reflect.DeepEqual(parsed, m), "parsed manifest = %+v, error = %v", parsed, err)

	for _, tc := range []struct {
		name string
		from string
		to   string
	}{
		{"unknown asset field", `"size":100`, `"size":100,"future":1`},
		{"duplicate asset key", `"size":100`, `"size":100,"SIZE":100`},
		{"previous schema", `"schema":1`, `"schema":2`},
		{"legacy update protocol", `"schema":1`, `"update_protocol":1`},
		{"version", `"version":"v1.2.0"`, `"version":"v9.9.9"`},
		{"commit", m.Commit, strings.ToUpper(m.Commit)},
		{"variant", `"variant":"standard"`, `"variant":""`},
		{"size", `"size":100`, `"size":134217729`},
		{"dot segment", `"linux/amd64/agent"`, `"linux/amd64/../agent"`},
		{"absolute", `"linux/amd64/agent"`, `"/linux/amd64/agent"`},
		{"backslash", `"linux/amd64/agent"`, `"linux\\amd64\\agent"`},
		{"unknown format", `"format":"zip"`, `"format":"msi"`},
		{"installer path", `"windows/arm64/agent.zip"`, `"windows/arm64/agent.exe"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutil.Require(t, bytes.Contains(raw, []byte(tc.from)), "test token missing from the fixture")
			if _, err := ParseManifest(bytes.Replace(raw, []byte(tc.from), []byte(tc.to), 1), version); err == nil {
				t.Fatal("accepted invalid manifest")
			}
		})
	}
	for _, tail := range [][]byte{[]byte("{}"), bytes.Repeat([]byte(" "), MaxManifestBytes-len(raw)+1)} {
		if _, err := ParseManifest(append(bytes.Clone(raw), tail...), version); err == nil {
			t.Error("accepted an oversized manifest or trailing JSON")
		}
	}
	duplicated := m
	duplicated.Assets = []Asset{m.Assets[0], m.Assets[0]}
	if _, err := ParseManifest(jsonBytes(t, duplicated), version); err == nil {
		t.Error("accepted a duplicate asset")
	}
	duplicated = m
	duplicated.Installers = []InstallerAsset{m.Installers[0], m.Installers[0]}
	if _, err := ParseManifest(jsonBytes(t, duplicated), version); err == nil {
		t.Error("accepted a duplicate installer")
	}
}

func TestBuildTargetAndOfferValidation(t *testing.T) {
	agent := Agent{Version: "v1.0.0+build.1", OS: "windows", Arch: "arm64", Variant: "noimage", CanUpdate: true}
	offer := Offer{
		Version: "v2.0.0", OS: agent.OS, Arch: agent.Arch, Variant: agent.Variant, TunnelProto: 1,
		URL:    "https://registry.example/channel/v2.0.0/windows/arm64/agent-noimage.exe",
		SHA256: strings.Repeat("a", 64), Size: MaxAssetSize,
	}
	if !agent.Valid() || agent.TargetKey() != "windows/arm64/noimage" || !offer.Valid() || !offer.Matches(agent) {
		t.Fatalf("valid target rejected: agent = %+v, offer = %+v", agent, offer)
	}
	if got := AssetRelPath("android", "arm64", DefaultVariant); got != "android/arm64/agent" {
		t.Errorf("Android asset path = %q", got)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		darwinAgent := Agent{Version: "v1.2.0", OS: "darwin", Arch: arch, Variant: DefaultVariant, CanUpdate: true}
		wantRel := "darwin/" + arch + "/agent"
		if !darwinAgent.Valid() || AssetRelPath("darwin", arch, DefaultVariant) != wantRel {
			t.Errorf("darwin/%s target validation or path failed: valid=%v rel=%q", arch, darwinAgent.Valid(), AssetRelPath("darwin", arch, DefaultVariant))
		}
		if InstallerRelPath("darwin", arch, DefaultVariant, "zip") != "" {
			t.Errorf("darwin/%s unexpectedly produced a Windows zip installer path", arch)
		}
	}
	if got := InstallerRelPath("windows", "arm64", "noimage", "zip"); got != "windows/arm64/agent-noimage.zip" {
		t.Errorf("Windows installer path = %q", got)
	}
	agent.Variant = DefaultVariant
	if offer.Matches(agent) {
		t.Error("matched another variant")
	}
	agent.Variant = ""
	if agent.Valid() {
		t.Error("accepted a missing variant")
	}
	offer.TunnelProto = 0
	if offer.Valid() {
		t.Error("accepted a missing tunnel protocol")
	}
}
