package agentrelease

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func tlsSource(t *testing.T, h http.HandlerFunc, verifier *Verifier) *Source {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	source, err := NewSource(srv.URL+"/stable", SourceOptions{
		ExpectedTunnelProto: 1, Verifier: verifier, Transport: srv.Client().Transport,
	})
	testutil.NoError(t, err)
	return source
}

func TestSourceURLSelection(t *testing.T) {
	source, err := NewSource("https://registry.example:443/deploy/stable/", SourceOptions{ExpectedTunnelProto: 1})
	testutil.NoError(t, err)
	if got := source.URL(); got != "https://registry.example/deploy/stable" {
		t.Fatalf("source URL = %q", got)
	}
	canary, err := source.WithURL("https://REGISTRY.EXAMPLE/deploy/canary/")
	if err != nil || canary.URL() != "https://registry.example/deploy/canary" {
		t.Fatalf("canary URL = %q, error = %v", canary.URL(), err)
	}
	mirror, err := source.WithURL("https://elsewhere.example:8443/deploy/canary/")
	if err != nil || mirror.URL() != "https://elsewhere.example:8443/deploy/canary" {
		t.Fatalf("mirror URL = %q, error = %v", mirror.URL(), err)
	}
	if got := ResolveSourceURL(""); got != DefaultSourceURL {
		t.Fatalf("default source URL = %q, want %q", got, DefaultSourceURL)
	}
	if got := ResolveSourceURL(DisabledSourceURL); got != "" {
		t.Fatalf("disabled source URL = %q, want empty", got)
	}
	for _, raw := range []string{
		"http://registry.example/deploy/canary", "https://user@registry.example/deploy/canary",
		"https://registry.example/deploy/canary?", "https://registry.example/deploy/canary#",
		"https://registry.example/deploy/stable/../canary", "https://registry.example/deploy/stable%2Fcanary",
		"https://registry.example/deploy/%2e%2e/canary", "https://registry.example/deploy/%252e%252e/canary",
		"https://registry.example:/deploy/stable", "https://registry.example:65536/deploy/stable",
		"https://registry.example//",
	} {
		if _, err := source.WithURL(raw); err == nil {
			t.Errorf("accepted invalid source URL %q", raw)
		}
	}
}

func TestAllowedOrigins(t *testing.T) {
	allowed, err := ParseAllowedOrigins([]string{"https://REGISTRY.EXAMPLE:443/", "https://[::1]:8443"})
	testutil.NoError(t, err)
	for _, url := range []string{"https://registry.example/stable/v1.2.0/linux/amd64/agent", "https://[0:0:0:0:0:0:0:1]:8443/agent"} {
		if !allowed.AllowsURL(url) {
			t.Errorf("rejected allowed origin %q", url)
		}
	}
	for _, url := range []string{
		"https://elsewhere.example/agent", "https://registry.example:8443/agent", "https://registry.example@elsewhere.example/agent",
		"http://registry.example/agent", "https://[::1]/agent", "https://registry.example/agent?redirect=elsewhere",
	} {
		if allowed.AllowsURL(url) {
			t.Errorf("accepted denied origin %q", url)
		}
	}
	for _, raw := range []string{"", "https://registry.example/download", "https://registry.example?origin=other", "https://registry.example:0"} {
		if _, err := ParseAllowedOrigins([]string{raw}); err == nil {
			t.Errorf("accepted invalid allowed origin %q", raw)
		}
	}
}

func TestListVersionsUsesOneIndexForAllTargets(t *testing.T) {
	linux := sampleAsset(sampleAgent)
	windowsAgent := Agent{Version: sampleAgent.Version, OS: "windows", Arch: "arm64", Variant: "noimage", CanUpdate: true}
	windows := sampleAsset(windowsAgent)
	manifestIndex := func(version string, proto int, assets ...Asset) IndexEntry {
		m := sampleManifest(version, proto, assets...)
		return sampleEntry(m, jsonBytes(t, m))
	}
	prerelease := manifestIndex("v0.10.0-rc.1", 1, linux, windows)
	prerelease.Prerelease = true
	body := jsonBytes(t, sampleIndex(
		manifestIndex("v0.9.0", 1, linux, windows),
		prerelease,
		manifestIndex("v0.9.1-beta.1", 1, linux, windows), // Incorrectly marked stable in the catalog.
		manifestIndex("v0.9.1", 2, linux, windows),
		manifestIndex("v0.9.2", 1, linux),
		manifestIndex("v0.10.0", 1, linux, windows),
	))
	var calls atomic.Int32
	source := tlsSource(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/canary/index.json" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}, nil)
	canary, err := source.WithURL(strings.TrimSuffix(source.URL(), "/stable") + "/canary/")
	testutil.NoError(t, err)
	got, err := canary.ListVersions(t.Context(), []Agent{sampleAgent, windowsAgent, sampleAgent})
	want := []VersionSummary{
		{Version: "v0.10.0", PublishedAt: sampleTime},
		{Version: "v0.10.0-rc.1", PublishedAt: sampleTime, Prerelease: true},
		{Version: "v0.9.1-beta.1", PublishedAt: sampleTime, Prerelease: true},
		{Version: "v0.9.0", PublishedAt: sampleTime},
	}
	testutil.Requiref(t, err == nil && len(got) == len(want), "versions = %v, error = %v, want %v", got, err, want)
	for i := range got {
		if !got[i].SelectionID.Valid() {
			t.Fatalf("version summary %v did not identify its release", got[i])
		}
		want[i].SelectionID = got[i].SelectionID
	}
	testutil.Requiref(t, slices.Equal(got, want), "versions = %v, error = %v, want %v", got, err, want)
	raw := jsonBytes(t, got[0])
	if !strings.Contains(string(raw), `"published_at"`) || !strings.Contains(string(raw), `"selection_id"`) {
		t.Fatalf("version summary JSON = %s", raw)
	}
	again, err := source.WithURL(canary.URL())
	testutil.NoError(t, err)
	if _, err := again.ListVersions(t.Context(), []Agent{windowsAgent}); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("received %d requests, want 1", n)
	}
}

func TestOffersRevalidatesIndexAndManifest(t *testing.T) {
	const version = "v1.2.0"
	variant := sampleAgent
	variant.Variant = "noimage"
	pub, priv := signingPair(t)
	signer, err := NewSigner([]string{priv})
	testutil.NoError(t, err)
	verifier, err := NewVerifier([]string{pub})
	testutil.NoError(t, err)
	m := sampleManifest(version, 1, sampleAsset(sampleAgent), sampleAsset(variant))
	for i := range m.Assets {
		m.Assets[i].Signatures, err = signer.SignAsset(version, 1, m.Assets[i])
		testutil.NoError(t, err)
	}
	type metadata struct {
		index    []byte
		manifest []byte
		etag     string
	}
	raw := jsonBytes(t, m)
	entry := sampleEntry(m, raw)
	var current atomic.Pointer[metadata]
	current.Store(&metadata{jsonBytes(t, sampleIndex(entry)), raw, `"initial"`})
	var manifests atomic.Int32
	source := tlsSource(t, func(w http.ResponseWriter, r *http.Request) {
		data := current.Load()
		switch r.URL.Path {
		case "/stable/index.json":
			w.Header().Set("ETag", data.etag)
			if r.Header.Get("If-None-Match") == data.etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			_, _ = w.Write(data.index)
		case "/stable/" + version + "/release.json":
			manifests.Add(1)
			_, _ = w.Write(data.manifest)
		default:
			t.Errorf("unexpected metadata path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}, verifier)

	versions, err := source.ListVersions(t.Context(), []Agent{sampleAgent})
	testutil.NoError(t, err)
	selected := versions[0].SelectionID
	offers, err := source.OffersForSelection(t.Context(), version, selected, []Agent{variant, sampleAgent, variant})
	testutil.Requiref(t, err == nil && len(offers) == 3, "offers = %+v, error = %v", offers, err)
	if !offers[0].Matches(variant) || !offers[1].Matches(sampleAgent) || !offers[2].Matches(variant) ||
		!strings.HasSuffix(offers[0].URL, "/linux/amd64/agent-noimage") || !offers[1].Valid() {
		t.Fatalf("incompatible offers %+v", offers)
	}
	offers[0].Signatures[0] = Signature{}
	if err := verifier.VerifyOffer(offers[2]); err != nil {
		t.Fatalf("duplicate target shared mutable signatures: %v", err)
	}
	m.Assets[0].SHA256 = strings.Repeat("c", 64)
	tampered := jsonBytes(t, m)
	current.Store(&metadata{jsonBytes(t, sampleIndex(entry)), tampered, `"initial"`})
	if _, err := source.OffersForSelection(t.Context(), version, selected, []Agent{sampleAgent}); !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("changed bytes with cached digest: %v", err)
	}
	// A matching digest alone does not authorize a binary.
	current.Store(&metadata{jsonBytes(t, sampleIndex(sampleEntry(m, tampered))), tampered, `"tampered"`})
	if _, err := source.OffersForSelection(t.Context(), version, selected, []Agent{sampleAgent}); !errors.Is(err, ErrReleaseSelectionChanged) {
		t.Fatalf("changed catalog entry: %v", err)
	}
	versions, err = source.ListVersions(t.Context(), []Agent{sampleAgent})
	testutil.NoError(t, err)
	if _, err := source.OffersForSelection(t.Context(), version, versions[0].SelectionID, []Agent{sampleAgent}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("changed signed fields: %v", err)
	}
	if n := manifests.Load(); n != 3 {
		t.Fatalf("received %d manifest requests, want 3", n)
	}
}

func TestOffersWaitForIndexPublication(t *testing.T) {
	m := sampleManifest("v1.2.0", 1)
	raw := jsonBytes(t, m)
	stagingIndex := jsonBytes(t, sampleIndex())
	publishedIndex := jsonBytes(t, sampleIndex(sampleEntry(m, raw)))
	var published atomic.Bool
	var manifestReads atomic.Int32
	source := tlsSource(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stable/index.json":
			if published.Load() {
				_, _ = w.Write(publishedIndex)
				return
			}
			_, _ = w.Write(stagingIndex)
		case "/stable/" + m.Version + "/release.json":
			manifestReads.Add(1)
			_, _ = w.Write(raw)
		default:
			http.NotFound(w, r)
		}
	}, nil)

	selected := source.selectionID(sampleEntry(m, raw))
	if offers, err := source.OffersForSelection(t.Context(), m.Version, selected, []Agent{sampleAgent}); !errors.Is(err, ErrReleaseUnpublished) || len(offers) != 0 {
		t.Fatalf("staged release produced offers %+v, error = %v", offers, err)
	}
	if reads := manifestReads.Load(); reads != 0 {
		t.Fatalf("staged release manifest was fetched %d times", reads)
	}
	published.Store(true)
	if offers, err := source.OffersForSelection(t.Context(), m.Version, selected, []Agent{sampleAgent}); err != nil || len(offers) != 1 || !offers[0].Matches(sampleAgent) {
		t.Fatalf("indexed release offers = %+v, error = %v", offers, err)
	}
}

func TestOfferRejectsProtocolMismatch(t *testing.T) {
	m := sampleManifest("v1.2.0", 2)
	raw := jsonBytes(t, m)
	for _, indexProto := range []int{1, 2} {
		t.Run(fmt.Sprintf("index_proto_%d", indexProto), func(t *testing.T) {
			entry := sampleEntry(m, raw)
			entry.TunnelProto = indexProto
			body := jsonBytes(t, sampleIndex(entry))
			source := tlsSource(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/index.json") {
					_, _ = w.Write(body)
					return
				}
				_, _ = w.Write(raw)
			}, nil)
			if _, err := source.OffersForSelection(t.Context(), m.Version, source.selectionID(entry), []Agent{sampleAgent}); err == nil || !strings.Contains(err.Error(), "different tunnel protocol") {
				t.Fatalf("protocol mismatch: %v", err)
			}
		})
	}
}

func TestSourceDoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Int32
	m := sampleManifest("v1.2.0", 1)
	body := jsonBytes(t, sampleIndex(sampleEntry(m, jsonBytes(t, m))))
	source := tlsSource(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stable/index.json":
			http.Redirect(w, r, "/redirected", http.StatusFound)
		case "/canary/index.json":
			_, _ = w.Write(body)
		case "/redirected":
			redirected.Add(1)
			_, _ = w.Write(body)
		default:
			http.Redirect(w, r, "/redirected", http.StatusFound)
		}
	}, nil)
	if _, err := source.ListVersions(t.Context(), []Agent{sampleAgent}); err == nil {
		t.Error("accepted redirected index")
	}
	canary, err := source.WithURL(strings.TrimSuffix(source.URL(), "/stable") + "/canary")
	testutil.NoError(t, err)
	versions, err := canary.ListVersions(t.Context(), []Agent{sampleAgent})
	testutil.NoError(t, err)
	if _, err := canary.OffersForSelection(t.Context(), m.Version, versions[0].SelectionID, []Agent{sampleAgent}); err == nil {
		t.Error("accepted redirected manifest")
	}
	if got := redirected.Load(); got != 0 {
		t.Fatalf("followed %d redirects", got)
	}
}
