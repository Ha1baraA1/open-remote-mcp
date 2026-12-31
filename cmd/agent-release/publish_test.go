package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

const firstPublishedVersion = "v1.2.3-rc.1"

type publishFixture struct {
	dir      string
	key      string
	version  string
	staged   *stagedRelease
	files    []string
	manifest agentrelease.Manifest
}

func preparePublishFixture(t *testing.T, version string) publishFixture {
	t.Helper()
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	testutil.NoError(t, err)
	key := "ed25519:" + base64.RawURLEncoding.EncodeToString(public)
	signer, err := agentrelease.NewSigner([]string{"ed25519:" + base64.RawURLEncoding.EncodeToString(private)})
	testutil.NoError(t, err)
	verifier, err := loadVerifyKeys(key)
	testutil.NoError(t, err)
	m := agentrelease.Manifest{
		Schema: agentrelease.SchemaVersion, Version: version, Commit: strings.Repeat("ab", 20),
		PublishedAt: time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC), TunnelProto: proto.Version,
	}
	var rels []string
	for _, osName := range []string{"linux", "windows"} {
		rel := agentrelease.AssetRelPath(osName, "amd64", agentrelease.DefaultVariant)
		data := []byte("binary " + rel)
		obj := bytesObject(rel, data)
		testWriteReleaseFile(t, dir, rel, data)
		asset := agentrelease.Asset{
			OS: osName, Arch: "amd64", Variant: agentrelease.DefaultVariant, Path: rel, SHA256: obj.sha256, Size: obj.size,
		}
		asset.Signatures, err = signer.SignAsset(version, proto.Version, asset)
		testutil.NoError(t, err)
		m.Assets = append(m.Assets, asset)
		rels = append(rels, rel)
	}
	rel := agentrelease.InstallerRelPath("windows", "amd64", agentrelease.DefaultVariant, "zip")
	data := []byte("Windows installer package")
	obj := bytesObject(rel, data)
	testWriteReleaseFile(t, dir, rel, data)
	installer := agentrelease.InstallerAsset{
		OS: "windows", Arch: "amd64", Variant: agentrelease.DefaultVariant, Format: "zip", Path: rel, SHA256: obj.sha256, Size: obj.size,
	}
	installer.Signatures, err = signer.SignInstaller(version, installer)
	testutil.NoError(t, err)
	m.Installers = []agentrelease.InstallerAsset{installer}
	testWriteReleaseFile(t, dir, manifestName, testReleaseJSON(t, m))
	staged, err := loadStagedRelease(t.Context(), dir, version, verifier)
	testutil.NoError(t, err)
	t.Cleanup(staged.close)
	return publishFixture{dir: dir, key: key, version: version, staged: staged, files: append(rels, rel, manifestName), manifest: m}
}

func testReleaseJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	testutil.NoError(t, err)
	return raw
}

func testWriteReleaseFile(t *testing.T, dir, rel string, data []byte) {
	t.Helper()
	dest := filepath.Join(dir, filepath.FromSlash(rel))
	testutil.NoError(t, os.MkdirAll(filepath.Dir(dest), 0755))
	testutil.NoError(t, os.WriteFile(dest, data, 0600))
}

func testReadReleaseIndex(t *testing.T, raw []byte) agentrelease.Index {
	t.Helper()
	index, err := agentrelease.ParseIndex(raw)
	testutil.NoError(t, err)
	return index
}

type testReleaseRegistry struct {
	t               *testing.T
	mu              sync.Mutex
	objects         map[string][]byte
	writes          []string
	deleteOnlyIndex bool
	failIndexPut    bool
	ambiguousPut    string
}

func newTestReleaseRegistry(t *testing.T, deletePut bool) (*testReleaseRegistry, *httpStore) {
	t.Helper()
	reg := &testReleaseRegistry{t: t, objects: make(map[string][]byte), deleteOnlyIndex: deletePut}
	server := httptest.NewTLSServer(http.HandlerFunc(reg.serveHTTP))
	t.Cleanup(server.Close)
	store, err := newHTTPStore(server.URL+"/releases/", "registry-bearer", nil, deletePut, server.Client())
	testutil.NoError(t, err)
	return reg, store
}

func testReleaseETag(raw []byte) string {
	return "\"" + bytesObject("", raw).sha256 + "\""
}

func (r *testReleaseRegistry) serveHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Authorization") != "Bearer registry-bearer" || !strings.HasPrefix(req.URL.Path, "/releases/") {
		r.t.Error("missing registry credentials or incorrect base path")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := strings.TrimPrefix(req.URL.Path, "/releases/")
	old, exists := r.objects[key]
	if req.Method == http.MethodGet {
		if !exists {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("ETag", testReleaseETag(old))
		w.Write(old)
		return
	}
	r.writes = append(r.writes, req.Method+" "+key)
	if exists && req.Header.Get("If-None-Match") == "*" {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	if match := req.Header.Get("If-Match"); match != "" && (!exists || match != testReleaseETag(old)) {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	switch req.Method {
	case http.MethodPut:
		if (!exists && req.Header.Get("If-None-Match") != "*") || (exists && req.Header.Get("If-Match") == "") {
			r.t.Errorf("missing conditional PUT for %s", key)
			w.WriteHeader(http.StatusPreconditionRequired)
			return
		}
		if key == indexName && r.deleteOnlyIndex && exists {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if key == indexName && r.failIndexPut {
			r.failIndexPut = false
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		raw, err := io.ReadAll(req.Body)
		if err != nil || req.ContentLength != int64(len(raw)) || len(raw) == 0 {
			r.t.Errorf("invalid PUT body for %s: %v", key, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.objects[key] = raw
		if r.ambiguousPut == key {
			r.ambiguousPut = ""
			w.WriteHeader(http.StatusBadGateway)
		} else {
			w.WriteHeader(http.StatusCreated)
		}
	case http.MethodDelete:
		if key != indexName || req.Header.Get("If-Match") == "" {
			r.t.Errorf("unsafe delete of %s", key)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		delete(r.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (r *testReleaseRegistry) get(key string) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.objects[key])
}

func (r *testReleaseRegistry) set(key string, raw []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.objects[key] = raw
}

func (r *testReleaseRegistry) takeWrites() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	writes := r.writes
	r.writes = nil
	return writes
}

func TestHTTPReleasePublicationOrderIdempotency(t *testing.T) {
	first := preparePublishFixture(t, firstPublishedVersion)
	registry, store := newTestReleaseRegistry(t, false)
	firstAsset := first.version + "/" + first.files[0]
	testWriteReleaseFile(t, first.dir, first.files[0], []byte("different bytes after staging"))
	// The origin accepted this immutable upload but the response was lost.
	registry.mu.Lock()
	registry.ambiguousPut = firstAsset
	registry.mu.Unlock()
	testutil.NoError(t, publishRelease(t.Context(), store, first.staged))
	var wantWrites []string
	for _, key := range first.files {
		wantWrites = append(wantWrites, "PUT "+first.version+"/"+key)
	}
	wantWrites = append(wantWrites, "PUT "+indexName)
	if writes := registry.takeWrites(); !slices.Equal(writes, wantWrites) {
		t.Fatalf("publication writes = %q, want %q", writes, wantWrites)
	}
	if raw := registry.get(firstAsset); string(raw) != "binary "+first.files[0] {
		t.Fatalf("uploaded a source changed after signature and checksum verification: %q", raw)
	}
	originalIndex := registry.get(indexName)
	index := testReadReleaseIndex(t, originalIndex)
	manifestKey := first.version + "/" + manifestName
	manifest := bytesObject(manifestKey, registry.get(manifestKey))
	testutil.Requiref(t, len(index.Releases) == 1, "unexpected index: %+v", index)
	got := index.Releases[0]
	if !got.Prerelease || got.ManifestPath != manifestKey || got.ManifestSHA256 != manifest.sha256 ||
		got.ManifestSize != manifest.size || got.TunnelProto != proto.Version ||
		!slices.Equal(got.Targets, []string{"linux/amd64/standard", "windows/amd64/standard"}) {
		t.Fatalf("unexpected release entry: %+v", got)
	}
	testutil.NoError(t, publishRelease(t.Context(), store, first.staged))
	if writes := registry.takeWrites(); len(writes) != 0 || !bytes.Equal(originalIndex, registry.get(indexName)) {
		t.Fatalf("same-content publish changed storage: %q", writes)
	}

	final := preparePublishFixture(t, "v1.2.3")
	testutil.NoError(t, publishRelease(t.Context(), store, final.staged))
	index = testReadReleaseIndex(t, registry.get(indexName))
	if len(index.Releases) != 2 || index.Releases[0].Version != final.version || index.Releases[1].Version != first.version {
		t.Fatalf("unsorted merged index: %+v", index.Releases)
	}
}

func TestHTTPReleasePublicationRejectsConflictsBeforeWrites(t *testing.T) {
	fixture := preparePublishFixture(t, firstPublishedVersion)
	t.Run("immutable asset", func(t *testing.T) {
		registry, store := newTestReleaseRegistry(t, false)
		key := fixture.version + "/" + fixture.files[2]
		old := []byte("different installer data")
		registry.set(key, old)
		err := publishRelease(t.Context(), store, fixture.staged)
		if err == nil || !strings.Contains(err.Error(), "already contains different content") ||
			len(registry.takeWrites()) != 0 || !bytes.Equal(registry.get(key), old) {
			t.Fatalf("conflicting release changed storage: %v", err)
		}
	})
	t.Run("manifest already indexed", func(t *testing.T) {
		registry, store := newTestReleaseRegistry(t, false)
		old := bytesObject(fixture.version+"/"+manifestName, []byte("different manifest"))
		index := emptyIndex()
		index.GeneratedAt = time.Now().UTC()
		index.Releases = []agentrelease.IndexEntry{entryFor(fixture.manifest, old)}
		registry.set(indexName, testReleaseJSON(t, index))
		err := publishRelease(t.Context(), store, fixture.staged)
		if err == nil || !strings.Contains(err.Error(), "different manifest") || len(registry.takeWrites()) != 0 {
			t.Fatalf("conflicting indexed version changed storage: %v", err)
		}
	})
}

func TestHTTPDeletePutRollsBackWhenReplacementFails(t *testing.T) {
	fixture := preparePublishFixture(t, firstPublishedVersion)
	registry, store := newTestReleaseRegistry(t, true)
	testutil.NoError(t, publishRelease(t.Context(), store, fixture.staged))
	registry.takeWrites()
	oldIndex := registry.get(indexName)
	registry.mu.Lock()
	registry.failIndexPut = true
	registry.mu.Unlock()
	other := preparePublishFixture(t, "v1.2.4")
	if err := publishRelease(t.Context(), store, other.staged); err == nil {
		t.Fatal("expected replacement failure")
	}
	writes := registry.takeWrites()
	if len(writes) < 3 || !slices.Equal(writes[len(writes)-3:], []string{"DELETE " + indexName, "PUT " + indexName, "PUT " + indexName}) ||
		!bytes.Equal(registry.get(indexName), oldIndex) {
		t.Fatalf("prior index was not restored: %q", writes)
	}
	testutil.NoError(t, publishRelease(t.Context(), store, other.staged))
	if got := testReadReleaseIndex(t, registry.get(indexName)).Releases; len(got) != 2 || got[0].Version != other.version || got[1].Version != fixture.version {
		t.Fatalf("incorrect index after retry: %+v", got)
	}
}

func TestPublishCLIRejectsTamperedSource(t *testing.T) {
	fixture := preparePublishFixture(t, firstPublishedVersion)
	t.Run("wrong bytes", func(t *testing.T) {
		key := fixture.files[0]
		original := []byte("binary " + key)
		tampered := bytes.Clone(original)
		tampered[0] ^= 1
		testWriteReleaseFile(t, fixture.dir, key, tampered)
		t.Cleanup(func() { testWriteReleaseFile(t, fixture.dir, key, original) })
		verifyRejectedPublishCLI(t, fixture, "size or SHA-256 differs")
	})
	t.Run("missing signature", func(t *testing.T) {
		manifest := fixture.manifest
		manifest.Installers[0].Signatures = nil
		testWriteReleaseFile(t, fixture.dir, manifestName, testReleaseJSON(t, manifest))
		verifyRejectedPublishCLI(t, fixture, "signature is invalid")
	})
}

func verifyRejectedPublishCLI(t *testing.T, fixture publishFixture, errorText string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "untouched")
	args := []string{"publish", "--version", fixture.version, "--verify-keys", fixture.key, "--dir", fixture.dir,
		"--store", "dir", "--store-dir", dir}
	var stderr bytes.Buffer
	if status := run(t.Context(), args, io.Discard, &stderr); status == 0 || !strings.Contains(stderr.String(), errorText) {
		t.Fatalf("publish returned %d, stderr %q", status, stderr.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("invalid input created a storage directory: %v", err)
	}
}
