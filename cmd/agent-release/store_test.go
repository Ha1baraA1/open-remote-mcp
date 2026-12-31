package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestDirReleaseCLIAndIndexRecovery(t *testing.T) {
	fixture := preparePublishFixture(t, "v1.2.3+with-hyphen")
	dir := filepath.Join(t.TempDir(), "mirror")
	mustRunReleaseCLI(t, "publish", "--dir", fixture.dir, "--verify-keys", fixture.key,
		"--version", fixture.version, "--store", "dir", "--store-dir", dir)
	index := readDirIndex(t, dir)
	if len(index.Releases) != 1 || index.Releases[0].Prerelease {
		t.Fatalf("unexpected local index: %+v", index.Releases)
	}
	manifestPath := filepath.Join(dir, filepath.FromSlash(fixture.version+"/"+manifestName))
	manifest, err := os.ReadFile(manifestPath)
	testutil.NoError(t, err)
	if expected := index.Releases[0].ManifestSHA256; bytesObject("", manifest).sha256 != expected {
		t.Fatalf("index points to wrong local manifest")
	}
	testutil.NoError(t, os.Mkdir(filepath.Join(dir, "v9.0.0"), 0755))
	testWriteReleaseFile(t, dir, "ignore/"+manifestName, []byte("not a version folder"))
	old := preparePublishFixture(t, "v1.0.0")
	// Disaster recovery derives entries from the immutable manifests.
	testWriteReleaseFile(t, dir, old.version+"/"+manifestName, testReleaseJSON(t, old.manifest))
	mustRunReleaseCLI(t, "rebuild-index", "--dir", dir)
	index = readDirIndex(t, dir)
	if len(index.Releases) != 2 || index.Releases[0].Version != fixture.version || index.Releases[1].Version != old.version {
		t.Fatalf("incorrect rebuilt local index: %+v", index.Releases)
	}

	idxPath := filepath.Join(dir, indexName)
	for _, state := range []string{"corrupt index", "missing index"} {
		t.Run(state, func(t *testing.T) {
			if state == "corrupt index" {
				testWriteReleaseFile(t, dir, indexName, []byte("{invalid index"))
			} else if err := os.Remove(idxPath); err != nil {
				t.Fatal(err)
			}
			mustRunReleaseCLI(t, "rebuild-index", "--dir", dir)
			if got := readDirIndex(t, dir).Releases; len(got) != 2 || got[0].ManifestSHA256 != index.Releases[0].ManifestSHA256 || got[1].Version != old.version {
				t.Fatalf("incorrect recovered index: %+v", got)
			}
		})
	}
	recovered, err := os.ReadFile(idxPath)
	testutil.NoError(t, err)
	path := "v3.3.3/" + manifestName
	testWriteReleaseFile(t, dir, path, []byte("{}"))
	var stderr bytes.Buffer
	if code := run(t.Context(), []string{"rebuild-index", "--dir", dir}, io.Discard, &stderr); code == 0 ||
		!strings.Contains(stderr.String(), path) {
		t.Fatalf("accepted malformed %s: %d %q", path, code, stderr.String())
	}
	if got, err := os.ReadFile(idxPath); err != nil || !bytes.Equal(got, recovered) {
		t.Fatalf("failed rebuild replaced previous index: %v", err)
	}
}

func TestLocalIndexSerializesConcurrentPublications(t *testing.T) {
	dir := t.TempDir()
	store, err := openDirStore(dir)
	testutil.NoError(t, err)
	defer store.root.Close()
	var wg sync.WaitGroup
	results := make(chan error, 3)
	for _, version := range []string{"v1.0.3", "v1.0.20", "v1.0.8"} {
		fixture := preparePublishFixture(t, version)
		wg.Go(func() { results <- publishRelease(t.Context(), store, fixture.staged) })
	}
	wg.Wait()
	close(results)
	for err := range results {
		testutil.NoError(t, err)
	}
	index := readDirIndex(t, dir)
	want := []string{"v1.0.20", "v1.0.8", "v1.0.3"}
	if len(index.Releases) != len(want) {
		t.Fatalf("lost an index update: %+v", index.Releases)
	}
	for i, v := range want {
		if index.Releases[i].Version != v {
			t.Fatalf("incorrect semantic version order: %+v", index.Releases)
		}
	}
}

func mustRunReleaseCLI(t *testing.T, args ...string) {
	t.Helper()
	var stderr bytes.Buffer
	if code := run(t.Context(), args, io.Discard, &stderr); code != 0 {
		t.Fatalf("%s returned %d: %s", args[0], code, stderr.String())
	}
}

func readDirIndex(t *testing.T, dir string) agentrelease.Index {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, indexName))
	testutil.NoError(t, err)
	return testReadReleaseIndex(t, raw)
}

func TestPresignedRequestsKeepCredentialsScoped(t *testing.T) {
	const secretQuery = "X-Amz-Signature=avoided-in-errors"
	const objectKey = "v1.0.0/release.json"
	var redirected atomic.Bool
	unexpected := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
	defer unexpected.Close()
	signed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/private/"+objectKey || r.URL.RawQuery != secretQuery || r.Header.Get("Authorization") != "" {
			t.Error("presigned request did not retain its exact URL or was given registry credentials")
		}
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusCreated)
			return
		}
		http.Redirect(w, r, unexpected.URL, http.StatusTemporaryRedirect)
	}))
	defer signed.Close()
	base := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.URL.Path != "/release/"+indexName || r.Header.Get("Authorization") != "Bearer base-only" {
			t.Error("canonical registry request received incorrect path or credentials")
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer base.Close()
	dir := t.TempDir()
	urlsFile := filepath.Join(dir, "urls.json")
	explicitURL := signed.URL + "/private/" + objectKey + "?" + secretQuery
	testWriteReleaseFile(t, dir, "urls.json", testReleaseJSON(t, map[string]string{
		"PUT " + objectKey: explicitURL, "GET " + objectKey: explicitURL,
	}))
	urls, err := loadRequestURLs(urlsFile)
	testutil.NoError(t, err)
	store, err := newHTTPStore(base.URL+"/release", "base-only", urls, false, base.Client())
	testutil.NoError(t, err)
	testutil.NoError(t, store.create(t.Context(), bytesObject(objectKey, []byte("{}"))))
	if _, err := store.open(t.Context(), objectKey); err == nil || strings.Contains(err.Error(), secretQuery) || redirected.Load() {
		t.Fatalf("unsafe handling of a presigned redirect: %v", err)
	}
	if _, err := store.open(t.Context(), indexName); !os.IsNotExist(err) {
		t.Fatalf("canonical index lookup returned: %v", err)
	}
}
