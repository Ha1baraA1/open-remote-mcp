package main

import (
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"go.yaml.in/yaml/v3"
)

func TestReleaseValuesPinPublishedDigest(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	metadata := []byte(`{"containerimage.digest":"` + digest + `","buildx.build.ref":"builder/ref"}`)
	gotDigest, err := publishedDigest(metadata)
	testutil.NoError(t, err)
	values := []byte("# Keep configuration outside the release metadata.\nimage:\n  repository: example.invalid/hub\n  tag: \"\"\n  digest: \"\"\n  pullPolicy: IfNotPresent\nhub:\n  config:\n    public_url: \"\"\n")
	pinned, err := pinImage(values, "registry.example.com:5000/apps/hub", "hub-20261210000000-0123456789ab", gotDigest)
	testutil.NoError(t, err)
	var got struct {
		Image struct {
			Repository string `yaml:"repository"`
			Tag        string `yaml:"tag"`
			Digest     string `yaml:"digest"`
			PullPolicy string `yaml:"pullPolicy"`
		} `yaml:"image"`
		Hub struct {
			Config map[string]string `yaml:"config"`
		} `yaml:"hub"`
	}
	testutil.NoError(t, yaml.Unmarshal(pinned, &got))
	if got.Image.Repository != "registry.example.com:5000/apps/hub" || got.Image.Tag != "hub-20261210000000-0123456789ab" || got.Image.Digest != digest {
		t.Fatalf("release image was not pinned: %+v", got.Image)
	}
	if got.Image.PullPolicy != "IfNotPresent" || got.Hub.Config["public_url"] != "" || !strings.Contains(string(pinned), "# Keep configuration") {
		t.Fatalf("release packaging changed unrelated chart values:\n%s", pinned)
	}
	testutil.Require(t, !strings.Contains(string(values), digest), "release packaging modified the source values")
}

func TestReleaseValuesRejectMissingOrInvalidMetadata(t *testing.T) {
	for _, metadata := range []string{
		`{}`, `null`, `{"containerimage.digest":""}`, `{"containerimage.digest":"sha256:abc"}`,
		`{"containerimage.digest":"sha256:` + strings.Repeat("A", 64) + `"}`, `not JSON`,
	} {
		t.Run(metadata, func(t *testing.T) {
			if _, err := publishedDigest([]byte(metadata)); err == nil {
				t.Fatal("invalid image publication metadata was accepted")
			}
		})
	}
}

func TestReleaseValuesRejectInvalidImageAndChart(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	values := []byte("image: {repository: example.invalid/hub, tag: '', digest: ''}\n")
	for _, tc := range []struct{ name, repository, tag, digest string }{
		{"repository URL", "https://registry.example.com/hub", "hub-v1", digest},
		{"repository contains tag", "registry.example.com/hub:latest", "hub-v1", digest},
		{"repository contains invalid port", "registry.example.com:bad/hub", "hub-v1", digest},
		{"tag contains newline", "registry.example.com/hub", "hub-v1\nvalue", digest},
		{"digest missing", "registry.example.com/hub", "hub-v1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pinImage(values, tc.repository, tc.tag, tc.digest); err == nil {
				t.Fatal("invalid image reference was accepted")
			}
		})
	}
	for _, values := range []string{
		"[]", "image: []", "image: {repository: x, tag: ''}", "image: {repository: [], tag: '', digest: ''}",
		string(values) + "---\nhub: {}\n", "image: {repository: x, tag: '', digest: '', digest: 'stale'}",
	} {
		t.Run(values, func(t *testing.T) {
			if _, err := pinImage([]byte(values), "registry.example.com/hub", "hub-v1", digest); err == nil {
				t.Fatal("incompatible chart values were accepted")
			}
		})
	}
}
