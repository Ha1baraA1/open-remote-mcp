package agentrelease_test

import (
	"slices"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

func TestCompareVersion(t *testing.T) {
	want := []string{
		"v0.9.0", "v0.10.0",
		"v1.0.0-alpha", "v1.0.0-alpha.1", "v1.0.0-alpha.beta", "v1.0.0-beta",
		"v1.0.0-beta.2", "v1.0.0-beta.11", "v1.0.0-rc.2", "v1.0.0-rc.10",
		"v1.0.0-rc7", "v1.0.0-rc24", "v1.0.0",
		"v999999999999999999999999.0.0", "v1000000000000000000000000.0.0",
	}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortFunc(got, agentrelease.CompareVersion)
	if !slices.Equal(got, want) {
		t.Fatalf("versions = %v, want %v", got, want)
	}
	if agentrelease.CompareVersion("v1.0.0+0001", "v1.0.0+other") != 0 {
		t.Error("build metadata changed precedence")
	}
	for _, version := range append(want, "v1.0.0+0001") {
		if !agentrelease.ValidVersion(version) {
			t.Errorf("rejected %q", version)
		}
	}
	for _, version := range []string{
		"1.0.0", "v1.0", "v01.0.0", "v1.0.0-01", "v1.0.0-alpha..beta",
		"v1.0.0-alpha.0.", "v1.0.0+", "v1.0.0+α", "v1.0.0/+suffix",
	} {
		if agentrelease.ValidVersion(version) {
			t.Errorf("accepted %q", version)
		}
	}
}
