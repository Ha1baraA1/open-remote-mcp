package testutil

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestGoFilesIncludesSubpackagesAndPlatformSources(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, name := range []string{
		"root.go", "nested/child/other_windows.go", "nested/root_test.go",
		"nested/README.md", "testdata/fixture.go", "vendor/dep/dep.go",
		".hidden.go", "_ignored.go", ".hidden/sub.go", "_ignored/sub.go",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"nested/child/other_windows.go", "root.go"}
	if got := GoFiles(t); !slices.Equal(got, want) {
		t.Fatalf("sources = %v, want %v", got, want)
	}
}
