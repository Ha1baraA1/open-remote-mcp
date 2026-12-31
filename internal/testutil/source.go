// Package testutil contains helpers shared by backend tests.
package testutil

import (
	"io/fs"
	"os"
	"strings"
	"testing"
)

// GoFiles returns production Go sources in the current package and its subpackages,
// including files for other target platforms. Paths are relative to the package.
func GoFiles(t testing.TB) []string {
	t.Helper()
	var files []string
	err := fs.WalkDir(os.DirFS("."), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		ignored := strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
		if entry.IsDir() {
			if path != "." && (ignored || name == "testdata" || name == "vendor") {
				return fs.SkipDir
			}
		} else if !ignored && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
