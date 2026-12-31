package hostfs

import (
	"errors"
	"os"
	"path/filepath"
)

// ResolvePath resolves the existing prefix of an absolute path. Callers
// supply their no-follow stat so protected paths retain platform checks.
func ResolvePath[T any](path string, lstat func(string) (T, error)) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("path must be absolute")
	}
	path = filepath.Clean(path)
	for parent := path; ; parent = filepath.Dir(parent) {
		resolved, err := filepath.EvalSymlinks(parent)
		if err == nil {
			return filepath.Join(resolved, path[len(parent):]), nil
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(parent) == parent {
			return "", err
		}
		// A dangling link exists even though resolving it reports ENOENT.
		// Treating it as a missing component would ignore its target.
		if _, statErr := lstat(parent); statErr == nil {
			return "", err
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", statErr
		}
	}
}
