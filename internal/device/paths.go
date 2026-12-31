package device

import (
	"errors"
	"fmt"
	pathpkg "path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxHostPathLength bounds the size of a reported path in bytes.
const MaxHostPathLength = 4096

// IsWindowsHostPath recognizes a local drive-qualified absolute Windows path.
func IsWindowsHostPath(path string) bool {
	if len(path) < 3 || path[1] != ':' || path[2] != '\\' && path[2] != '/' {
		return false
	}
	drive := path[0]
	return drive >= 'A' && drive <= 'Z' || drive >= 'a' && drive <= 'z'
}

// CleanHostPath lexically cleans a path from either Agent platform regardless
// of Hub OS. Windows drive letters are upper-cased and separators become '\'.
func CleanHostPath(p string) string {
	if !IsWindowsHostPath(p) {
		return pathpkg.Clean(p)
	}
	cleaned := pathpkg.Clean(strings.ReplaceAll(p[2:], "\\", "/"))
	return strings.ToUpper(p[:1]) + ":" + strings.ReplaceAll(cleaned, "/", "\\")
}

// CaseFoldPlatform reports whether the named Agent OS uses case-insensitive
// host path matching and lock keys by default.
func CaseFoldPlatform(platform string) bool {
	return platform == "windows" || platform == "darwin"
}

// PathWithin reports whether path is base or a descendant of base. Both paths
// must be clean and absolute for the same platform; Windows compares folded.
func PathWithin(base, path string) bool {
	return PathWithinFold(base, path, false)
}

// PathWithinFold reports whether target is base or a descendant of base,
// folding case on POSIX paths when caseFold is true and always folding case on
// Windows paths. Both paths must be clean and absolute.
func PathWithinFold(base, target string, caseFold bool) bool {
	if IsWindowsHostPath(base) {
		if !IsWindowsHostPath(target) {
			return false
		}
		_, ok := WindowsRelative(base, target)
		return ok
	}
	if IsWindowsHostPath(target) {
		return false
	}
	if caseFold {
		_, ok := POSIXRelativeFold(base, target)
		return ok
	}
	return target == base || strings.HasPrefix(target, strings.TrimSuffix(base, "/")+"/")
}

// POSIXRelativeFold compares clean absolute POSIX paths by component so
// EqualFold matches with different UTF-8 byte lengths (such as K and K) never
// slice mid-rune.
func POSIXRelativeFold(base, name string) (string, bool) {
	if !strings.HasPrefix(base, "/") || !strings.HasPrefix(name, "/") {
		return "", false
	}
	base = strings.TrimPrefix(strings.TrimSuffix(base, "/"), "/")
	name = strings.TrimPrefix(strings.TrimSuffix(name, "/"), "/")
	if base == "" {
		if name == "" {
			return ".", true
		}
		return name, true
	}
	for part := range strings.SplitSeq(base, "/") {
		if name == "" {
			return "", false
		}
		head, tail, _ := strings.Cut(name, "/")
		if !strings.EqualFold(part, head) {
			return "", false
		}
		name = tail
	}
	if name == "" {
		return ".", true
	}
	return name, true
}

// WindowsRelative compares clean paths by component because EqualFold can
// match characters with different byte lengths, such as K and K.
func WindowsRelative(base, name string) (string, bool) {
	base, name = strings.TrimSuffix(base, "\\"), strings.TrimSuffix(name, "\\")
	for part := range strings.SplitSeq(base, "\\") {
		head, tail, _ := strings.Cut(name, "\\")
		if !strings.EqualFold(part, head) {
			return "", false
		}
		name = tail
	}
	if name == "" {
		return ".", true
	}
	return name, true
}

// FoldKey produces the same equivalence classes as strings.EqualFold for map keys.
func FoldKey(s string) string {
	return strings.Map(func(r rune) rune {
		min := r
		for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
			if folded < min {
				min = folded
			}
		}
		return min
	}, s)
}

// ValidHostPath validates paths from both Agent platforms regardless of Hub OS.
func ValidHostPath(path string) bool {
	return len(path) <= MaxHostPathLength && utf8.ValidString(path) &&
		!strings.ContainsAny(path, "\x00\r\n") &&
		(strings.HasPrefix(path, "/") || IsWindowsHostPath(path))
}

// WindowsBaseName returns the final path component using either Windows or POSIX separators.
func WindowsBaseName(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

// IsDisallowedWindowsCapabilityExecutable reports whether path names a Windows
// shell or script host forbidden as a declarative capability executable.
func IsDisallowedWindowsCapabilityExecutable(path string) bool {
	base := WindowsBaseName(path)
	return strings.EqualFold(base, "cmd.exe") ||
		strings.EqualFold(base, "conhost.exe") ||
		strings.EqualFold(base, "wscript.exe") ||
		strings.EqualFold(base, "cscript.exe")
}

// IsWindowsPowerShellExecutable reports whether path names a Windows PowerShell host binary.
func IsWindowsPowerShellExecutable(path string) bool {
	base := WindowsBaseName(path)
	return strings.EqualFold(base, "pwsh.exe") || strings.EqualFold(base, "powershell.exe")
}

// ValidateWindowsCapabilityExecutable enforces the Windows .exe hard whitelist
// and rejects disallowed shell or script-host executables.
func ValidateWindowsCapabilityExecutable(path string) error {
	base := WindowsBaseName(path)
	if len(base) <= len(".exe") || !strings.EqualFold(base[len(base)-len(".exe"):], ".exe") {
		return errors.New("windows capability executable must be a .exe binary")
	}
	if IsDisallowedWindowsCapabilityExecutable(path) {
		return fmt.Errorf("windows shell interpreter %q is not permitted as a capability executable", strings.ToLower(base))
	}
	return nil
}
