package agentrelease

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

var versionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
var numberedPrerelease = regexp.MustCompile(`^([A-Za-z]+)([0-9]+)`)

type semVersion struct {
	core       [3]string
	prerelease []string
}

// ValidVersion accepts a v-prefixed SemVer release tag of at most 64 bytes.
func ValidVersion(version string) bool {
	_, ok := parseVersion(version)
	return ok
}

// IsPrerelease checks a validated tag, ignoring hyphens in build metadata.
func IsPrerelease(version string) bool {
	tag, _, _ := strings.Cut(version, "+")
	return strings.Contains(tag, "-")
}

func parseVersion(raw string) (semVersion, bool) {
	if len(raw) > 64 {
		return semVersion{}, false
	}
	m := versionPattern.FindStringSubmatch(raw)
	if m == nil {
		return semVersion{}, false
	}
	v := semVersion{core: [3]string{m[1], m[2], m[3]}}
	if m[4] != "" {
		v.prerelease = strings.Split(m[4], ".")
		for _, id := range v.prerelease {
			if len(id) > 1 && id[0] == '0' && numeric(id) {
				return semVersion{}, false
			}
		}
	}
	return v, true
}

// CompareVersion uses SemVer precedence with natural ordering for compact
// prereleases (rc7 < rc24). Build metadata is ignored and invalid tags rank below valid ones.
func CompareVersion(a, b string) int {
	left, leftOK := parseVersion(a)
	right, rightOK := parseVersion(b)
	switch {
	case !leftOK && !rightOK:
		return 0
	case !leftOK:
		return -1
	case !rightOK:
		return 1
	default:
		return left.compare(right)
	}
}

func (v semVersion) compare(other semVersion) int {
	if order := slices.CompareFunc(v.core[:], other.core[:], compareNumeric); order != 0 {
		return order
	}
	a, b := v.prerelease, other.prerelease
	if len(a) == 0 || len(b) == 0 {
		return cmp.Compare(len(b), len(a))
	}
	return slices.CompareFunc(a, b, func(left, right string) int {
		switch an, bn := numeric(left), numeric(right); {
		case an && bn:
			return compareNumeric(left, right)
		case an:
			return -1
		case bn:
			return 1
		}
		// Include the whole numbered family (e.g. rc2a) to keep the order transitive.
		l, r := numberedPrerelease.FindStringSubmatch(left), numberedPrerelease.FindStringSubmatch(right)
		if l != nil && r != nil && l[1] == r[1] {
			if order := compareNumeric(strings.TrimLeft(l[2], "0"), strings.TrimLeft(r[2], "0")); order != 0 {
				return order
			}
		}
		return strings.Compare(left, right)
	})
}

func numeric(s string) bool {
	return strings.TrimLeft(s, "0123456789") == ""
}

// Valid numeric identifiers have no leading zeroes and may exceed uint64.
func compareNumeric(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}
