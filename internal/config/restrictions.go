package config

import (
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

// LocalRestrictions are set by the host's deployer in agent.json. The Hub can
// read them but never change them.
type LocalRestrictions struct {
	RootBoundaries []string `json:"root_boundaries"`
	DenyNames      []string `json:"deny_names"`
	DenyPaths      []string `json:"deny_paths"`
	ReadonlyPaths  []string `json:"readonly_paths"`
	DenyTools      []string `json:"deny_tools"`
	AskTools       []string `json:"ask_tools,omitempty"`
	Shells         []string `json:"shells"`
}

func (r *LocalRestrictions) Clone() *LocalRestrictions {
	if r == nil {
		return nil
	}
	c := *r
	c.RootBoundaries, c.DenyNames = slices.Clone(r.RootBoundaries), slices.Clone(r.DenyNames)
	c.DenyPaths, c.ReadonlyPaths = slices.Clone(r.DenyPaths), slices.Clone(r.ReadonlyPaths)
	c.DenyTools, c.AskTools = slices.Clone(r.DenyTools), slices.Clone(r.AskTools)
	c.Shells = slices.Clone(r.Shells)
	return &c
}

// Normalize returns a stable, non-nil form suitable for reporting.
func (r *LocalRestrictions) Normalize(windows bool) *LocalRestrictions {
	if r == nil {
		return nil
	}
	c := *r
	paths := func(items []string) []string { return normalizeList(items, windows, device.CleanHostPath) }
	c.RootBoundaries, c.DenyPaths, c.ReadonlyPaths, c.Shells = paths(c.RootBoundaries), paths(c.DenyPaths), paths(c.ReadonlyPaths), paths(c.Shells)
	c.DenyNames = normalizeList(c.DenyNames, windows, nil)
	c.DenyTools = normalizeList(c.DenyTools, false, nil)
	c.AskTools = normalizeList(c.AskTools, false, nil)
	return &c
}

// Validate checks the restrictions' own syntax for an Agent on the given platform.
func (r *LocalRestrictions) Validate(windows bool) error {
	if r == nil {
		return nil
	}
	var errs ValidationError
	paths := func(field string, items []string) {
		if len(items) > MaxManagedList {
			errs.add(field, CodeTooMany, fmt.Sprintf("at most %d entries", MaxManagedList))
		}
		for i, p := range items {
			if !validPathForPlatform(p, windows) {
				errs.add(fmt.Sprintf("%s[%d]", field, i), CodeInvalid, "must be an absolute path for this platform")
			}
		}
	}
	tools := func(field string, items []string) {
		if len(items) > MaxManagedList {
			errs.add(field, CodeTooMany, fmt.Sprintf("at most %d entries", MaxManagedList))
			return
		}
		for i, tool := range items {
			if !device.ValidBuiltinToolName(tool) {
				errs.add(fmt.Sprintf("%s[%d]", field, i), CodeInvalid, "unknown Agent tool")
			}
		}
	}
	paths("local_restrictions.root_boundaries", r.RootBoundaries)
	paths("local_restrictions.deny_paths", r.DenyPaths)
	paths("local_restrictions.readonly_paths", r.ReadonlyPaths)
	paths("local_restrictions.shells", r.Shells)
	errs.checkDenyNames("local_restrictions.deny_names", r.DenyNames, windows)
	tools("local_restrictions.deny_tools", r.DenyTools)
	tools("local_restrictions.ask_tools", r.AskTools)
	return errs.orNil()
}

// EffectiveFiles unions the managed deny/readonly lists with local restrictions,
// so the Hub cannot loosen what the host deployer set.
func EffectiveFiles(files FilesConfig, r *LocalRestrictions, windows bool) FilesConfig {
	if r == nil {
		return files
	}
	files.DenyNames = normalizeList(slices.Concat(files.DenyNames, r.DenyNames), windows, nil)
	files.DenyPaths = normalizeList(slices.Concat(files.DenyPaths, r.DenyPaths), windows, device.CleanHostPath)
	files.ReadonlyPaths = normalizeList(slices.Concat(files.ReadonlyPaths, r.ReadonlyPaths), windows, device.CleanHostPath)
	return files
}

// CheckManaged applies restrictions that depend only on the configuration text.
// The Agent repeats the check with resolved paths before installing anything.
func (r *LocalRestrictions) CheckManaged(m ManagedConfig) error {
	return r.CheckManagedForPlatform(m, "")
}

// CheckManagedForPlatform applies restrictions using the named Agent OS's
// case-folding contract when platform is known.
func (r *LocalRestrictions) CheckManagedForPlatform(m ManagedConfig, platform string) error {
	if r == nil {
		return nil
	}
	caseFold := m.windows() || device.CaseFoldPlatform(platform)
	var errs ValidationError
	if len(r.RootBoundaries) > 0 {
		within := func(path string) bool {
			clean := device.CleanHostPath(path)
			return slices.ContainsFunc(r.RootBoundaries, func(b string) bool {
				return device.PathWithinFold(device.CleanHostPath(b), clean, caseFold)
			})
		}
		if m.Workspace != "" && !within(m.Workspace) {
			errs.add("workspace", CodeOutsideBoundary, "workspace is outside local_restrictions.root_boundaries")
		}
		for i, root := range m.Files.AllowedRoots {
			if !within(root) {
				errs.add(fmt.Sprintf("files.allowed_roots[%d]", i), CodeOutsideBoundary, "outside local_restrictions.root_boundaries")
			}
		}
	}
	if m.Terminal.Shell != "" && !r.ShellAllowedForPlatform(m.Terminal.Shell, caseFold) {
		errs.add("terminal.shell", CodeShellDenied, "shell is not listed in local_restrictions.shells")
	}
	return errs.orNil()
}

// ShellAllowed reports whether a discovered shell path may be selected.
func (r *LocalRestrictions) ShellAllowed(path string) bool {
	return r.ShellAllowedForPlatform(path, device.CaseFoldPlatform(runtime.GOOS))
}

// ShellPathEqual compares shell paths using the Agent platform's path rules.
func ShellPathEqual(a, b string, caseFold bool) bool {
	a, b = device.CleanHostPath(a), device.CleanHostPath(b)
	return a == b || caseFold && strings.EqualFold(a, b)
}

// ShellAllowedForPlatform applies the restrictions using the Agent platform.
func (r *LocalRestrictions) ShellAllowedForPlatform(path string, caseFold bool) bool {
	return r == nil || len(r.Shells) == 0 || slices.ContainsFunc(r.Shells, func(s string) bool {
		return ShellPathEqual(s, path, caseFold)
	})
}

type hostRoot struct{ field, clean, real string }

// Both the configured paths and their resolved aliases must stay isolated.
func (r hostRoot) contains(other hostRoot) bool {
	return inside(r.real, other.real) || inside(r.clean, other.real) ||
		inside(r.real, other.clean) || inside(r.clean, other.clean)
}

// HostIsolation distinguishes capability files from Agent control paths.
// A path may occur in multiple lists. The strictest rule applies.
type HostIsolation struct {
	Capabilities []string // outside both workspace and file roots
	Isolated     []string // outside file roots, may be below a separate workspace
	Reserved     []string // neither workspace nor file roots may be inside
}

// ValidateHost checks a configuration against the local filesystem and restrictions.
func ValidateHost(m ManagedConfig, r *LocalRestrictions, paths HostIsolation) error {
	var errs ValidationError
	realWorkspace, err := resolveDirectory("workspace", m.Workspace)
	if err != nil {
		errs.add("workspace", CodeNotDirectory, err.Error())
		return errs
	}
	workspace := hostRoot{"workspace", filepath.Clean(m.Workspace), realWorkspace}
	roots := []hostRoot{workspace}
	if len(m.Files.AllowedRoots) > 0 {
		roots = roots[:0]
		for i, entry := range m.Files.AllowedRoots {
			field := fmt.Sprintf("files.allowed_roots[%d]", i)
			resolved, err := resolveDirectory("allowed_roots entry", entry)
			if err != nil {
				errs.add(field, CodeNotDirectory, err.Error())
				continue
			}
			roots = append(roots, hostRoot{field, filepath.Clean(entry), resolved})
		}
	}
	errs = append(errs, validateResolvedHost(workspace, roots, len(m.Files.AllowedRoots) > 0, r, paths)...)
	return errs.orNil()
}

// ValidatePinnedHost rechecks the directories selected by a prepared policy,
// without resolving them again through potentially changed path aliases.
func ValidatePinnedHost(workspace string, roots []string, r *LocalRestrictions, paths HostIsolation) error {
	w := hostRoot{"workspace", workspace, workspace}
	pinned := make([]hostRoot, len(roots))
	for i, root := range roots {
		pinned[i] = hostRoot{fmt.Sprintf("files.allowed_roots[%d]", i), root, root}
	}
	return validateResolvedHost(w, pinned, true, r, paths).orNil()
}

func validateResolvedHost(workspace hostRoot, roots []hostRoot, explicitRoots bool, r *LocalRestrictions, paths HostIsolation) ValidationError {
	var errs ValidationError
	if r != nil && len(r.RootBoundaries) > 0 {
		boundaries := make([]string, 0, 2*len(r.RootBoundaries))
		for _, b := range r.RootBoundaries {
			boundaries = append(boundaries, filepath.Clean(b))
			if resolved, err := filepath.EvalSymlinks(filepath.Clean(b)); err == nil {
				boundaries = append(boundaries, resolved)
			}
		}
		check := func(field, real string) {
			for _, b := range boundaries {
				if inside(b, real) {
					return
				}
			}
			errs.add(field, CodeOutsideBoundary, "outside local_restrictions.root_boundaries")
		}
		check("workspace", workspace.real)
		for _, rt := range roots {
			if rt.field != "workspace" {
				check(rt.field, rt.real)
			}
		}
	}
	checked := make(map[string]bool, max(len(paths.Isolated), len(paths.Capabilities)))
	check := func(path string, capability bool) {
		if checked[path] {
			return
		}
		checked[path] = true
		resolved, err := resolvedPath(path)
		if err != nil {
			errs.add("files.allowed_roots", CodeIsolatedPath, fmt.Sprintf("cannot resolve isolated path %q: %v", path, err))
			return
		}
		control := hostRoot{clean: filepath.Clean(path), real: resolved}
		if explicitRoots && capability && workspace.contains(control) {
			errs.add("workspace", CodeIsolatedPath, fmt.Sprintf("capability paths must be outside workspace: %q", path))
		} else if explicitRoots && control.contains(workspace) {
			errs.add("workspace", CodeIsolatedPath, fmt.Sprintf("workspace must be outside Agent control paths: %q", path))
		}
		for _, rt := range roots {
			if rt.contains(control) || control.contains(rt) {
				errs.add("files.allowed_roots", CodeIsolatedPath, fmt.Sprintf("isolated paths must be outside allowed_roots: %q", path))
				break
			}
		}
	}
	for _, path := range paths.Capabilities {
		check(path, true)
	}
	for _, path := range paths.Isolated {
		check(path, false)
	}
	for _, path := range paths.Reserved {
		if checked[path] {
			continue
		}
		resolved, err := resolvedPath(path)
		if err != nil {
			errs.add("workspace", CodeIsolatedPath, fmt.Sprintf("cannot resolve reserved path %q: %v", path, err))
			continue
		}
		control := hostRoot{clean: filepath.Clean(path), real: resolved}
		if control.contains(workspace) {
			errs.add("workspace", CodeIsolatedPath, fmt.Sprintf("workspace must be outside reserved path: %q", path))
		}
		for _, rt := range roots {
			if rt.field != "workspace" && control.contains(rt) {
				errs.add("files.allowed_roots", CodeIsolatedPath, fmt.Sprintf("allowed roots must be outside reserved path: %q", path))
				break
			}
		}
	}
	return errs
}
