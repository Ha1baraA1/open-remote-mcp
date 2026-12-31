//go:build linux || windows || darwin

// Package fspolicy constrains filesystem access to operator-selected directories.
package fspolicy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

type Config struct {
	Workspace     string
	AllowedRoots  []string
	DenyNames     []string
	DenyPaths     []string
	ReadonlyPaths []string
	// RequiredProtectedPaths are Agent control paths that are always denied.
	RequiredProtectedPaths []string
}

type root struct {
	alias string
	real  string
	dir   *hostfs.Dir
	id    hostfs.FileID
}

type Policy struct {
	workspace     string
	realWorkspace string
	roots         []root
	denied        map[string]struct{}
	deniedDisplay []string
	protected     []string
	readonly      []string
}

type Path struct {
	root    *root
	Rel     string
	Display string
	GlobRel string
}

// Abs returns the canonical absolute path below the pinned real root.
func (p Path) Abs() string {
	return filepath.Join(p.root.real, p.Rel)
}

// ErrorPath formats a path for diagnostics: workspace-relative inside the
// workspace (omitting the host workspace prefix) and canonical absolute for
// external allowed roots.
func (p *Policy) ErrorPath(path Path) string {
	abs := path.Abs()
	if rel, inside := CleanAbsRelative(p.realWorkspace, abs); inside {
		return rel
	}
	return abs
}

// PinnedRoot returns the allowed root that was selected for path.
func (p *Policy) PinnedRoot(path Path) Path {
	return p.makePath(path.root, ".", path.root.real)
}

func (p *Policy) makePath(root *root, rel, abs string) Path {
	globRel := rel
	if workspaceRel, inside := CleanAbsRelative(p.realWorkspace, abs); inside {
		globRel = workspaceRel
	}
	return Path{root: root, Rel: rel, Display: abs, GlobRel: globRel}
}

func normalizeCleanAbs(path string) string {
	path = filepath.Clean(path)
	if runtime.GOOS == "windows" && len(path) >= 2 && path[1] == ':' && path[0] >= 'a' && path[0] <= 'z' {
		path = string(path[0]-'a'+'A') + path[1:]
	}
	return path
}

func validateAbsoluteConfigPath(field, path string) error {
	if runtime.GOOS == "windows" && !device.IsWindowsHostPath(path) {
		return fmt.Errorf("%s must be a local drive-qualified absolute path: %q", field, path)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be an absolute path: %q", field, path)
	}
	if err := hostfs.ValidateRawPath(path); err != nil {
		return fmt.Errorf("%s %q: %w", field, path, err)
	}
	return nil
}

func validateComponent(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, string(os.PathSeparator)+"\x00") ||
		(runtime.GOOS == "windows" && strings.ContainsAny(name, "/:")) {
		return errors.New("expected a single path component")
	}
	return nil
}

func hasRemoteTempPrefix(part string) bool {
	const prefix = ".remote-mcp-"
	return len(part) >= len(prefix) && hostfs.SamePath(part[:len(prefix)], prefix)
}

func containedCleanAbs(base, name string) bool {
	_, ok := CleanAbsRelative(base, name)
	return ok
}

// CleanAbsRelative returns the suffix when name is base or a descendant of
// base. Both inputs must already be clean absolute paths. Unlike filepath.Rel,
// this does not construct a relative path for unrelated paths or validate the
// suffix as a local path.
func CleanAbsRelative(base, name string) (string, bool) {
	if base == name {
		return ".", true
	}
	if len(base) > 0 && len(name) > len(base) {
		end := len(base)
		if (base[end-1] == os.PathSeparator || name[end] == os.PathSeparator) && hostfs.SamePath(base, name[:end]) {
			if base[end-1] != os.PathSeparator {
				end++
			}
			if end < len(name) {
				return name[end:], true
			}
		}
	}
	if runtime.GOOS == "windows" {
		return device.WindowsRelative(base, name)
	}
	if runtime.GOOS == "darwin" {
		return device.POSIXRelativeFold(base, name)
	}
	return "", false
}

func New(cfg Config) (_ *Policy, err error) {
	if err := validateAbsoluteConfigPath("workspace", cfg.Workspace); err != nil {
		return nil, err
	}
	workspace := normalizeCleanAbs(cfg.Workspace)
	real, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	real = normalizeCleanAbs(real)
	if err := validateAbsoluteConfigPath("workspace", real); err != nil {
		return nil, err
	}
	info, err := hostfs.StatNoFollow(real)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	if !info.IsDir || info.IsReparse {
		return nil, errors.New("workspace must be an existing directory")
	}

	p := &Policy{workspace: workspace, realWorkspace: real, denied: make(map[string]struct{})}
	for _, name := range cfg.DenyNames {
		if err := validateComponent(name); err != nil {
			return nil, fmt.Errorf("invalid denied name %q", name)
		}
		key := hostfs.CanonicalKey(name)
		if _, exists := p.denied[key]; !exists {
			p.denied[key] = struct{}{}
			p.deniedDisplay = append(p.deniedDisplay, name)
		}
	}
	sort.Strings(p.deniedDisplay)

	allowedRoots := cfg.AllowedRoots
	if len(allowedRoots) == 0 {
		allowedRoots = []string{workspace}
	}
	defer func() {
		if err != nil {
			p.Close()
		}
	}()
	for _, allowed := range allowedRoots {
		if err := validateAbsoluteConfigPath("allowed root", allowed); err != nil {
			return nil, err
		}
		allowed = normalizeCleanAbs(allowed)
		resolved, err := filepath.EvalSymlinks(allowed)
		if err != nil {
			return nil, fmt.Errorf("allowed root %q: %w", allowed, err)
		}
		resolved = normalizeCleanAbs(resolved)
		if err := validateAbsoluteConfigPath("allowed root", resolved); err != nil {
			return nil, err
		}
		dir, err := hostfs.OpenDirNoFollow(resolved)
		if err != nil {
			return nil, fmt.Errorf("allowed root %q: %w", allowed, err)
		}
		meta, err := dir.Stat()
		if err == nil && !meta.ID.Valid() {
			err = errors.New("directory has no file identity")
		}
		if err != nil {
			dir.Close()
			return nil, fmt.Errorf("allowed root %q: %w", allowed, err)
		}
		p.roots = append(p.roots, root{alias: allowed, real: resolved, dir: dir, id: meta.ID})
	}
	p.protected, err = p.normalizeProtectedPaths(slices.Concat(cfg.RequiredProtectedPaths, cfg.DenyPaths))
	if err != nil {
		return nil, err
	}
	p.readonly, err = p.normalizeProtectedPaths(cfg.ReadonlyPaths)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Policy) normalizeProtectedPaths(names []string) ([]string, error) {
	var paths []string
	seen := make(map[string]struct{}, len(names)*2)
	add := func(path string) {
		key := hostfs.CanonicalKey(path)
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			paths = append(paths, path)
		}
	}
	for _, name := range names {
		if err := validateAbsoluteConfigPath("protected path", name); err != nil {
			return nil, err
		}
		name = normalizeCleanAbs(name)
		resolved, err := hostfs.ResolvePath(name, hostfs.StatNoFollow)
		if err != nil {
			return nil, fmt.Errorf("protected path %q: %w", name, err)
		}
		add(name)
		add(normalizeCleanAbs(resolved))
		if rel, ok := CleanAbsRelative(p.workspace, name); ok {
			add(filepath.Join(p.realWorkspace, rel))
		}
		// The tool's pinned root may differ from the root alias on disk.
		if pinned, err := p.Resolve(name); err == nil {
			add(pinned.Abs())
		}
	}
	return paths, nil
}

// InsideAllowedRoots reports whether an absolute path is covered by any pinned root.
func (p *Policy) InsideAllowedRoots(path string) bool {
	path = normalizeCleanAbs(path)
	for _, r := range p.roots {
		if containedCleanAbs(r.alias, path) || containedCleanAbs(r.real, path) {
			return true
		}
	}
	return false
}

// OverlapsAllowedRoots reports whether an absolute path and a pinned root
// contain one another, considering both the configured alias and real root.
func (p *Policy) OverlapsAllowedRoots(path string) bool {
	path = normalizeCleanAbs(path)
	for _, r := range p.roots {
		if containedCleanAbs(r.alias, path) || containedCleanAbs(path, r.alias) ||
			containedCleanAbs(r.real, path) || containedCleanAbs(path, r.real) {
			return true
		}
	}
	return false
}

// ConflictsWithIsolatedPath includes the working directory in the isolation
// check even when file tools use a different set of roots.
func (p *Policy) ConflictsWithIsolatedPath(path string) bool {
	path = normalizeCleanAbs(path)
	return p.OverlapsAllowedRoots(path) || containedCleanAbs(path, p.workspace) || containedCleanAbs(path, p.realWorkspace)
}

// PinnedPaths returns the resolved workspace and file roots selected by this policy.
func (p *Policy) PinnedPaths() (string, []string) {
	roots := make([]string, len(p.roots))
	for i, root := range p.roots {
		roots[i] = root.real
	}
	return p.realWorkspace, roots
}

func (p *Policy) Close() error {
	var errs []error
	for _, r := range p.roots {
		if err := r.dir.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (p *Policy) deniedPath(name string) bool {
	for part := range strings.SplitSeq(filepath.Clean(name), string(os.PathSeparator)) {
		if hasRemoteTempPrefix(part) {
			return true
		}
		if _, ok := p.denied[hostfs.CanonicalKey(part)]; ok {
			return true
		}
	}
	return false
}

// ReportedAllowedRoots describes the pinned canonical roots in configuration order.
// A single workspace root is implicit in the device protocol unless the configured
// workspace (retained as the alias in device inventory) resolves to a different
// canonical path, in which case exposing [p.realWorkspace] keeps returned canonical
// Path.Display values aligned with advertised allowed_roots.
func (p *Policy) ReportedAllowedRoots() []string {
	var roots []string
	seen := make(map[string]bool)
	for _, r := range p.roots {
		key := hostfs.CanonicalKey(r.real)
		if !seen[key] {
			seen[key] = true
			roots = append(roots, r.real)
		}
	}
	if len(roots) == 1 && hostfs.SamePath(roots[0], p.workspace) {
		return nil
	}
	return roots
}

func pathDepth(rel string) int {
	if rel == "." {
		return 0
	}
	return strings.Count(rel, string(os.PathSeparator)) + 1
}

func (p *Policy) Resolve(name string) (Path, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return Path{}, errors.New("path is required")
	}
	if len(name) > 4096 {
		return Path{}, errors.New("path exceeds 4096 bytes")
	}
	if err := hostfs.ValidateRawPath(name); err != nil {
		return Path{}, err
	}
	relative := !filepath.IsAbs(name)
	if relative {
		rel := filepath.Clean(name)
		if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return Path{}, errors.New("path is outside workspace")
		}
		name = filepath.Join(p.workspace, rel)
	}
	name = normalizeCleanAbs(name)
	var workspacePath string
	if workspaceRel, ok := CleanAbsRelative(p.workspace, name); ok {
		workspacePath = filepath.Join(p.realWorkspace, workspaceRel)
	}

	// Compare the number of remaining components, not the byte length of a
	// prefix: an alias and its real path can have different depths.
	var selected *root
	var rel string
	bestDepth := int(^uint(0) >> 1)
	match := func(candidate string, workspaceAlias bool) {
		for i := range p.roots {
			r := &p.roots[i]
			for _, prefix := range []string{r.alias, r.real} {
				suffix, ok := CleanAbsRelative(prefix, candidate)
				if !ok {
					continue
				}
				// An ancestor of the workspace alias can contain a symlink at
				// the workspace itself. Match that ancestor only when its
				// pinned path actually denotes the canonical workspace path.
				if workspaceAlias && containedCleanAbs(prefix, p.workspace) && !hostfs.SamePath(filepath.Join(r.real, suffix), workspacePath) {
					continue
				}
				if depth := pathDepth(suffix); depth < bestDepth {
					selected, rel, bestDepth = r, suffix, depth
				}
			}
		}
	}
	if workspacePath != "" {
		match(workspacePath, false)
	}
	match(name, workspacePath != "")
	if selected == nil {
		if relative {
			return Path{}, fmt.Errorf("relative path resolved against workspace to %q is outside allowed roots; pass an absolute path inside an allowed root", workspacePath)
		}
		return Path{}, errors.New("path is outside allowed roots")
	}
	// A root alias may lead to a real path with a more specific configured
	// root. Reconsider that path until the most specific root is selected.
	for {
		previous := bestDepth
		match(filepath.Join(selected.real, rel), false)
		if bestDepth == previous {
			break
		}
	}
	if p.deniedPath(rel) {
		return Path{}, errors.New("path contains a denied name")
	}
	abs := filepath.Join(selected.real, rel)
	if relative && !containedCleanAbs(p.realWorkspace, abs) {
		return Path{}, errors.New("path is outside workspace")
	}
	return p.makePath(selected, rel, abs), nil
}

// DeniedNames returns a stable copy for external search exclusion rules.
func (p *Policy) DeniedNames() []string {
	return append([]string(nil), p.deniedDisplay...)
}

// SearchExclusions returns names that ripgrep can exclude for an entire walk.
// A nested allowed root may make an otherwise denied component accessible, so
// those names must instead be checked on every result by Resolve.
func (p *Policy) SearchExclusions(path Path) ([]string, bool) {
	base := path.Abs()
	exceptions := make(map[string]bool)
	remoteException := false
	for _, r := range p.roots {
		rel, ok := CleanAbsRelative(base, r.real)
		if !ok || rel == "." {
			continue
		}
		for part := range strings.SplitSeq(rel, string(os.PathSeparator)) {
			key := hostfs.CanonicalKey(part)
			if _, denied := p.denied[key]; denied {
				exceptions[key] = true
			}
			if hasRemoteTempPrefix(part) {
				remoteException = true
			}
		}
	}
	var names []string
	for _, name := range p.deniedDisplay {
		if !exceptions[hostfs.CanonicalKey(name)] {
			names = append(names, name)
		}
	}
	return names, !remoteException
}

// CheckPrefix rejects every access below a denied path and, for
// mutations, changes below or to an ancestor of a denied or read-only path.
func (p *Policy) CheckPrefix(path Path, mutation bool) error {
	return p.checkPrefix(path.Abs(), mutation)
}

// CheckMove checks both endpoints before any destination directories are created.
func (p *Policy) CheckMove(src, dst Path) error {
	if err := p.CheckPrefix(src, true); err != nil {
		return err
	}
	if err := p.CheckPrefix(dst, true); err != nil {
		return err
	}
	from, to := src.Abs(), dst.Abs()
	if hostfs.SamePath(from, to) {
		return errors.New("source and destination are the same path. For case-only renames, move via an intermediate name")
	}
	if containedCleanAbs(from, to) {
		return errors.New("destination is inside the source")
	}
	if containedCleanAbs(from, p.workspace) || containedCleanAbs(from, p.realWorkspace) {
		return errors.New("cannot move the workspace or its ancestor")
	}
	for _, root := range p.roots {
		if containedCleanAbs(from, root.alias) || containedCleanAbs(from, root.real) {
			return errors.New("cannot move an allowed root or its ancestor")
		}
	}
	return nil
}

func (p *Policy) checkPrefix(abs string, mutation bool) error {
	for _, protected := range p.protected {
		if containedCleanAbs(protected, abs) || (mutation && containedCleanAbs(abs, protected)) {
			return errors.New("path is protected")
		}
	}
	if mutation {
		for _, readonly := range p.readonly {
			if containedCleanAbs(readonly, abs) || containedCleanAbs(abs, readonly) {
				return errors.New("path is read-only")
			}
		}
	}
	return nil
}

// Child resolves a single direct child component below an already validated
// directory Path without repeating full-path resolution. It honors protected
// prefixes, denied names, and nested allowed roots. When transitOnly is true,
// the child is inside a denied directory that is a strict ancestor of a more
// specific nested allowed root; callers may descend to reach that root but must
// not expose files in the transit directory itself.
func (p *Policy) Child(parent Path, name string) (child Path, transitOnly bool, err error) {
	if err := validateComponent(name); err != nil {
		return Path{}, false, err
	}
	if err := hostfs.ValidateRawPath(name); err != nil {
		return Path{}, false, err
	}
	parentAbs := parent.Abs()
	abs := filepath.Join(parentAbs, name)
	if err := p.checkPrefix(abs, false); err != nil {
		return Path{}, false, err
	}
	selected := parent.root
	rel := name
	if parent.Rel != "." {
		rel = filepath.Join(parent.Rel, name)
	}
	if len(p.roots) > 1 {
		for i := range p.roots {
			r := &p.roots[i]
			if hostfs.SamePath(r.real, abs) {
				selected = r
				rel = "."
				break
			}
		}
	}
	if p.deniedPath(rel) {
		transitOnly = slices.ContainsFunc(p.roots, func(r root) bool {
			return containedCleanAbs(abs, r.real) && !hostfs.SamePath(abs, r.real)
		})
		if !transitOnly {
			return Path{}, false, errors.New("path contains a denied name")
		}
	}
	return p.makePath(selected, rel, abs), transitOnly, nil
}
