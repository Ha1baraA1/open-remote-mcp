//go:build linux || windows || darwin

package search

import (
	"context"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

var defaultListNoiseDirs = map[string]struct{}{
	".git":          {},
	".hg":           {},
	".svn":          {},
	".venv":         {},
	"venv":          {},
	"__pycache__":   {},
	".ruff_cache":   {},
	".pytest_cache": {},
	".mypy_cache":   {},
	".tox":          {},
	".nox":          {},
	"node_modules":  {},
	".next":         {},
	".nuxt":         {},
	".turbo":        {},
	".parcel-cache": {},
	"target":        {},
	"dist":          {},
	"vendor":        {},
	".cache":        {},
	".gradle":       {},
	".zig-cache":    {},
	"zig-out":       {},
}

func isListNoiseDir(name string) bool {
	if globCaseInsensitive() {
		name = strings.ToLower(name)
	}
	_, ok := defaultListNoiseDirs[name]
	return ok
}

func listIgnoreCandidates(names []string) *[3]bool {
	var candidates [3]bool
	caseInsensitive := globCaseInsensitive()
	for _, entryName := range names {
		if !strings.HasPrefix(entryName, ".") {
			continue
		}
		for i, name := range standardSearchIgnoreNames {
			if entryName == name || caseInsensitive && strings.EqualFold(entryName, name) {
				candidates[i] = true
				break
			}
		}
	}
	return &candidates
}

// ListIgnoreFilter evaluates directory descent pruning for list_directory
// using repository ignore files, default noise directories, and valid search
// ignore settings.
type ListIgnoreFilter struct {
	e        *Engine
	settings *searchSettings
	files    []configuredIgnoreFile
	snap     fspolicy.ProtectedSnapshot
}

// ListIgnoreScope is an immutable per-directory ignore state along one BFS
// branch. layers is always clipped so sibling branches never overwrite each
// other when appending a directory's own ignore layer.
type ListIgnoreScope struct {
	rootRel       string
	layers        []ignoreLayer
	parentIgnored bool
}

// NewListIgnoreFilter loads configured search ignore rules (when valid) and
// repository ignore files from the pinned root down to root.
func (e *Engine) NewListIgnoreFilter(
	ctx context.Context,
	root fspolicy.Path,
	rootMeta hostfs.FileMeta,
	snap fspolicy.ProtectedSnapshot,
) (*ListIgnoreFilter, ListIgnoreScope, error) {
	var settings *searchSettings
	// Engine.New always populates e.settings; invalid restored settings only
	// fail searches closed, so list_directory falls back to repo ignores.
	if e.settings.err == nil {
		settings = e.settings.forSearch(root.Abs())
	}
	ignores, err := e.loadSearchIgnores(root, settings)
	if err != nil {
		ignores = searchIgnores{stack: newIgnoreStack()}
	}
	if err := e.loadAncestorSearchIgnores(ctx, searchRoot{path: root, meta: rootMeta}, ignores, snap); err != nil {
		return nil, ListIgnoreScope{}, err
	}
	return &ListIgnoreFilter{
			e:        e,
			settings: ignores.settings,
			files:    ignores.files,
			snap:     snap,
		}, ListIgnoreScope{
			rootRel: ignores.stack.rootRel,
			layers:  slices.Clip(ignores.stack.layers),
		}, nil
}

func (f *ListIgnoreFilter) respectsIgnore(p fspolicy.Path) bool {
	return f.settings == nil || len(f.settings.ignoreRules) == 0 || f.settings.respectsIgnore(p.Abs())
}

func (f *ListIgnoreFilter) hasSkipDescendant(p fspolicy.Path) bool {
	return f.settings != nil && len(f.settings.ignoreRules) != 0 &&
		f.settings.hasIgnoreModeDescendant(p.Abs(), config.SearchIgnoreSkip)
}

func (f *ListIgnoreFilter) isDirIgnored(scope ListIgnoreScope, p fspolicy.Path, relSlash, name string) bool {
	abs := ""
	if f.settings != nil && len(f.settings.ignoreRules) != 0 {
		abs = p.Abs()
		if !f.settings.respectsIgnore(abs) {
			return false
		}
	}
	if scope.parentIgnored {
		return true
	}
	if abs == "" && len(f.files) != 0 {
		abs = p.Abs()
	}
	if matched, ignored := isIgnoredByConfiguredFiles(f.files, abs, name, true); matched {
		return ignored
	}
	return isIgnoredInLayers(scope.layers, scope.rootRel, globCaseInsensitive(), relSlash, name, true)
}

// EnterDir loads ignore files from dir when active and returns an immutable
// child scope for evaluating direct subdirectories. entryNames must contain
// the complete directory entry names for dir.
func (f *ListIgnoreFilter) EnterDir(
	scope ListIgnoreScope,
	dir *hostfs.Dir,
	dirPath fspolicy.Path,
	relSlash string,
	transitOnly bool,
	entryNames []string,
) ListIgnoreScope {
	if transitOnly || scope.parentIgnored || !f.respectsIgnore(dirPath) {
		return scope
	}
	baseRel := relFromPinnedRoot(scope.rootRel, relSlash)
	layer, ok := loadDirIgnoreLayer(dir, dirPath, baseRel, globCaseInsensitive(), f.e.policy, f.snap, listIgnoreCandidates(entryNames))
	if !ok {
		return scope
	}
	scope.layers = slices.Clip(append(scope.layers, layer))
	return scope
}

// ChildDir reports whether list_directory should descend into child and returns
// the immutable ignore scope and relative slash path for that child directory.
func (f *ListIgnoreFilter) ChildDir(
	scope ListIgnoreScope,
	child fspolicy.Path,
	childRelSlash, name string,
	parentTransit, childTransit bool,
) (bool, ListIgnoreScope, string) {
	if childTransit {
		next := scope
		next.parentIgnored = false
		return true, next, childRelSlash
	}
	if parentTransit {
		// Crossing out of a denied transit directory always lands on a nested
		// pinned root, so outer repository ignore layers do not apply inside it.
		scope = ListIgnoreScope{}
		childRelSlash = ""
	}
	pruned := isListNoiseDir(name) || f.isDirIgnored(scope, child, childRelSlash, name)
	if pruned && !f.hasSkipDescendant(child) {
		return false, ListIgnoreScope{}, ""
	}
	next := scope
	next.parentIgnored = pruned
	return true, next, childRelSlash
}
