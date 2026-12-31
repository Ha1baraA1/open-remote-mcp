//go:build linux || windows || darwin

package search

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
)

type searchSettings struct {
	engine      string
	ignoreFiles []searchIgnoreFile
	ignoreRules []config.SearchIgnoreRule
	err         error
}

type searchIgnoreFile struct {
	root string
	path string
}

func (e *Engine) prepareSearchSettings(cfg config.SearchConfig, verifyPaths bool) (*searchSettings, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	settings := &searchSettings{engine: cfg.Engine}
	if settings.engine == "" {
		settings.engine = config.SearchEngineAuto
	}
	var totalIgnoreBytes int
	for _, file := range cfg.IgnoreFiles {
		root, err := e.searchDirectory(file.Root, verifyPaths)
		if err != nil {
			return nil, fmt.Errorf("search ignore_files root: %w", err)
		}
		rel := filepath.Clean(file.File)
		if rel == "." || !filepath.IsLocal(rel) {
			return nil, errors.New("search ignore_files must specify files below their roots")
		}
		name := filepath.Join(root, rel)
		if _, err := e.resolveSearchConfigPath(name); err != nil {
			return nil, err
		}
		if verifyPaths {
			data, err := e.readSearchIgnoreFile(name)
			if err != nil {
				return nil, err
			}
			totalIgnoreBytes += len(data)
			if totalIgnoreBytes > maxIgnoreFileBytes {
				return nil, errors.New("combined search ignore_files exceed 256 KiB")
			}
		}
		settings.ignoreFiles = append(settings.ignoreFiles, searchIgnoreFile{root: root, path: name})
	}
	for _, rule := range cfg.IgnoreRules {
		dir, err := e.searchDirectory(rule.Path, verifyPaths)
		if err != nil {
			return nil, fmt.Errorf("search ignore_rules path: %w", err)
		}
		for _, previous := range settings.ignoreRules {
			if rel, err := filepath.Rel(previous.Path, dir); err == nil && rel == "." {
				return nil, errors.New("search ignore_rules must resolve to distinct paths")
			}
		}
		settings.ignoreRules = append(settings.ignoreRules, config.SearchIgnoreRule{Path: dir, Mode: rule.Mode})
	}
	slices.SortFunc(settings.ignoreRules, func(a, b config.SearchIgnoreRule) int {
		return searchPathDepth(b.Path) - searchPathDepth(a.Path)
	})
	return settings, nil
}

func searchPathDepth(path string) int {
	// Case-folded path components can have different byte lengths on Windows.
	depth := strings.Count(path, string(filepath.Separator))
	if len(path) > 0 && path[len(path)-1] != filepath.Separator {
		depth++
	}
	return depth
}

func (e *Engine) searchDirectory(name string, verify bool) (string, error) {
	p, err := e.resolveSearchConfigPath(name)
	if err != nil {
		return "", err
	}
	if !verify {
		return p.Abs(), nil
	}
	dir, meta, err := e.policy.OpenDir(p)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	if err := e.policy.CheckOpened(p, meta, dir.Path(), false); err != nil {
		return "", err
	}
	return p.Abs(), nil
}

func (e *Engine) readSearchIgnoreFile(name string) ([]byte, error) {
	_, f, meta, err := e.openFile(name)
	if err != nil {
		return nil, fmt.Errorf("open search ignore file: %w", err)
	}
	defer f.Close()
	if meta.Size > maxIgnoreFileBytes {
		return nil, errors.New("search ignore file exceeds 256 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxIgnoreFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read search ignore file: %w", err)
	}
	if len(data) > maxIgnoreFileBytes {
		return nil, errors.New("search ignore file exceeds 256 KiB")
	}
	return data, nil
}

func searchPathRelative(base, name string) (string, bool) {
	// Search scopes are clean absolute paths. Keep IsLocal for Windows device
	// names even when their path is a descendant.
	if rel, ok := fspolicy.CleanAbsRelative(base, name); ok {
		return rel, filepath.IsLocal(rel)
	}
	// Keep the relative result even for paths outside the scope.
	rel, err := filepath.Rel(base, name)
	return rel, err == nil && filepath.IsLocal(rel)
}

func searchPathsOverlap(a, b string) bool {
	if _, ok := searchPathRelative(a, b); ok {
		return true
	}
	_, ok := searchPathRelative(b, a)
	return ok
}

// forSearch returns the scoped settings only for queries that can encounter
// them. Mixed ignore modes cannot be expressed in one ripgrep invocation.
func (s *searchSettings) forSearch(root string) *searchSettings {
	for _, rule := range s.ignoreRules {
		if searchPathsOverlap(root, rule.Path) {
			return s
		}
	}
	for _, file := range s.ignoreFiles {
		if searchPathsOverlap(root, file.root) {
			return s
		}
	}
	return nil
}

func (s *searchSettings) respectsIgnore(abs string) bool {
	for _, rule := range s.ignoreRules {
		if _, ok := searchPathRelative(rule.Path, abs); ok {
			return rule.Mode == config.SearchIgnoreRespect
		}
	}
	return true
}

func (s *searchSettings) hasIgnoreModeDescendant(abs, mode string) bool {
	for _, rule := range s.ignoreRules {
		if rule.Mode != mode {
			continue
		}
		rel, ok := searchPathRelative(abs, rule.Path)
		if ok && rel != "." {
			return true
		}
	}
	return false
}

type configuredIgnoreFile struct {
	root  string
	rules []ignoreRule
}

type searchIgnores struct {
	stack    *ignoreStack
	settings *searchSettings
	files    []configuredIgnoreFile
}

func (e *Engine) loadSearchIgnores(root fspolicy.Path, settings *searchSettings) (searchIgnores, error) {
	ignores := searchIgnores{stack: newIgnoreStack(), settings: settings}
	if settings == nil {
		return ignores, nil
	}
	rootPath := root.Abs()
	var totalIgnoreBytes int
	for _, file := range settings.ignoreFiles {
		scope := file.root
		if _, ok := searchPathRelative(file.root, rootPath); ok {
			scope = rootPath
		} else if _, ok := searchPathRelative(rootPath, file.root); !ok {
			continue
		}
		if !settings.respectsIgnore(scope) && !settings.hasIgnoreModeDescendant(scope, config.SearchIgnoreRespect) {
			continue
		}
		data, err := e.readSearchIgnoreFile(file.path)
		if err != nil {
			return searchIgnores{}, err
		}
		totalIgnoreBytes += len(data)
		if totalIgnoreBytes > maxIgnoreFileBytes {
			return searchIgnores{}, errors.New("combined search ignore_files exceed 256 KiB")
		}
		ignores.files = append(ignores.files, configuredIgnoreFile{
			root: file.root, rules: parseIgnoreRules(data, globCaseInsensitive()),
		})
	}
	return ignores, nil
}

func (s searchIgnores) respectsIgnore(p fspolicy.Path) bool {
	return s.settings == nil || len(s.settings.ignoreRules) == 0 || s.settings.respectsIgnore(p.Abs())
}

// An ignored parent can only be traversed to reach a configured skip scope.
func (s searchIgnores) hasSkipDescendant(p fspolicy.Path) bool {
	return s.settings != nil && len(s.settings.ignoreRules) != 0 && s.settings.hasIgnoreModeDescendant(p.Abs(), config.SearchIgnoreSkip)
}

func isIgnoredByConfiguredFiles(files []configuredIgnoreFile, abs, base string, isDir bool) (matched, ignored bool) {
	for i := len(files) - 1; i >= 0; i-- {
		file := &files[i]
		suffix, ok := searchPathRelative(file.root, abs)
		if !ok || suffix == "." {
			continue
		}
		suffix = filepath.ToSlash(suffix)
		name := base
		if globCaseInsensitive() {
			suffix, name = strings.ToLower(suffix), strings.ToLower(name)
		}
		target := ignoreMatchPath{rel: suffix, baseName: name}
		for j := len(file.rules) - 1; j >= 0; j-- {
			rule := &file.rules[j]
			if (!rule.dirOnly || isDir) && rule.matchPath(&target, 0, 0) {
				return true, !rule.negated
			}
		}
	}
	return false, false
}

func (s searchIgnores) isIgnored(p fspolicy.Path, rel, base string, isDir, parentIgnored bool) bool {
	abs := ""
	if s.settings != nil && len(s.settings.ignoreRules) != 0 {
		abs = p.Abs()
		if !s.settings.respectsIgnore(abs) {
			return false
		}
	}
	if parentIgnored {
		return true
	}
	if abs == "" && len(s.files) != 0 {
		abs = p.Abs()
	}
	if matched, ignored := isIgnoredByConfiguredFiles(s.files, abs, base, isDir); matched {
		return ignored
	}
	return s.stack.isIgnored(rel, base, isDir)
}
