//go:build linux || windows || darwin

// Package search implements filesystem search under an executor's file policy.
package search

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/keyedlock"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	maxReadBytes    = limits.TextReadBytes
	MaxContextLines = 5
)

// Engine uses the policy and search settings of one executor snapshot.
type Engine struct {
	policy   *fspolicy.Policy
	env      []string
	settings *searchSettings
	rgLock   keyedlock.Locker[struct{}]
	rgState  atomic.Pointer[rgProbeState]
	now      func() time.Time
	rgLocate func(context.Context, []string, func(string) bool) (string, error)
	rgCheck  func(context.Context, string, bool) (string, func(), error)
}

// New validates a snapshot's search settings. Invalid restored settings make
// searches fail closed until the next snapshot is installed.
func New(p *fspolicy.Policy, env []string, cfg config.SearchConfig, restoring bool) (*Engine, error) {
	if env == nil {
		// Never let a subprocess inherit an unfiltered host environment.
		env = defaultEnvironment()
	}
	e := &Engine{policy: p, env: slices.Clone(env), now: time.Now, rgLocate: trustedRG, rgCheck: checkedRGExecutable}
	settings, err := e.prepareSearchSettings(cfg, !restoring)
	if err != nil {
		if !restoring {
			return nil, err
		}
		settings = &searchSettings{err: fmt.Errorf("saved search configuration: %w", err)}
	}
	e.settings = settings
	return e, nil
}

func defaultEnvironment() []string {
	if runtime.GOOS != "windows" {
		return []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}
	}
	env := []string{} // A nil Cmd.Env would inherit the full process environment.
	for _, name := range []string{"SystemRoot", "WINDIR", "PATH", "PATHEXT", "COMSPEC"} {
		if value := os.Getenv(name); value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}

var (
	vcsSearchDirs          = []string{".git", ".hg", ".svn"}
	defaultSearchNoiseDirs = []string{".git", ".hg", ".svn", "node_modules", "target", "dist", "vendor", "__pycache__"}
)

type searchRoot struct {
	path fspolicy.Path
	file *os.File
	dir  *hostfs.Dir
	meta hostfs.FileMeta
}

func (r searchRoot) close() {
	if r.dir != nil {
		_ = r.dir.Close()
	} else {
		_ = r.file.Close()
	}
}

func (e *Engine) resolveSearchConfigPath(name string) (fspolicy.Path, error) {
	path, err := e.policy.Resolve(name)
	if err != nil {
		return path, err
	}
	return path, e.policy.CheckPrefix(path, false)
}

func (e *Engine) openRoot(name string) (searchRoot, error) {
	path, err := e.resolveSearchConfigPath(name)
	if err != nil {
		return searchRoot{}, err
	}
	dir, meta, err := e.policy.OpenDir(path)
	switch {
	case err == nil:
		if err := e.policy.CheckOpened(path, meta, dir.Path(), false); err != nil {
			_ = dir.Close()
			return searchRoot{}, err
		}
		return searchRoot{path: path, dir: dir, meta: meta}, nil
	case !errors.Is(err, hostfs.ErrNotDir):
		return searchRoot{}, err
	}
	file, meta, err := e.openResolvedFile(path)
	if err != nil {
		return searchRoot{}, err
	}
	return searchRoot{path: path, file: file, meta: meta}, nil
}

func (e *Engine) openFile(name string) (fspolicy.Path, *os.File, hostfs.FileMeta, error) {
	path, err := e.resolveSearchConfigPath(name)
	if err != nil {
		return path, nil, hostfs.FileMeta{}, err
	}
	f, meta, err := e.openResolvedFile(path)
	return path, f, meta, err
}

func (e *Engine) openResolvedFile(path fspolicy.Path) (*os.File, hostfs.FileMeta, error) {
	f, meta, finalPath, err := e.policy.OpenRead(path)
	if err != nil {
		return nil, hostfs.FileMeta{}, err
	}
	if err := e.policy.CheckOpened(path, meta, finalPath, false); err != nil {
		_ = f.Close()
		return nil, hostfs.FileMeta{}, err
	}
	return f, meta, nil
}

type FileResult = searchResult[string]
type ContentResult = searchResult[ContentMatch]

type searchResult[T any] struct {
	Matches        []T    `json:"matches"`
	Truncated      bool   `json:"truncated"`
	Skipped        int    `json:"skipped"`
	Engine         string `json:"engine"`
	FallbackReason string `json:"fallback_reason,omitempty"`
}

type resultCollector[T any] struct {
	searchResult[T]
	maxResults int
	remaining  int
}

func collect[T any](req searchRequest) resultCollector[T] {
	return resultCollector[T]{
		searchResult: searchResult[T]{Matches: []T{}},
		maxResults:   req.MaxResults,
		remaining:    req.OutputBudget,
	}
}

// add charges each match plus its JSON separator and reports whether it fit.
func (c *resultCollector[T]) add(match T, size int) bool {
	if len(c.Matches) >= c.maxResults || size+1 > c.remaining {
		c.Truncated = true
		return false
	}
	c.Matches = append(c.Matches, match)
	c.remaining -= size + 1
	return true
}

type ContentMatch struct {
	Path   string   `json:"path"`
	Line   int      `json:"line"`
	Text   string   `json:"text"`
	Before []string `json:"before,omitempty"`
	After  []string `json:"after,omitempty"`
}

type searchRequest struct {
	Root           searchRoot
	Pattern        string
	Glob           string
	Exclude        string
	ContextLines   int
	MaxResults     int
	OutputBudget   int
	IncludeIgnored bool
	Settings       *searchSettings
}

var errRGScopedIgnore = errors.New("rg search does not support scoped ignore_files or ignore_rules")

func (e *Engine) request(ctx context.Context, path, pattern, glob string, maxResults, outputBudget int, includeIgnored bool) (searchRequest, error) {
	if err := ctx.Err(); err != nil {
		return searchRequest{}, err
	}
	if e.settings.err != nil {
		return searchRequest{}, e.settings.err
	}
	root, err := e.openRoot(path)
	if err != nil {
		return searchRequest{}, err
	}
	var settings *searchSettings
	// Like list_directory, SearchConfig filters within policy and is skipped when include_ignored is true.
	if !includeIgnored {
		settings = e.settings.forSearch(root.path.Abs())
	}
	return searchRequest{
		Root: root, Pattern: pattern, Glob: glob, MaxResults: maxResults,
		OutputBudget: outputBudget, IncludeIgnored: includeIgnored, Settings: settings,
	}, nil
}

// Files finds matching files under a policy-checked path.
func (e *Engine) Files(ctx context.Context, path, pattern, exclude string, maxResults, outputBudget int, includeIgnored bool) (FileResult, error) {
	req, err := e.request(ctx, path, pattern, "", maxResults, outputBudget, includeIgnored)
	if err != nil {
		return FileResult{}, err
	}
	defer req.Root.close()
	req.Exclude = exclude
	if e.settings.engine == config.SearchEngineRG {
		if req.Settings != nil {
			return FileResult{}, errRGScopedIgnore
		}
		result, err := (rgBackend{e: e}).SearchFiles(ctx, req)
		result.Engine = config.SearchEngineRG
		return result, err
	}
	result, err := (nativeBackend{e: e}).SearchFiles(ctx, req)
	result.Engine = config.SearchEngineNative
	return result, err
}

// Content searches a policy-checked path for matching lines.
func (e *Engine) Content(ctx context.Context, path, pattern, glob string, contextLines, maxResults, outputBudget int, includeIgnored bool) (ContentResult, error) {
	req, err := e.request(ctx, path, pattern, glob, maxResults, outputBudget, includeIgnored)
	if err != nil {
		return ContentResult{}, err
	}
	defer req.Root.close()
	req.ContextLines = contextLines
	fallback := ""
	switch {
	case e.settings.engine == config.SearchEngineNative:
	case req.Settings != nil:
		if e.settings.engine == config.SearchEngineRG {
			return ContentResult{}, errRGScopedIgnore
		}
		fallback = "scoped_ignore"
	default:
		result, err := (rgBackend{e: e}).SearchContent(ctx, req)
		if err == nil {
			result.Engine = config.SearchEngineRG
			return result, nil
		}
		fallback = rgFallbackReason(err)
		if e.settings.engine == config.SearchEngineRG || fallback == "" {
			return ContentResult{}, err
		}
		if req.Root.dir != nil {
			// A failed rg batch may already have advanced the directory cursor.
			dir, _, err := req.Root.dir.Reopen()
			if err != nil {
				return ContentResult{}, err
			}
			defer dir.Close()
			req.Root.dir = dir
		}
	}
	result, err := (nativeBackend{e: e}).SearchContent(ctx, req)
	result.Engine, result.FallbackReason = config.SearchEngineNative, fallback
	return result, err
}

func openSearchFileNoFollow(dir *hostfs.Dir, name string, snap fspolicy.ProtectedSnapshot) (*os.File, hostfs.FileMeta, error) {
	f, meta, finalPath, err := dir.OpenFileReadNoFollow(name)
	if err != nil {
		return nil, hostfs.FileMeta{}, err
	}
	if !hostfs.SamePath(filepath.Join(dir.Path(), name), finalPath) {
		_ = f.Close()
		return nil, hostfs.FileMeta{}, hostfs.ErrIdentityChanged
	}
	if err := snap.Check(meta); err != nil {
		_ = f.Close()
		return nil, hostfs.FileMeta{}, err
	}
	return f, meta, nil
}

type globAlternative struct {
	pattern string
	parts   []string
}

type searchGlob struct {
	alternatives []globAlternative
	negate       bool
}

// ValidateGlob checks a search_files pattern/exclude or search_content glob,
// including bounded {a,b} brace expansion, at the tool argument boundary.
func ValidateGlob(pattern string, allowNegate bool) error {
	_, err := parseSearchGlob(pattern, allowNegate, false)
	return err
}

func expandSearchBraces(pattern string) ([]string, error) {
	maxBytes := max(len(pattern)*16, 256)
	escape := !globCaseInsensitive()
	alternatives := []string{""}
	var choices []string
	start, groups, groupStart, choiceStart := 0, 0, -1, 0
	inClass, classFirst := false, 0
	for i := 0; i < len(pattern); i++ {
		if escape && pattern[i] == '\\' {
			i++
			continue
		}
		if inClass {
			if pattern[i] == ']' && i > classFirst {
				inClass = false
			}
			continue
		}
		if pattern[i] == '[' {
			inClass = true
			classFirst = i + 1
			if classFirst < len(pattern) && pattern[classFirst] == '^' {
				classFirst++
			}
			continue
		}
		switch pattern[i] {
		case '{':
			groups++
			if groupStart >= 0 {
				return nil, errors.New("nested brace groups are not supported")
			}
			if groups > maxIgnoreBraceGroups {
				return nil, errors.New("too many brace groups")
			}
			groupStart, choiceStart = i, i+1
			choices = choices[:0]
		case ',', '}':
			if groupStart < 0 {
				if pattern[i] == '}' {
					return nil, errors.New("unmatched '}'")
				}
				continue
			}
			if choiceStart == i {
				return nil, errors.New("empty brace alternative")
			}
			choices = append(choices, pattern[choiceStart:i])
			if len(choices)*len(alternatives) > maxIgnoreAlternatives {
				return nil, errors.New("too many brace alternatives")
			}
			choiceStart = i + 1
			if pattern[i] == ',' {
				continue
			}
			var expanded []string
			budget := maxBytes
			for _, prefix := range alternatives {
				for _, choice := range choices {
					candidate := prefix + pattern[start:groupStart] + choice
					budget -= len(candidate)
					if budget < 0 {
						return nil, errors.New("brace expansion exceeds size limit")
					}
					expanded = append(expanded, candidate)
				}
			}
			alternatives, start, groupStart = expanded, i+1, -1
		}
	}
	if groupStart >= 0 {
		return nil, errors.New("unclosed '{'")
	}
	for i := range alternatives {
		alternatives[i] += pattern[start:]
		maxBytes -= len(alternatives[i])
		if maxBytes < 0 {
			return nil, errors.New("brace expansion exceeds size limit")
		}
	}
	return alternatives, nil
}

func parseSearchGlob(pattern string, allowNegate, forceNegate bool) (searchGlob, error) {
	if pattern == "" || len(pattern) > 1024 || strings.ContainsRune(pattern, 0) {
		return searchGlob{}, errors.New("glob must contain 1 to 1024 bytes without NUL")
	}
	body, negate := strings.CutPrefix(pattern, "!")
	if negate && !allowNegate {
		return searchGlob{}, errors.New("exclude must not start with '!'")
	}
	if forceNegate {
		negate = true
	}
	body = strings.TrimPrefix(body, "/")
	if body == "" {
		return searchGlob{}, errors.New("invalid glob: empty pattern")
	}
	expanded, err := expandSearchBraces(body)
	if err != nil {
		return searchGlob{}, fmt.Errorf("invalid glob: %w", err)
	}
	caseFold := globCaseInsensitive()
	alternatives := make([]globAlternative, 0, len(expanded))
	for _, alt := range expanded {
		alt = strings.TrimPrefix(alt, "/")
		if alt == "" {
			return searchGlob{}, errors.New("invalid glob: empty alternative")
		}
		if strings.Contains(alt, "/") {
			for seg := range strings.SplitSeq(alt, "/") {
				if _, err := filepath.Match(seg, ""); err != nil {
					return searchGlob{}, fmt.Errorf("invalid glob: %w", err)
				}
			}
			if caseFold {
				alt = strings.ToLower(alt)
			}
			alternatives = append(alternatives, globAlternative{pattern: alt, parts: strings.Split(alt, "/")})
			continue
		}
		if _, err := filepath.Match(alt, ""); err != nil {
			return searchGlob{}, fmt.Errorf("invalid glob: %w", err)
		}
		if caseFold {
			alt = strings.ToLower(alt)
		}
		alternatives = append(alternatives, globAlternative{pattern: alt})
	}
	return searchGlob{alternatives: alternatives, negate: negate}, nil
}

// Positive rg --glob rules override .gitignore. Filter positive patterns here
// instead, so adding *.go cannot accidentally include an ignored credential.
// Precondition: non-empty patterns were validated by ValidateGlob at the boundary.
func compileSearchGlob(pattern string) searchGlob {
	if pattern == "" {
		return searchGlob{}
	}
	glob, err := parseSearchGlob(pattern, true, false)
	if err != nil {
		panic(err)
	}
	return glob
}

func compileExcludeGlob(pattern string) searchGlob {
	glob, err := parseSearchGlob(pattern, false, true)
	if err != nil {
		panic(err)
	}
	return glob
}

func fileSearchSelection(req searchRequest) searchSelection {
	sel := searchSelection{glob: compileSearchGlob(req.Pattern), useGlob: true}
	if req.Exclude != "" {
		sel.exclude = compileExcludeGlob(req.Exclude)
		sel.useExclude = true
	}
	return sel
}

func (g searchGlob) matches(name string) bool {
	name = strings.TrimPrefix(filepath.ToSlash(name), "./")
	if globCaseInsensitive() {
		name = strings.ToLower(name)
	}
	var buffer [16]string
	var segments []string
	hasSegments := false
	base := ""
	matched := false
	for _, alt := range g.alternatives {
		if alt.parts == nil {
			if base == "" {
				base = filepath.Base(name)
			}
			if ok, _ := filepath.Match(alt.pattern, base); ok {
				matched = true
				break
			}
			continue
		}
		if !hasSegments {
			segments = buffer[:0]
			for segment := range strings.SplitSeq(name, "/") {
				segments = append(segments, segment)
			}
			hasSegments = true
		}
		if matchPathSegments(alt.parts, segments, filepath.Match, true) {
			matched = true
			break
		}
	}
	return matched != g.negate
}

func (g searchGlob) matchesSearch(rel string, root fspolicy.Path, isDir bool) bool {
	if isDir || rel == root.GlobRel {
		return g.matches(rel)
	}
	if g.negate {
		return g.matches(rel) && g.matches(root.GlobRel)
	}
	return g.matches(rel) || g.matches(root.GlobRel)
}

func searchJSONStringSize(s string) int {
	_, size := limits.JSONEscapedStringPrefix(s, math.MaxInt)
	return size
}

func (m ContentMatch) jsonSize() int {
	var digits [20]byte
	contextSize := func(key string, lines []string) int {
		if len(lines) == 0 {
			return 0
		}
		size := len(`,"":[]`) + len(key) + len(lines) - 1
		for _, line := range lines {
			size += searchJSONStringSize(line)
		}
		return size
	}
	return len(`{"line":,"path":,"text":}`) + len(strconv.AppendInt(digits[:0], int64(m.Line), 10)) +
		searchJSONStringSize(m.Path) + searchJSONStringSize(m.Text) +
		contextSize("before", m.Before) + contextSize("after", m.After)
}
