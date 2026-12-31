//go:build linux || windows || darwin

package search

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

const maxIgnoreFileBytes = 256 << 10

var standardSearchIgnoreNames = [...]string{".rgignore", ".ignore", ".gitignore"}

// Brace expansion is deliberately bounded, both in count and in total size.
const (
	maxIgnoreAlternatives = 128
	maxIgnoreBraceGroups  = 64
)

type ignoreRule struct {
	negated  bool
	dirOnly  bool
	patterns []ignorePattern
}

type ignorePattern struct {
	anchored bool
	pattern  string
	parts    []string
}

type ignoreLayer struct {
	baseRel      string          // slash-separated path relative to the stack's root
	baseSegments int             // number of path segments in baseRel
	rules        [3][]ignoreRule // .rgignore, .ignore, .gitignore, in precedence order
}

type ignoreStack struct {
	caseInsensitive bool
	rootRel         string // search root relative to the pinned root when ancestor rules exist
	layers          []ignoreLayer
}

func newIgnoreStack() *ignoreStack {
	return &ignoreStack{caseInsensitive: globCaseInsensitive()}
}

func relFromPinnedRoot(rootRel, rel string) string {
	if rootRel == "" {
		return rel
	}
	if rel == "" {
		return rootRel
	}
	return rootRel + "/" + rel
}

func (s *ignoreStack) relFromPinnedRoot(rel string) string {
	return relFromPinnedRoot(s.rootRel, rel)
}

func (e *Engine) loadAncestorSearchIgnores(
	ctx context.Context, search searchRoot, ignores searchIgnores, snap fspolicy.ProtectedSnapshot,
) error {
	root := search.path
	if root.Rel == "." || !ignores.respectsIgnore(root) &&
		!ignores.settings.hasIgnoreModeDescendant(root.Abs(), config.SearchIgnoreRespect) {
		return nil
	}

	// Follow the path from its pinned root, releasing each ancestor as we descend.
	ancestor := e.policy.PinnedRoot(root)
	dir, ancestorMeta, err := e.policy.OpenDir(ancestor)
	if err != nil {
		return fmt.Errorf("open ancestor search directory: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := e.policy.CheckOpened(ancestor, ancestorMeta, dir.Path(), false); err != nil {
		return err
	}

	rel, remaining := "", root.Rel
	transitOnly := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !transitOnly && ignores.respectsIgnore(ancestor) {
			ignores.stack.pushDir(dir, ancestor, rel, e.policy, snap)
		}
		name, rest, more := strings.Cut(remaining, string(filepath.Separator))
		child, childTransit, err := e.policy.Child(ancestor, name)
		if err != nil {
			return fmt.Errorf("resolve ancestor search directory: %w", err)
		}
		next, nextMeta, err := dir.OpenDirNoFollow(name)
		if err != nil {
			return fmt.Errorf("open ancestor search directory: %w", err)
		}
		_ = dir.Close()
		dir = next
		if !childTransit {
			if err := e.policy.CheckOpened(child, nextMeta, dir.Path(), false); err != nil {
				return err
			}
		}
		if !more {
			if nextMeta.ID != search.meta.ID {
				return errors.New("search root changed while loading ancestor ignore files")
			}
			if len(ignores.stack.layers) > 0 {
				ignores.stack.rootRel = filepath.ToSlash(root.Rel)
			}
			return nil
		}
		if rel == "" {
			rel = name
		} else {
			rel += "/" + name
		}
		ancestor, transitOnly, remaining = child, childTransit, rest
	}
}

func (s *ignoreStack) pushDir(dir *hostfs.Dir, dirPath fspolicy.Path, baseRel string, p *fspolicy.Policy, snap fspolicy.ProtectedSnapshot) bool {
	return s.pushDirWithCandidates(dir, dirPath, baseRel, p, snap, nil)
}

func loadDirIgnoreLayer(
	dir *hostfs.Dir,
	dirPath fspolicy.Path,
	baseRel string,
	caseInsensitive bool,
	p *fspolicy.Policy,
	snap fspolicy.ProtectedSnapshot,
	candidates *[3]bool,
) (ignoreLayer, bool) {
	var rules [3][]ignoreRule
	hasRules := false
	for i, name := range standardSearchIgnoreNames {
		if candidates != nil && !candidates[i] {
			continue
		}
		ignorePath, transitOnly, err := p.Child(dirPath, name)
		if err != nil || transitOnly {
			continue
		}
		f, meta, err := openSearchFileNoFollow(dir, name, snap)
		if err != nil {
			continue
		}
		if meta.Size <= maxIgnoreFileBytes && p.CheckLiveProtected(ignorePath, meta) == nil {
			data, readErr := io.ReadAll(io.LimitReader(f, maxIgnoreFileBytes+1))
			if readErr == nil && len(data) <= maxIgnoreFileBytes {
				rules[i] = parseIgnoreRules(data, caseInsensitive)
				hasRules = hasRules || len(rules[i]) > 0
			}
		}
		_ = f.Close()
	}
	if !hasRules {
		return ignoreLayer{}, false
	}
	if caseInsensitive {
		baseRel = strings.ToLower(baseRel)
	}
	baseSegments := 0
	if baseRel != "" {
		baseSegments = strings.Count(baseRel, "/") + 1
	}
	return ignoreLayer{baseRel: baseRel, baseSegments: baseSegments, rules: rules}, true
}

// A nil candidate set means the directory contents are unknown, so all names
// must be tried. A non-nil set is indexed by standardSearchIgnoreNames.
func (s *ignoreStack) pushDirWithCandidates(dir *hostfs.Dir, dirPath fspolicy.Path, baseRel string, p *fspolicy.Policy, snap fspolicy.ProtectedSnapshot, candidates *[3]bool) bool {
	layer, ok := loadDirIgnoreLayer(dir, dirPath, s.relFromPinnedRoot(baseRel), s.caseInsensitive, p, snap, candidates)
	if !ok {
		return false
	}
	s.layers = append(s.layers, layer)
	return true
}

func (s *ignoreStack) pop() {
	if len(s.layers) > 0 {
		s.layers = s.layers[:len(s.layers)-1]
	}
}

func (s *ignoreStack) isIgnored(relSlash, baseName string, isDir bool) bool {
	return isIgnoredInLayers(s.layers, s.rootRel, s.caseInsensitive, relSlash, baseName, isDir)
}

func isIgnoredInLayers(layers []ignoreLayer, rootRel string, caseInsensitive bool, relSlash, baseName string, isDir bool) bool {
	if len(layers) == 0 {
		return false
	}
	target := ignoreMatchPath{rel: relFromPinnedRoot(rootRel, relSlash), baseName: baseName}
	if caseInsensitive {
		target.rel = strings.ToLower(target.rel)
		target.baseName = strings.ToLower(target.baseName)
	}
	// Source precedence is stronger than directory depth. Within a source,
	// the nearest directory and then the last rule in the file wins.
	for source := 0; source < 3; source++ {
		for i := len(layers) - 1; i >= 0; i-- {
			layer := &layers[i]
			offset := 0
			if layer.baseRel != "" {
				if len(target.rel) <= len(layer.baseRel) || !strings.HasPrefix(target.rel, layer.baseRel) || target.rel[len(layer.baseRel)] != '/' {
					continue
				}
				offset = len(layer.baseRel) + 1
			}
			for j := len(layer.rules[source]) - 1; j >= 0; j-- {
				rule := &layer.rules[source][j]
				if rule.dirOnly && !isDir {
					continue
				}
				if rule.matchPath(&target, offset, layer.baseSegments) {
					return !rule.negated
				}
			}
		}
	}
	return false
}

func parseIgnoreRules(data []byte, caseInsensitive bool) []ignoreRule {
	var rules []ignoreRule
	for raw := range bytes.SplitSeq(data, []byte{'\n'}) {
		line := trimIgnoreTrailingSpaces(strings.TrimSuffix(string(raw), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line, negated := strings.CutPrefix(line, "!")
		if !negated && (strings.HasPrefix(line, `\#`) || strings.HasPrefix(line, `\!`)) {
			line = line[1:]
		}
		dirOnly := strings.HasSuffix(line, "/")
		line = strings.TrimRight(line, "/")
		if line == "" {
			continue
		}
		anchored := strings.Contains(line, "/")
		line = strings.TrimPrefix(line, "/")
		if caseInsensitive {
			line = strings.ToLower(line)
		}
		alternatives := expandIgnoreBraces(line)
		if len(alternatives) == 0 {
			continue
		}
		rule := ignoreRule{negated: negated, dirOnly: dirOnly}
		for _, alternative := range alternatives {
			pattern := ignorePattern{anchored: anchored, pattern: alternative}
			if anchored && strings.Contains(alternative, "**") {
				pattern.parts = strings.Split(alternative, "/")
			}
			rule.patterns = append(rule.patterns, pattern)
		}
		rules = append(rules, rule)
	}
	return rules
}

func trimIgnoreTrailingSpaces(s string) string {
	end := len(s)
	for end > 0 && s[end-1] == ' ' {
		backslashes := 0
		for i := end - 2; i >= 0 && s[i] == '\\'; i-- {
			backslashes++
		}
		if backslashes%2 == 1 {
			// Escaped trailing space: keep the space and remove its escape backslash.
			return s[:end-2] + " "
		}
		end--
	}
	return s[:end]
}

// normalizeIgnoreClass adapts class negation and a leading literal ']' to
// path.Match's syntax, leaving escaped punctuation and other class text intact.
func normalizeIgnoreClass(pattern string) string {
	var out strings.Builder
	out.Grow(len(pattern))
	inClass := false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' && i+1 < len(pattern) {
			out.WriteString(pattern[i : i+2])
			i++
			continue
		}
		if ch == '[' && !inClass {
			inClass = true
			out.WriteByte(ch)
			if i+1 < len(pattern) && (pattern[i+1] == '!' || pattern[i+1] == '^') {
				out.WriteByte('^')
				i++
			}
			if i+1 < len(pattern) && pattern[i+1] == ']' {
				out.WriteString(`\]`)
				i++
			}
			continue
		}
		if ch == ']' && inClass {
			inClass = false
		}
		out.WriteByte(ch)
	}
	return out.String()
}

// expandIgnoreBraces supports ripgrep's comma-separated alternate groups.
// Nested groups are invalid in ripgrep; escapes and character classes are
// left for path.Match. Like globset's default, empty choices are discarded
// when a group has nonempty choices, while an all-empty group matches empty.
// The budget prevents unbounded expansion. Invalid or over-budget rules are ignored.
func expandIgnoreBraces(pattern string) []string {
	maxBytes := len(pattern) * 16
	// Escape a literal leading ']' before scanning for class boundaries.
	pattern = normalizeIgnoreClass(pattern)
	alternatives := []string{""}
	var choices []string
	start, groups, groupStart, choiceStart := 0, 0, -1, 0
	inClass := false
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
			continue
		case '[':
			inClass = true
		case ']':
			inClass = false
		}
		if inClass {
			continue
		}
		switch pattern[i] {
		case '{':
			groups++
			if groupStart >= 0 || groups > maxIgnoreBraceGroups {
				return nil
			}
			groupStart, choiceStart = i, i+1
			choices = choices[:0]
		case ',', '}':
			if groupStart < 0 {
				if pattern[i] == '}' {
					return nil
				}
				continue
			}
			if choiceStart < i {
				choices = append(choices, pattern[choiceStart:i])
				if len(choices)*len(alternatives) > maxIgnoreAlternatives {
					return nil
				}
			}
			choiceStart = i + 1
			if pattern[i] == ',' {
				continue
			}
			if len(choices) == 0 {
				choices = append(choices, "")
			}
			var expanded []string
			budget := maxBytes
			for _, prefix := range alternatives {
				for _, choice := range choices {
					candidate := prefix + pattern[start:groupStart] + choice
					budget -= len(candidate)
					if budget < 0 {
						return nil
					}
					expanded = append(expanded, candidate)
				}
			}
			alternatives, start, groupStart = expanded, i+1, -1
		}
	}
	if groupStart >= 0 {
		return nil
	}
	for i := range alternatives {
		alternatives[i] += pattern[start:]
		maxBytes -= len(alternatives[i])
		if maxBytes < 0 {
			return nil
		}
	}
	return alternatives
}

type ignoreMatchPath struct {
	rel      string
	baseName string
	segments []string
}

// offset and segmentOffset describe the same layer prefix in bytes and path
// segments. A single split can then serve rules in every source and layer.
func (r *ignoreRule) matchPath(target *ignoreMatchPath, offset, segmentOffset int) bool {
	for i := range r.patterns {
		pattern := &r.patterns[i]
		if !pattern.anchored {
			if ok, _ := path.Match(pattern.pattern, target.baseName); ok {
				return true
			}
		} else if pattern.parts == nil {
			if ok, _ := path.Match(pattern.pattern, target.rel[offset:]); ok {
				return true
			}
		} else {
			if target.segments == nil {
				target.segments = strings.Split(target.rel, "/")
			}
			if matchPathSegments(pattern.parts, target.segments[segmentOffset:], path.Match, false) {
				return true
			}
		}
	}
	return false
}

func matchPathSegments(parts, names []string, matchSegment func(string, string) (bool, error), trailingGlobStarMatchesZero bool) bool {
	i, j, star, retry := 0, 0, -1, 0
	for j < len(names) {
		if i < len(parts) && parts[i] == "**" {
			star, retry = i, j
			i++
			continue
		}
		if i < len(parts) {
			if ok, _ := matchSegment(parts[i], names[j]); ok {
				i++
				j++
				continue
			}
		}
		if star < 0 {
			return false
		}
		retry++
		j, i = retry, star+1
	}
	// Search globs can match zero segments at the end. In ignore files a
	// trailing /** requires a descendant, so leave that suffix unconsumed.
	if trailingGlobStarMatchesZero {
		for i < len(parts) && parts[i] == "**" {
			i++
		}
	}
	return i == len(parts)
}
