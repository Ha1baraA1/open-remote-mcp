//go:build linux || windows || darwin

package search

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

const (
	// The search root is depth zero. Limiting open directory handles also
	// bounds the recursive traversal's memory use.
	maxNativeSearchDepth = 64
	nativeDirBatchSize   = 128
)

type nativeDirReader interface {
	ReadDir(int) ([]os.DirEntry, error)
}

// readNativeDirFirst avoids probing absent ignore files when a whole small
// directory can be observed in a bounded read. A full batch, further entries,
// or a read error leaves the candidates unknown, so callers probe all names.
func readNativeDirFirst(dir nativeDirReader, needIgnores bool) ([]os.DirEntry, error, *[3]bool) {
	entries, err := dir.ReadDir(nativeDirBatchSize)
	if !needIgnores {
		return entries, err, nil
	}
	if errors.Is(err, io.EOF) {
		return entries, err, nativeIgnoreCandidates(entries)
	}
	if err != nil || len(entries) >= nativeDirBatchSize {
		return entries, err, nil
	}

	// ReadDir(n) only promises at most n entries. Confirm EOF instead of
	// treating a short read as proof that there are no later ignore files.
	extra, err := dir.ReadDir(1)
	entries = append(entries, extra...)
	if errors.Is(err, io.EOF) {
		return entries, err, nativeIgnoreCandidates(entries)
	}
	return entries, err, nil
}

func nativeIgnoreCandidates(entries []os.DirEntry) *[3]bool {
	var candidates [3]bool
	caseInsensitive := globCaseInsensitive()
	for _, entry := range entries {
		entryName := entry.Name()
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

type searchInput struct {
	file *os.File
	meta hostfs.FileMeta
	path fspolicy.Path
}

type searchSelection struct {
	glob       searchGlob
	exclude    searchGlob
	useGlob    bool
	useExclude bool
	content    bool
}

func (s searchSelection) matches(rel string) bool {
	if s.useGlob && !s.glob.matches(rel) {
		return false
	}
	if s.useExclude && !s.exclude.matches(rel) {
		return false
	}
	return true
}

func (s searchSelection) matchesSearch(rel string, root fspolicy.Path, isDir bool) bool {
	if s.useGlob && !s.glob.matchesSearch(rel, root, isDir) {
		return false
	}
	if s.useExclude && !s.exclude.matchesSearch(rel, root, isDir) {
		return false
	}
	return true
}

// The walker owns directory handles below the root. The file callback owns
// each opened file, including when it transfers one to a worker.
type nativeSearchWalker struct {
	searchSelection
	ctx            context.Context
	e              *Engine
	ignores        searchIgnores
	snap           fspolicy.ProtectedSnapshot
	includeIgnored bool
	rg             bool
	onFile         func(searchInput) bool
	onVisitLimit   func()
	visited        int
	skipped        int
	truncated      bool
}

// walk reports whether the caller should stop. Cancellation, traversal limits,
// ignore handling, and directory handle lifetimes are shared by both backends.
func (w *nativeSearchWalker) walk(dir *hostfs.Dir, dirPath fspolicy.Path, relSlash string, depth int, transitOnly, parentIgnored bool) bool {
	if w.ctx.Err() != nil {
		return true
	}
	needIgnores := !w.includeIgnored && !transitOnly && !parentIgnored && w.ignores.respectsIgnore(dirPath)
	entries, readErr, candidates := readNativeDirFirst(dir, needIgnores)
	pushed := needIgnores && w.ignores.stack.pushDirWithCandidates(dir, dirPath, relSlash, w.e.policy, w.snap, candidates)
	if pushed {
		defer w.ignores.stack.pop()
	}
	for {
		if w.ctx.Err() != nil {
			return true
		}
		for _, entry := range entries {
			if w.ctx.Err() != nil {
				return true
			}
			w.visited++
			if w.visited > maxNativeSearchFiles {
				w.truncated = true
				if w.onVisitLimit != nil {
					w.onVisitLimit()
				}
				return true
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			mode := entry.Type()
			if mode&os.ModeSymlink != 0 {
				continue
			}
			isDir := mode.IsDir()
			if (isDir || w.rg) && isSearchNoiseDir(name, w.includeIgnored) {
				continue
			}
			childRelSlash := name
			if relSlash != "" {
				childRelSlash = relSlash + "/" + name
			}
			if isDir && w.content && w.glob.negate && !w.glob.matches(childRelSlash) {
				continue
			}
			childPath, childTransit, policyErr := w.e.policy.Child(dirPath, name)
			if policyErr != nil {
				continue
			}
			ignored := !w.includeIgnored && w.ignores.isIgnored(childPath, childRelSlash, name, isDir, parentIgnored)
			if isDir {
				if ignored && !w.ignores.hasSkipDescendant(childPath) {
					continue
				}
				if depth >= maxNativeSearchDepth {
					w.skipped++
					w.truncated = true
					continue
				}
				subDir, meta, openErr := dir.OpenDirNoFollow(name)
				if openErr != nil {
					w.skipped++
					continue
				}
				if !childTransit && w.e.policy.CheckOpened(childPath, meta, subDir.Path(), false) != nil {
					_ = subDir.Close()
					w.skipped++
					continue
				}
				stop := w.walk(subDir, childPath, childRelSlash, depth+1, childTransit, ignored)
				_ = subDir.Close()
				if stop {
					return true
				}
				continue
			}
			if ignored || transitOnly || childTransit || !mode.IsRegular() {
				continue
			}
			if !w.matches(childRelSlash) {
				continue
			}
			f, meta, err := openSearchFileNoFollow(dir, name, w.snap)
			if err != nil {
				w.skipped++
				continue
			}
			if w.content && meta.Size > maxReadBytes {
				_ = f.Close()
				w.skipped++
				continue
			}
			if w.onFile(searchInput{file: f, meta: meta, path: childPath}) {
				return true
			}
		}
		if errors.Is(readErr, io.EOF) {
			return false
		}
		if readErr != nil {
			w.skipped++
			return false
		}
		entries, readErr = dir.ReadDir(nativeDirBatchSize)
	}
}
