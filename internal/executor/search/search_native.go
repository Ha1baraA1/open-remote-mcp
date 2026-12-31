//go:build linux || windows || darwin

package search

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	maxNativeSearchBytes = 512 << 20
	maxNativeSearchFiles = 200000
	maxNativeLineBytes   = 1 << 20
	nativeReadBufSize    = 64 << 10
	binaryProbeBytes     = 8 << 10
	// Each traversal can keep up to 64 directory handles and, for content
	// searches, another 40 file handles plus per-worker line buffers.
	maxConcurrentNativeSearches = 2
)

var nativeSearchSem = make(chan struct{}, maxConcurrentNativeSearches)

func acquireNativeSearch(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case nativeSearchSem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-nativeSearchSem
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

var searchBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, nativeReadBufSize)
		return &b
	},
}

var nlBytes = []byte{'\n'}

type nativeBackend struct {
	e *Engine
}

func isSearchNoiseDir(name string, includeIgnored bool) bool {
	dirs := defaultSearchNoiseDirs
	if includeIgnored {
		dirs = vcsSearchDirs
	}
	for _, noise := range dirs {
		if name == noise || globCaseInsensitive() && strings.EqualFold(name, noise) {
			return true
		}
	}
	return false
}

// An explicit file uses only configured ignores. A nil walker means it was
// excluded by the glob or ignore rules.
func (b nativeBackend) walker(ctx context.Context, req searchRequest, selection searchSelection) (*nativeSearchWalker, error) {
	root := req.Root.path
	var ignores searchIgnores
	if !req.IncludeIgnored {
		var err error
		ignores, err = b.e.loadSearchIgnores(root, req.Settings)
		if err != nil {
			return nil, err
		}
	}
	w := &nativeSearchWalker{
		ctx: ctx, e: b.e, ignores: ignores,
		searchSelection: selection, includeIgnored: req.IncludeIgnored,
	}
	if req.Root.file != nil {
		rel := filepath.Base(root.GlobRel)
		if !w.matchesSearch(rel, root, false) || (!req.IncludeIgnored && ignores.isIgnored(root, rel, rel, false, false)) {
			return nil, nil
		}
		return w, nil
	}
	w.snap = b.e.policy.SnapshotProtected()
	if req.IncludeIgnored {
		return w, nil
	}
	return w, b.e.loadAncestorSearchIgnores(ctx, req.Root, ignores, w.snap)
}

func (b nativeBackend) SearchFiles(ctx context.Context, req searchRequest) (FileResult, error) {
	if err := acquireNativeSearch(ctx); err != nil {
		return FileResult{}, err
	}
	defer func() { <-nativeSearchSem }()
	res := collect[string](req)
	w, err := b.walker(ctx, req, fileSearchSelection(req))
	if err != nil || w == nil {
		return res.searchResult, err
	}
	root := req.Root
	if root.file != nil {
		if err := checkSearchFileCurrent(b.e, root.path, root.file); err != nil {
			res.Skipped++
		} else {
			res.add(root.path.Display, searchJSONStringSize(root.path.Display))
		}
		return res.searchResult, nil
	}

	w.onFile = func(input searchInput) bool {
		err := b.e.policy.CheckLiveProtected(input.path, input.meta)
		_ = input.file.Close()
		if err != nil {
			w.skipped++
			return false
		}
		return !res.add(input.path.Display, searchJSONStringSize(input.path.Display))
	}
	w.walk(root.dir, root.path, "", 0, false, false)
	res.Skipped += w.skipped
	res.Truncated = res.Truncated || w.truncated
	if err := ctx.Err(); err != nil {
		return FileResult{}, err
	}
	return res.searchResult, nil
}

type searchMatcher struct {
	re        *regexp.Regexp
	prefilter *searchPrefilter
}

func compileSearchMatcher(pattern string) (*searchMatcher, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid regular expression: %w", err)
	}
	m := &searchMatcher{re: re}
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return m, nil
	}
	m.prefilter = requiredSearchPrefilter(parsed)
	return m, nil
}

func (m *searchMatcher) canSkipBlock(block []byte) bool {
	return m.prefilter != nil && !m.prefilter.mayMatch(block)
}

func (m *searchMatcher) matchLine(line []byte) bool {
	if m.prefilter != nil {
		if !m.prefilter.mayMatch(line) {
			return false
		}
		if m.prefilter.exact {
			return true
		}
	}
	return m.re.Match(line)
}

type nativeCollector struct {
	mu sync.Mutex
	resultCollector[ContentMatch]
	cancel context.CancelFunc
}

func (c *nativeCollector) addSkipped() {
	c.mu.Lock()
	c.Skipped++
	c.mu.Unlock()
}

func (c *nativeCollector) markTruncated() {
	c.mu.Lock()
	c.Truncated = true
	c.mu.Unlock()
	if c.cancel != nil {
		c.cancel()
	}
}

func (c *nativeCollector) addMatch(match ContentMatch, lineTruncated bool) bool {
	encodedSize := match.jsonSize()
	c.mu.Lock()
	defer c.mu.Unlock()
	ok := c.add(match, encodedSize)
	c.Truncated = c.Truncated || lineTruncated
	if !ok && c.cancel != nil {
		c.cancel()
	}
	return ok
}

func (b nativeBackend) SearchContent(ctx context.Context, req searchRequest) (ContentResult, error) {
	if err := acquireNativeSearch(ctx); err != nil {
		return ContentResult{}, err
	}
	defer func() { <-nativeSearchSem }()
	matcher, err := compileSearchMatcher(req.Pattern)
	if err != nil {
		return ContentResult{}, err
	}

	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	collector := &nativeCollector{resultCollector: collect[ContentMatch](req), cancel: cancel}
	selection := searchSelection{glob: compileSearchGlob(req.Glob), useGlob: req.Glob != "", content: true}
	w, err := b.walker(scanCtx, req, selection)
	if err != nil || w == nil {
		return collector.searchResult, err
	}
	var totalScanned atomic.Int64
	scan := func(input searchInput) {
		b.scanFileContent(scanCtx, input, input.file, matcher, req.ContextLines, &totalScanned, collector)
	}
	root := req.Root
	if root.file != nil {
		if _, err := root.file.Seek(0, io.SeekStart); err != nil {
			return ContentResult{}, err
		}
		scan(searchInput{path: root.path, file: root.file, meta: root.meta})
	} else {
		workers := min(runtime.GOMAXPROCS(0), 8)
		jobs := make(chan searchInput, workers*4)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for job := range jobs {
					if scanCtx.Err() == nil {
						scan(job)
					}
					_ = job.file.Close()
				}
			})
		}
		w.onVisitLimit = cancel
		w.onFile = func(input searchInput) bool {
			select {
			case jobs <- input:
				return false
			case <-scanCtx.Done():
				_ = input.file.Close()
				return true
			}
		}
		w.walk(root.dir, root.path, "", 0, false, false)
		close(jobs)
		wg.Wait()
		collector.Skipped += w.skipped
		collector.Truncated = collector.Truncated || w.truncated
	}
	if err := ctx.Err(); err != nil {
		return ContentResult{}, err
	}
	return collector.searchResult, nil
}

func (b nativeBackend) scanFileContent(
	ctx context.Context,
	job searchInput,
	reader io.Reader,
	matcher *searchMatcher,
	contextLines int,
	totalScanned *atomic.Int64,
	collector *nativeCollector,
) {
	if job.meta.Size > maxReadBytes {
		collector.addSkipped()
		return
	}
	bufPtr := searchBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer searchBufPool.Put(bufPtr)

	var fileRead int64
	var longLine []byte
	var window previewWindow
	carry := 0
	lineNum := 0
	probing := true
	skippingLongLine := false
	chunkChecked := false

	appendLongLine := func(fragment []byte) {
		if len(fragment) > maxNativeLineBytes-len(longLine) {
			// Its prefix can still be context for a nearby matching line.
			skippingLongLine = true
			collector.addSkipped()
			return
		}
		needed := len(longLine) + len(fragment)
		if needed > cap(longLine) {
			capacity := max(needed, min(2*cap(longLine), maxNativeLineBytes))
			larger := make([]byte, len(longLine), capacity)
			copy(larger, longLine)
			longLine = larger
		}
		longLine = append(longLine, fragment...)
	}

	emitMatch := func(number int) bool {
		if !window.at(number).matched {
			return true
		}
		match, truncated, err := window.match(job.path.Display, number, lineNum, contextLines)
		if err != nil {
			collector.addSkipped()
			return true
		}
		if !chunkChecked {
			// Recheck dynamic protected paths and hard links for each read's first match.
			if err := checkSearchFileCurrent(b.e, job.path, job.file); err != nil {
				collector.addSkipped()
				return false
			}
			chunkChecked = true
		}
		return collector.addMatch(match, truncated)
	}

	emitLine := func(rawLine []byte) bool {
		lineNum++
		matchText := bytes.TrimSuffix(rawLine, []byte{'\r'})
		if lineNum == 1 {
			matchText = bytes.TrimPrefix(matchText, []byte("\ufeff"))
		}
		line := window.at(lineNum)
		line.matched = !skippingLongLine && matcher.matchLine(matchText)
		line.total = len(rawLine)
		if contextLines == 0 {
			line.raw = rawLine
		} else {
			line.raw = append(line.raw[:0], rawLine[:min(len(rawLine), maxPreviewBytes)]...)
		}
		// Delay each match until its trailing context has been read.
		return lineNum <= contextLines || emitMatch(lineNum-contextLines)
	}

	for {
		if ctx.Err() != nil {
			return
		}
		n, readErr := reader.Read(buf[carry:])
		// Even an empty EOF read can release pending matches.
		chunkChecked = false
		if n > 0 {
			fileRead += int64(n)
			if fileRead > maxReadBytes {
				collector.addSkipped()
				return
			}
			if totalScanned.Add(int64(n)) > maxNativeSearchBytes {
				collector.markTruncated()
				return
			}
		}
		if probing {
			// Retain all probe bytes until the prefix is complete so no match
			// escapes before a NUL in a later short read can be detected.
			probeEnd := carry + min(n, binaryProbeBytes-carry)
			if bytes.IndexByte(buf[carry:probeEnd], 0) >= 0 {
				return
			}
			if carry+n < binaryProbeBytes && readErr == nil {
				carry += n
				continue
			}
			probing = false
		}
		data := buf[:carry+n]
		if skippingLongLine || len(longLine) > 0 {
			part, rest, complete := bytes.Cut(data, nlBytes)
			if !skippingLongLine {
				appendLongLine(part)
			}
			if complete {
				if !emitLine(longLine) {
					return
				}
				longLine = longLine[:0]
				skippingLongLine = false
			}
			data = rest
		}
		// Filter all complete lines as one block. The remainder is retained
		// in the read buffer unless a single line fills it.
		if end := bytes.LastIndexByte(data, '\n') + 1; end > 0 {
			block := data[:end]
			if contextLines == 0 && matcher.canSkipBlock(block) {
				lineNum += bytes.Count(block, nlBytes)
			} else {
				for line := range bytes.Lines(block) {
					if !emitLine(line[:len(line)-1]) {
						return
					}
				}
			}
			data = data[end:]
		}
		if len(data) == len(buf) {
			appendLongLine(data)
			carry = 0
		} else {
			carry = copy(buf, data)
		}
		if errors.Is(readErr, io.EOF) {
			if len(longLine) > 0 {
				if !emitLine(longLine) {
					return
				}
			} else if carry > 0 && !emitLine(buf[:carry]) {
				return
			}
			for number := max(1, lineNum-contextLines+1); number <= lineNum; number++ {
				if !emitMatch(number) {
					return
				}
			}
			return
		}
		if readErr != nil {
			collector.addSkipped()
			return
		}
	}
}
