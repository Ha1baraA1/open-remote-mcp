package search

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type shortSearchReader struct {
	reader      *strings.Reader
	maxRead     int
	eofWithData bool
}

func (r *shortSearchReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p[:min(len(p), r.maxRead)])
	if r.eofWithData && n > 0 && r.reader.Len() == 0 {
		return n, io.EOF
	}
	return n, err
}

func scanNeedle(t *testing.T, ctx context.Context, e *Engine, name string, reader io.Reader, contextLines int, scanned *atomic.Int64) ContentResult {
	t.Helper()
	path, file, meta, err := e.openFile(name)
	testutil.NoError(t, err)
	defer file.Close()
	if reader == nil {
		reader = file
	}
	matcher, err := compileSearchMatcher("needle")
	testutil.NoError(t, err)
	req := searchRequest{MaxResults: 10, OutputBudget: maxOutputBytes}
	collector := &nativeCollector{resultCollector: collect[ContentMatch](req)}
	(nativeBackend{e: e}).scanFileContent(ctx, searchInput{path: path, file: file, meta: meta}, reader, matcher, contextLines, scanned, collector)
	return collector.searchResult
}

func TestSearchNativeBinaryProbeAcrossShortReads(t *testing.T) {
	for _, tc := range []struct {
		name        string
		content     string
		maxRead     int
		eofWithData bool
		wantLines   []int
	}{
		{
			name:    "NUL after an earlier matching line",
			content: "needle\nordinary\x00binary\nneedle\n", maxRead: 3,
		},
		{
			name:    "NUL in last byte of probe",
			content: "needle\n" + strings.Repeat("x", binaryProbeBytes-len("needle\n")-1) + "\x00\nneedle\n",
			maxRead: 1000,
		},
		{
			name:    "NUL immediately after probe",
			content: "needle\n" + strings.Repeat("x", binaryProbeBytes-len("needle\n")) + "\x00\nneedle\n",
			maxRead: 1000, wantLines: []int{1, 3},
		},
		{
			name:    "short text with separate EOF",
			content: "needle\nother\nneedle", maxRead: 3, wantLines: []int{1, 3},
		},
		{
			name:    "short text with EOF and data together",
			content: "needle\nother\nneedle", maxRead: 3, eofWithData: true, wantLines: []int{1, 3},
		},
		{
			name:    "NUL with EOF and data together",
			content: "needle\nother\x00", maxRead: 3, eofWithData: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			testWrite(t, filepath.Join(workspace, "sample.txt"), tc.content)
			e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineNative})
			reader := &shortSearchReader{reader: strings.NewReader(tc.content), maxRead: tc.maxRead, eofWithData: tc.eofWithData}
			var scanned atomic.Int64
			collector := scanNeedle(t, context.Background(), e, "sample.txt", reader, 0, &scanned)
			var lines []int
			for _, match := range collector.Matches {
				lines = append(lines, match.Line)
			}
			if !reflect.DeepEqual(lines, tc.wantLines) || collector.Skipped != 0 || collector.Truncated {
				t.Fatalf("lines=%v skipped=%d truncated=%v, want lines=%v", lines, collector.Skipped, collector.Truncated, tc.wantLines)
			}
		})
	}
}

func TestSearchNativeLongLineLimit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		content   func() string
		wantLines []int
		skipped   int
		truncated bool
	}{
		{
			name: "exact limit with BOM and CRLF",
			content: func() string {
				prefix := "\ufeffneedle"
				return prefix + strings.Repeat("x", maxNativeLineBytes-len(prefix)-1) + "\r\nneedle\r\n"
			},
			wantLines: []int{1, 2}, truncated: true,
		},
		{
			name: "exact limit at EOF",
			content: func() string {
				return "needle" + strings.Repeat("x", maxNativeLineBytes-len("needle"))
			},
			wantLines: []int{1}, truncated: true,
		},
		{
			name: "exact limit with unterminated following line",
			content: func() string {
				return "needle" + strings.Repeat("x", maxNativeLineBytes-len("needle")) + "\nneedle"
			},
			wantLines: []int{1, 2}, truncated: true,
		},
		{
			name: "CR counts toward the limit",
			content: func() string {
				return "needle" + strings.Repeat("x", maxNativeLineBytes-len("needle")) + "\r\nneedle"
			},
			wantLines: []int{2}, skipped: 1,
		},
		{
			name: "oversized first line with BOM and CRLF",
			content: func() string {
				return "\ufeffneedle" + strings.Repeat("x", maxNativeLineBytes) + "\r\nneedle\r\n\r\nneedle"
			},
			wantLines: []int{2, 4}, skipped: 1,
		},
		{
			name: "over limit and delimiter in the same read",
			content: func() string {
				return strings.Repeat("x", maxNativeLineBytes+1) + "\nneedle"
			},
			wantLines: []int{2}, skipped: 1,
		},
		{
			name: "stream to a later delimiter",
			content: func() string {
				return strings.Repeat("x", maxNativeLineBytes+nativeReadBufSize+1) + "\nneedle"
			},
			wantLines: []int{2}, skipped: 1,
		},
		{
			name: "over limit at EOF",
			content: func() string {
				return "needle" + strings.Repeat("x", maxNativeLineBytes)
			},
			skipped: 1,
		},
		{
			name: "multiple oversized lines",
			content: func() string {
				oversized := strings.Repeat("x", maxNativeLineBytes+1)
				return "needle\n" + oversized + "\n" + oversized + "\nneedle\n"
			},
			wantLines: []int{1, 4}, skipped: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			testWrite(t, filepath.Join(workspace, "sample.txt"), tc.content())
			e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineNative})
			raw, err := e.Content(context.Background(), "sample.txt", "^needle", "", 0, 100, maxOutputBytes, false)
			testutil.NoError(t, err)
			var lines []int
			for _, match := range raw.Matches {
				lines = append(lines, match.Line)
			}
			if !reflect.DeepEqual(lines, tc.wantLines) || raw.Skipped != tc.skipped || raw.Truncated != tc.truncated {
				t.Fatalf("lines=%v skipped=%v truncated=%v, want lines=%v skipped=%d truncated=%v", lines, raw.Skipped, raw.Truncated, tc.wantLines, tc.skipped, tc.truncated)
			}
		})
	}
}

type scanBoundaryContext struct {
	context.Context
	checks int
	at     int
	fn     func()
}

func (c *scanBoundaryContext) Err() error {
	c.checks++
	if c.checks == c.at {
		c.fn()
	}
	return c.Context.Err()
}

func TestSearchNativeRechecksEachRead(t *testing.T) {
	for _, tc := range []struct {
		name         string
		hardLink     bool
		contextLines int
	}{
		{name: "protected path"},
		{name: "hard link", hardLink: true},
		{name: "protected path before context flush at EOF", contextLines: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			workspace := filepath.Join(base, "workspace")
			victim := filepath.Join(workspace, "visible.txt")
			protected := filepath.Join(base, "protected")
			firstRead := "needle\n" + strings.Repeat("x\n", (nativeReadBufSize-len("needle\n"))/2) + "\n"
			testutil.Require(t, len(firstRead) == nativeReadBufSize, "test input does not end on a read boundary")
			if tc.contextLines > 0 {
				// The last hit is buffered until a second read returns only EOF.
				firstRead = "needle\n" + strings.Repeat("x\n", binaryProbeBytes/2)
			}
			testWrite(t, victim, firstRead+"needle\n")
			e := testExecutor(t, testConfig{Workspace: workspace, ProtectedPaths: []string{protected}, SearchEngine: SearchEngineNative})
			ctx := &scanBoundaryContext{Context: context.Background(), at: 2, fn: func() {
				var err error
				if tc.hardLink {
					err = os.Link(victim, filepath.Join(base, "alias"))
				} else {
					err = os.Symlink(victim, protected)
				}
				testutil.NoError(t, err)
			}}
			var scanned atomic.Int64
			collector := scanNeedle(t, ctx, e, "visible.txt", nil, tc.contextLines, &scanned)
			if len(collector.Matches) != 1 || collector.Matches[0].Line != 1 || collector.Skipped != 1 {
				t.Fatalf("matches=%v skipped=%d", collector.Matches, collector.Skipped)
			}
		})
	}
}

func TestSearchNativeLongLineCancellationAndBudget(t *testing.T) {
	for _, mode := range []string{"cancel", "budget"} {
		t.Run(mode, func(t *testing.T) {
			workspace := t.TempDir()
			testWrite(t, filepath.Join(workspace, "sample.txt"), strings.Repeat("x", maxNativeLineBytes+2*nativeReadBufSize+1)+"\nneedle\n")
			e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineNative})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var scanCtx context.Context = ctx
			var scanned atomic.Int64
			if mode == "cancel" {
				scanCtx = &scanBoundaryContext{Context: ctx, at: maxNativeLineBytes/nativeReadBufSize + 2, fn: cancel}
			} else {
				scanned.Store(maxNativeSearchBytes - maxNativeLineBytes - nativeReadBufSize)
			}
			collector := scanNeedle(t, scanCtx, e, "sample.txt", nil, 0, &scanned)
			if len(collector.Matches) != 0 || collector.Skipped != 1 || collector.Truncated != (mode == "budget") {
				t.Fatalf("matches=%v skipped=%d truncated=%v", collector.Matches, collector.Skipped, collector.Truncated)
			}
			if mode == "cancel" && scanned.Load() != maxNativeLineBytes+nativeReadBufSize {
				t.Fatalf("read %d bytes after cancellation", scanned.Load())
			}
			if mode == "budget" && scanned.Load() <= maxNativeSearchBytes {
				t.Fatalf("total byte budget was not reached: %d", scanned.Load())
			}
		})
	}
}
