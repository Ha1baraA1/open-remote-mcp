//go:build linux || windows || darwin

// Package executor implements the local filesystem tools.
package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	searchengine "github.com/Ha1baraA1/open-remote-mcp/internal/executor/search"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/keyedlock"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	"golang.org/x/sync/semaphore"
)

const fileToolTimeout = 15 * time.Second

type Config struct {
	Workspace     string
	AllowedRoots  []string
	DenyNames     []string
	DenyPaths     []string
	ReadonlyPaths []string
	// RequiredProtectedPaths are Agent control paths that are always denied.
	RequiredProtectedPaths []string
	Environment            []string
	Search                 config.SearchConfig
}

func (c Config) clone() Config {
	c.AllowedRoots = slices.Clone(c.AllowedRoots)
	c.DenyNames = slices.Clone(c.DenyNames)
	c.DenyPaths = slices.Clone(c.DenyPaths)
	c.ReadonlyPaths = slices.Clone(c.ReadonlyPaths)
	c.RequiredProtectedPaths = slices.Clone(c.RequiredProtectedPaths)
	c.Environment = slices.Clone(c.Environment)
	c.Search = c.Search.Clone()
	return c
}

// A snapshot serves calls using the policy and search engine selected at dispatch.
// The executor keeps its descriptors alive through the last such call.
type snapshot struct {
	policy              *fspolicy.Policy
	search              *searchengine.Engine
	syncDir             func(*hostfs.Dir) error
	approvalFingerprint string
	refs                int  // guarded by Executor.mu
	retired             bool // guarded by Executor.mu
}

// Executor selects the installed filesystem snapshot for each call.
type Executor struct {
	mu       sync.Mutex
	current  *snapshot
	closed   bool
	cfg      Config
	terminal device.Executor
}

var (
	ErrExecutorClosed  = errors.New("file tools are closed")
	errPreparedUsed    = errors.New("prepared file policy has already been used")
	errSnapshotChanged = errors.New("file policy changed while preparing search")
)

var _ device.Executor = (*Executor)(nil)

// File mutations take one permit before any path locks. A directory rename
// takes all permits without acquiring individual locks for its descendants.
type pathLocker struct {
	gate  *semaphore.Weighted
	locks keyedlock.Locker[string]
}

func newPathLocker() *pathLocker {
	return &pathLocker{gate: semaphore.NewWeighted(math.MaxInt64)}
}

func (l *pathLocker) lockDirectory(ctx context.Context) (func(), error) {
	if err := l.gate.Acquire(ctx, math.MaxInt64); err != nil {
		return nil, err
	}
	return func() { l.gate.Release(math.MaxInt64) }, nil
}

func (l *pathLocker) lock(ctx context.Context, paths ...string) (func(), error) {
	if err := l.gate.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	keys := make([]string, len(paths))
	for i, p := range paths {
		keys[i] = hostfs.CanonicalKey(p)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	acquired := make([]func(), 0, len(keys))

	release := func() {
		for i := len(acquired) - 1; i >= 0; i-- {
			acquired[i]()
		}
		l.gate.Release(1)
	}

	for _, k := range keys {
		unlock, err := l.locks.Lock(ctx, k)
		if err != nil {
			release()
			return nil, err
		}
		acquired = append(acquired, unlock)
	}
	return release, nil
}

// A process can host more than one executor for the same workspace.
var mutations = newPathLocker()

func New(cfg Config, terminal device.Executor) (*Executor, error) {
	e := &Executor{terminal: terminal}
	prepared, err := e.Prepare(cfg, false)
	if err != nil {
		return nil, err
	}
	if err := prepared.Install(); err != nil {
		return nil, err
	}
	return e, nil
}

// Prepared is a fully built file policy and search engine that is not yet in use.
type Prepared struct {
	e    *Executor
	cfg  Config
	snap *snapshot
	used bool // protected by e.mu
}

// Prepare opens every root, validates the policy and compiles search settings
// without changing what the executor currently serves. restoring keeps a saved
// search configuration whose paths are no longer valid, failing searches closed.
func (e *Executor) Prepare(cfg Config, restoring bool) (*Prepared, error) {
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return nil, ErrExecutorClosed
	}
	cfg = cfg.clone()
	p, err := fspolicy.New(fspolicy.Config{
		Workspace: cfg.Workspace, AllowedRoots: cfg.AllowedRoots, DenyNames: cfg.DenyNames, DenyPaths: cfg.DenyPaths,
		ReadonlyPaths: cfg.ReadonlyPaths, RequiredProtectedPaths: cfg.RequiredProtectedPaths,
	})
	if err != nil {
		return nil, err
	}
	search, err := searchengine.New(p, cfg.Environment, cfg.Search, restoring)
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	scope := device.CaptureApprovalScope(runtime.GOOS, cfg.Workspace, p.ReportedAllowedRoots())
	return &Prepared{e: e, cfg: cfg, snap: &snapshot{policy: p, search: search, syncDir: (*hostfs.Dir).Sync, approvalFingerprint: scope.Fingerprint()}}, nil
}

// Install makes the prepared state current. It never blocks on running calls.
// A state rejected after Close is released and cannot be installed later.
func (p *Prepared) Install() error {
	return p.install(nil)
}

func (p *Prepared) install(base *snapshot) error {
	e := p.e
	e.mu.Lock()
	if p.used {
		e.mu.Unlock()
		return errPreparedUsed
	}
	p.used = true
	if e.closed {
		e.mu.Unlock()
		return errors.Join(ErrExecutorClosed, p.snap.policy.Close())
	}
	if base != nil && e.current != base {
		e.mu.Unlock()
		return errors.Join(errSnapshotChanged, p.snap.policy.Close())
	}
	old := e.current
	e.current, e.cfg = p.snap, p.cfg
	closeOld := old != nil && retireLocked(old)
	e.mu.Unlock()
	if closeOld {
		_ = old.policy.Close()
	}
	return nil
}

// Discard releases a state that was prepared but never installed.
func (p *Prepared) Discard() {
	p.e.mu.Lock()
	if p.used {
		p.e.mu.Unlock()
		return
	}
	p.used = true
	p.e.mu.Unlock()
	_ = p.snap.policy.Close()
}

// ReportedAllowedRoots returns the prepared policy's pinned roots.
func (p *Prepared) ReportedAllowedRoots() []string { return p.snap.policy.ReportedAllowedRoots() }

func (p *Prepared) ConflictsWithIsolatedPath(path string) bool {
	return p.snap.policy.ConflictsWithIsolatedPath(path)
}

func (p *Prepared) PinnedPaths() (string, []string) { return p.snap.policy.PinnedPaths() }

func retireLocked(st *snapshot) bool {
	st.retired = true
	return st.refs == 0
}

func (e *Executor) acquire() *snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.current
	if st != nil {
		st.refs++
	}
	return st
}

func (e *Executor) release(st *snapshot) {
	e.mu.Lock()
	st.refs--
	closeNow := st.retired && st.refs == 0
	e.mu.Unlock()
	if closeNow {
		_ = st.policy.Close()
	}
}

func (e *Executor) Close() error {
	e.mu.Lock()
	e.closed = true
	st := e.current
	e.current = nil
	closeNow := st != nil && retireLocked(st)
	e.mu.Unlock()
	if closeNow {
		return st.policy.Close()
	}
	return nil
}

// ReportedAllowedRoots returns the effective, pinned filesystem roots.
func (e *Executor) ReportedAllowedRoots() []string {
	st := e.acquire()
	if st == nil {
		return nil
	}
	defer e.release(st)
	return st.policy.ReportedAllowedRoots()
}

// MatchesApprovalFingerprint is used by the Agent while selecting a terminal
// snapshot under the host configuration lock.
func (e *Executor) MatchesApprovalFingerprint(fingerprint string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.current != nil && e.current.approvalFingerprint == fingerprint
}

func (e *Executor) InsideAllowedRoots(path string) bool {
	st := e.acquire()
	if st == nil {
		return false
	}
	defer e.release(st)
	return st.policy.InsideAllowedRoots(path)
}

func (e *Executor) ConflictsWithIsolatedPath(path string) bool {
	st := e.acquire()
	if st == nil {
		return false
	}
	defer e.release(st)
	return st.policy.ConflictsWithIsolatedPath(path)
}

func (e *Executor) PinnedPaths() (string, []string) {
	st := e.acquire()
	if st == nil {
		return "", nil
	}
	defer e.release(st)
	return st.policy.PinnedPaths()
}

func intProp(description string, min, max int) map[string]any {
	return map[string]any{"type": "integer", "description": description, "minimum": min, "maximum": max}
}

// Tools returns static declarations. Device selection is added by the MCP layer.
func Tools() []device.Tool {
	path := func() map[string]any {
		return device.StringProperty("Workspace-relative or absolute inside an allowed root")
	}
	oldText := map[string]any{"type": "string", "minLength": 1, "description": "Must occur exactly once in the original"}
	newText := device.StringProperty("Replacement text, empty to delete")
	editLine := func(desc string) map[string]any { return intProp(desc, 1, maxWriteBytes) }
	linePrefix := func(desc string) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "pattern": "^[^\r\n]+$", "description": desc}
	}
	itemInt := map[string]any{"type": "integer", "minimum": 1, "maximum": maxWriteBytes}
	itemPrefix := map[string]any{"type": "string", "minLength": 1, "pattern": "^[^\r\n]+$"}
	editModeBranch := map[string]any{
		"if": map[string]any{"required": []string{"old_text"}},
		"then": map[string]any{
			"required": []string{"old_text", "new_text"},
			"properties": map[string]any{
				"start_line": false, "end_line": false,
				"expected_start_prefix": false, "expected_end_prefix": false,
			},
		},
		"else": map[string]any{
			"required":   []string{"start_line", "end_line", "expected_start_prefix", "expected_end_prefix", "new_text"},
			"properties": map[string]any{"old_text": false},
		},
	}
	itemSchema := device.ObjectSchema(map[string]any{
		"old_text":              map[string]any{"type": "string", "minLength": 1},
		"new_text":              map[string]any{"type": "string"},
		"start_line":            itemInt,
		"end_line":              itemInt,
		"expected_start_prefix": itemPrefix,
		"expected_end_prefix":   itemPrefix,
	}, "new_text")
	maps.Copy(itemSchema, editModeBranch)
	revision := map[string]any{
		"type": "string", "pattern": device.FileRevisionPattern,
		"description": "Copy file_revision from the read_file or successful write/edit you based this change on.",
	}
	writeSchema := device.ObjectSchema(map[string]any{
		"path":        path(),
		"content":     device.StringProperty("Complete UTF-8 text to write"),
		"if_revision": revision,
		"if_absent":   map[string]any{"type": "boolean", "const": true, "description": "Create only, including missing parents"},
		"mode": map[string]any{
			"type": "string", "enum": slices.Sorted(maps.Keys(writeFileModes)),
			"description": "POSIX only. Omit on replace unless mode matches and no extended ACL exists.",
		},
	}, "path", "content")
	writeSchema["if"] = map[string]any{"required": []string{"if_absent"}}
	writeSchema["then"] = map[string]any{"properties": map[string]any{"if_revision": false}}
	writeSchema["else"] = map[string]any{"required": []string{"if_revision"}}
	editSchema := device.ObjectSchema(map[string]any{
		"path":                  path(),
		"if_revision":           revision,
		"old_text":              oldText,
		"new_text":              newText,
		"start_line":            editLine("First line, inclusive (1-based)"),
		"end_line":              editLine("Last line, inclusive (>= start_line)"),
		"expected_start_prefix": linePrefix("Required prefix of start_line"),
		"expected_end_prefix":   linePrefix("Required prefix of end_line"),
		"edits": map[string]any{
			"type": "array", "minItems": 1, "maxItems": maxFileEdits,
			"items": itemSchema,
		},
	}, "path", "if_revision")
	editSchema["if"] = map[string]any{"required": []string{"edits"}}
	editSchema["then"] = map[string]any{
		"properties": map[string]any{
			"old_text": false, "new_text": false,
			"start_line": false, "end_line": false,
			"expected_start_prefix": false, "expected_end_prefix": false,
		},
	}
	editSchema["else"] = editModeBranch
	readSchema := device.ObjectSchema(map[string]any{
		"path":                path(),
		"start_line":          intProp("First line, inclusive; defaults to 1", 1, 1000000),
		"end_line":            intProp(fmt.Sprintf("Last line, inclusive; defaults to %d lines from start_line", limits.DefaultReadLines), 1, 1000000),
		"tail_lines":          intProp("Last N lines. Omit start_line and end_line.", 1, limits.MaxReadLines),
		"include_total_lines": map[string]any{"type": "boolean", "description": "Count through EOF even if truncated. Off by default. Lossless reads still scan all bytes."},
		"line_numbers":        map[string]any{"type": "boolean", "description": "Add 1-based line prefixes like '1│'. Strip before editing or writing."},
		"allow_lossy":         map[string]any{"type": "boolean", "description": "Replace invalid UTF-8 and disallowed controls with U+FFFD. NUL still fails. No file_revision. Never write back lossy text."},
	}, "path")
	readSchema["if"] = map[string]any{"required": []string{"tail_lines"}}
	readSchema["then"] = map[string]any{"properties": map[string]any{"start_line": false, "end_line": false}}
	return []device.Tool{
		{
			Name:        device.ToolReadFile,
			Description: fmt.Sprintf("Read UTF-8 up to %d MiB. Default %d lines, max %d lines and under %d MiB encoded. file_bytes is full size. Counting to EOF gives total_lines. Empty or past EOF gives end_line 0. Lossless pages include whole-file file_revision when available. Combine only matching revisions and pass as if_revision. If missing, try a smaller lossless read.", maxReadBytes>>20, limits.DefaultReadLines, limits.MaxReadLines, limits.ToolResultBytes>>20),
			InputSchema: readSchema,
			Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
		},
		{
			Name:        device.ToolReadImage,
			Description: fmt.Sprintf("Read an image file (PNG, JPEG, WebP, GIF, BMP, TIFF) up to %d MiB. The MCP image block contains the PNG/JPEG/WebP image scaled within %d px and %d MiB. Text and structuredContent contain metadata only. If you receive only metadata, report that you cannot see the image.", limits.ImageReadBytes>>20, limits.ImageMaxDimension, limits.ImageOutputBytes>>20),
			InputSchema: device.ObjectSchema(map[string]any{"path": path(), "max_dimension": intProp(fmt.Sprintf("Maximum width or height in pixels; defaults to %d", limits.ImageMaxDimension), 64, limits.ImageMaxDimension)}, "path"),
			Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
		},
		{
			Name:        device.ToolWriteFile,
			Description: fmt.Sprintf("Atomically write UTF-8 up to %d MiB. Use if_absent=true to create or if_revision to replace, never both. Never overwrite from partial or redacted text. Returns file_revision. On file_exists or file_changed, reread and compare before retrying.", maxWriteBytes>>20),
			InputSchema: writeSchema,
			Annotations: &device.ToolAnnotations{Destructive: true},
		},
		{
			Name:        device.ToolEditFile,
			Description: fmt.Sprintf("Atomically edit UTF-8 up to %d MiB. Returns unified diff and file_revision. Pass one top-level if_revision for a text replacement, a line range with both prefixes, or up to %d non-overlapping edits. Empty new_text deletes. On file_changed, reread and compare. Missing or ambiguous old_text returns match_count and lines (first %d ranges), with possible hints on zero matches.", maxWriteBytes>>20, maxFileEdits, maxEditMatchLines),
			InputSchema: editSchema,
			Annotations: &device.ToolAnnotations{Destructive: true},
		},
		{
			Name:        device.ToolListDirectory,
			Description: "List permitted entries in breadth-first sorted order without following symlinks. Ignored and noise directories are listed but skipped during descent unless include_ignored is true. depth_limited is true when unpruned subdirectories exist at the requested depth. truncated is true only for budget limits (truncated_reason: max_entries, output_bytes, or max_walk_entries), in which case retry partial_directory and inspect unexpanded_directories.",
			InputSchema: device.ObjectSchema(map[string]any{
				"path":            path(),
				"depth":           intProp(fmt.Sprintf("Maximum depth (1 to %d), default 1", maxListDepth), 1, maxListDepth),
				"max_entries":     intProp("Maximum returned entries, default 200", 1, 1000),
				"include_ignored": map[string]any{"type": "boolean", "description": "Descend into ignored and noise directories; defaults to false."},
			}, "path"),
			Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
		},
		{
			Name:        device.ToolGetFileInfo,
			Description: "Get information about a permitted regular file or directory.",
			InputSchema: device.ObjectSchema(map[string]any{"path": path()}, "path"),
			Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
		},
		{
			Name:        device.ToolMoveFile,
			Description: "Move one regular file or directory within a filesystem without overwriting the destination. Directories move as a whole, including entries hidden by name rules.",
			InputSchema: device.ObjectSchema(map[string]any{
				"source":         path(),
				"destination":    path(),
				"create_parents": map[string]any{"type": "boolean", "description": "Create missing destination parent directories. Defaults to false. Created parents remain if the move fails."},
			}, "source", "destination"),
			Annotations: &device.ToolAnnotations{Destructive: true},
		},
		{
			Name:        device.ToolSearchFiles,
			Description: "Find permitted files by glob without following symlinks; supports {a,b} brace alternatives, leading ! negation on pattern, and an optional exclude glob. By default, honors configured ignore rules and skips noise directories unless include_ignored is true.",
			InputSchema: device.ObjectSchema(map[string]any{
				"path":            path(),
				"pattern":         device.StringProperty("Glob matched against file names, or relative paths when it contains / (supports {a,b}, e.g. *.{cs,shader})"),
				"exclude":         device.StringProperty("Optional glob to exclude (without leading !), such as *.meta or *.{meta,asset}"),
				"max_results":     intProp("Maximum results, default 100", 1, 200),
				"include_ignored": map[string]any{"type": "boolean", "description": "Include ignored files and non-VCS noise directories (hidden entries and .git/.hg/.svn remain skipped); defaults to false."},
			}, "path", "pattern"),
			Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
		},
		{
			Name: device.ToolSearchContent,
			Description: "Search permitted UTF-8 files by line without following symlinks; by default, honors configured ignore rules and skips noise directories unless include_ignored is true. " +
				"Regular expression syntax depends on the search engine. \\w matches Unicode word characters with rg and ASCII [A-Za-z0-9_] with native (Go regexp). " +
				"Files modified during the search are read on a best-effort basis.",
			InputSchema: device.ObjectSchema(map[string]any{
				"path":            path(),
				"pattern":         device.StringProperty("Single-line regular expression"),
				"glob":            device.StringProperty("Optional file glob (supports {a,b} and leading !), such as *.{cs,shader} or !*.meta"),
				"context_lines":   intProp("Lines to include before and after each match. Defaults to 0.", 0, searchengine.MaxContextLines),
				"max_results":     intProp("Maximum results, default 100", 1, 200),
				"include_ignored": map[string]any{"type": "boolean", "description": "Include ignored files and non-VCS noise directories (hidden entries and .git/.hg/.svn remain skipped); defaults to false."},
			}, "path", "pattern"),
			Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
		},
	}
}

type optionalInt struct {
	value   int
	present bool
}

func (o *optionalInt) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		return errors.New("integer cannot be null")
	}
	o.present = true
	return json.Unmarshal(b, &o.value)
}

func decode(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if err := strictjson.DecodeBytes(raw, v, strictjson.Options{}); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func (e *Executor) Execute(ctx context.Context, req device.ExecRequest) device.Result {
	switch req.Name {
	case device.ToolReadFile, device.ToolReadImage, device.ToolWriteFile, device.ToolEditFile,
		device.ToolListDirectory, device.ToolGetFileInfo, device.ToolMoveFile, device.ToolSearchFiles, device.ToolSearchContent:
	default:
		if req.ApprovalFingerprint != "" {
			return device.ApprovalScopeFailure()
		}
		if e.terminal != nil {
			return e.terminal.Execute(ctx, req)
		}
		return device.Failure("unknown tool: " + req.Name)
	}
	timeout := req.Timeout
	if timeout == 0 {
		timeout = fileToolTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	s := e.acquire()
	if s == nil {
		return device.Failure(ErrExecutorClosed.Error())
	}
	defer e.release(s)
	if err := ctx.Err(); err != nil {
		return fileFailure(err)
	}
	if req.ApprovalFingerprint != "" && s.approvalFingerprint != req.ApprovalFingerprint {
		return device.ApprovalScopeFailure()
	}
	return s.execute(ctx, req)
}

func fileFailure(err error) device.Result {
	switch {
	case errors.Is(err, errFilePublishedUnsynced):
		return device.StatusFailure(device.StatusFilePublishedUnsynced, fileErrorWithoutHostPaths(err))
	case errors.Is(err, errFileChanged):
		return device.StatusFailure(device.StatusFileChanged, err.Error())
	case errors.Is(err, errFileExists):
		return device.StatusFailure(device.StatusFileExists, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return device.StatusFailure(device.StatusTimeout, err.Error())
	case errors.Is(err, context.Canceled):
		return device.StatusFailure(device.StatusCancelled, err.Error())
	default:
		if mismatch, ok := errors.AsType[*editMatchError](err); ok {
			return device.Result{Value: mismatch, IsError: true}
		}
		return device.Failure(err.Error())
	}
}

func (s *snapshot) execute(ctx context.Context, req device.ExecRequest) device.Result {
	if req.Name == device.ToolReadImage {
		return s.readImage(ctx, req.Args)
	}
	var value any
	var err error
	var truncated bool
	switch req.Name {
	case device.ToolReadFile:
		value, truncated, err = s.readFile(ctx, req.Args)
	case device.ToolWriteFile:
		value, err = s.writeFile(ctx, req.Args)
	case device.ToolEditFile:
		value, truncated, err = s.editFile(ctx, req.Args)
	case device.ToolListDirectory:
		value, truncated, err = s.listDirectory(ctx, req.Args)
	case device.ToolGetFileInfo:
		value, err = s.fileInfo(ctx, req.Args)
	case device.ToolMoveFile:
		value, err = s.moveFile(ctx, req.Args)
	case device.ToolSearchFiles:
		var result searchengine.FileResult
		result, err = s.searchFiles(ctx, req.Args)
		value, truncated = result, result.Truncated
	case device.ToolSearchContent:
		var result searchengine.ContentResult
		result, err = s.searchContent(ctx, req.Args, maxOutputBytes)
		value, truncated = result, result.Truncated
	}
	if err != nil {
		return fileFailure(err)
	}
	result := device.Result{Value: value}
	if truncated {
		result.Meta = &device.ResultMeta{Truncated: true}
	}
	return result
}

func (s *snapshot) openRead(path string, mutation bool) (fspolicy.Path, *os.File, hostfs.FileMeta, error) {
	p, err := s.policy.Resolve(path)
	if err != nil {
		return p, nil, hostfs.FileMeta{}, err
	}
	f, info, err := s.openReadPath(p, mutation)
	return p, f, info, err
}

func (s *snapshot) openReadPath(p fspolicy.Path, mutation bool) (*os.File, hostfs.FileMeta, error) {
	if err := s.policy.CheckPrefix(p, mutation); err != nil {
		return nil, hostfs.FileMeta{}, err
	}
	f, info, finalPath, err := s.policy.OpenRead(p)
	if err != nil {
		return nil, hostfs.FileMeta{}, err
	}
	if err := s.policy.CheckOpened(p, info, finalPath, mutation); err != nil {
		_ = f.Close()
		return nil, hostfs.FileMeta{}, err
	}
	return f, info, nil
}
