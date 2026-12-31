//go:build linux || windows || darwin

package diagnostics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

const (
	agentLogFilePrefix       = ".remote-mcp-agent-"
	agentLogFileSuffix       = ".log"
	agentLogFileLayout       = agentLogFilePrefix + "20060102T150405.000000000Z" + agentLogFileSuffix
	maxRetainedAgentLogFiles = 5
	maxAgentLogFileBytes     = 64 << 20
	maxPooledLogBufferBytes  = 64 << 10
)

var agentLogBuffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// AgentLogger changes its level and destination together for the same logger.
type AgentLogger struct {
	mu           sync.Mutex
	stdoutMu     sync.Mutex
	level        slog.LevelVar
	stdout       io.Writer
	file         *os.File
	logFallback  chan struct{}
	rotate       func() (*os.File, error)
	rotations    map[string]*agentLogRotation
	fileBytes    int64
	maxFileBytes int64
	logger       *slog.Logger
}

type agentLogRotation struct {
	file   *os.File
	stale  bool
	warned bool
}

func NewAgentLogger(stdout io.Writer) *AgentLogger {
	if stdout == nil {
		stdout = io.Discard
	}
	a := &AgentLogger{stdout: stdout, logFallback: make(chan struct{}, 1), maxFileBytes: maxAgentLogFileBytes}
	a.logger = slog.New(&agentLogHandler{agent: a})
	return a
}

func (a *AgentLogger) Logger() *slog.Logger { return a.logger }

// LogFallbacks wakes the caller to read the active destination after a file error.
func (a *AgentLogger) LogFallbacks() <-chan struct{} { return a.logFallback }

// CurrentFile returns the active log file path, or "" when writing to stdout.
func (a *AgentLogger) CurrentFile() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file == nil {
		return ""
	}
	return a.file.Name()
}

// Configure takes ownership of file on success. A nil file selects stdout.
// An optional rotate callback opens a replacement file when the active file reaches maxFileBytes.
func (a *AgentLogger) Configure(ctx context.Context, debug bool, file *os.File, rotate ...func() (*os.File, error)) error {
	a.mu.Lock()
	if err := ctx.Err(); err != nil {
		a.mu.Unlock()
		return err
	}
	previous := a.file
	a.file = file
	if previous != nil && previous != file {
		if rotation := a.rotations[agentLogDirectoryKey(previous)]; rotation != nil && rotation.file == previous {
			rotation.stale = true
		}
	}
	if file != nil && len(rotate) > 0 {
		a.rotate = rotate[0]
	} else {
		a.rotate = nil
	}
	if previous != file {
		a.fileBytes = 0
	}
	a.setDebugLevel(debug)
	a.mu.Unlock()
	if previous != nil && previous != file {
		_ = previous.Close()
	}
	return nil
}

// SetDebug updates the log level (and optional rotate callback) while keeping
// the currently active file, returning its path or "" if currently on stdout.
func (a *AgentLogger) SetDebug(ctx context.Context, debug bool, rotate ...func() (*os.File, error)) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if a.file == nil {
		return "", nil
	}
	if len(rotate) > 0 {
		a.rotate = rotate[0]
	}
	a.setDebugLevel(debug)
	return a.file.Name(), nil
}

func (a *AgentLogger) setDebugLevel(debug bool) {
	if debug {
		a.level.Set(slog.LevelDebug)
	} else {
		a.level.Set(slog.LevelInfo)
	}
}

func (a *AgentLogger) Close() { _ = a.Configure(context.Background(), false, nil) }

type agentLogHandler struct {
	agent *AgentLogger
	ops   []agentLogOperation
}

type agentLogOperation struct {
	attrs []slog.Attr
	group string
}

func (h *agentLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.agent.level.Level()
}

func (h *agentLogHandler) Handle(ctx context.Context, record slog.Record) error {
	if !h.Enabled(ctx, record.Level) {
		return nil
	}
	// Encode before touching logger state: rotation callbacks can themselves log.
	buf := agentLogBuffers.Get().(*bytes.Buffer)
	defer func() {
		if buf.Cap() <= maxPooledLogBufferBytes {
			buf.Reset()
			agentLogBuffers.Put(buf)
		}
	}()
	var encoder slog.Handler = slog.NewJSONHandler(buf, nil)
	for _, op := range h.ops {
		if op.group != "" {
			encoder = encoder.WithGroup(op.group)
		} else {
			encoder = encoder.WithAttrs(op.attrs)
		}
	}
	if err := encoder.Handle(ctx, record); err != nil {
		return err
	}
	return h.agent.writeRecord(record.Level, buf.Bytes())
}

func (h *agentLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	attrs = snapshotAgentLogAttrs(attrs)
	if len(attrs) == 0 {
		return h
	}
	ops := append(slices.Clone(h.ops), agentLogOperation{attrs: attrs})
	return &agentLogHandler{agent: h.agent, ops: ops}
}

// Match JSONHandler's eager formatting of With attributes, including groups
// and duplicate keys, without retaining caller-owned mutable values.
func snapshotAgentLogAttrs(attrs []slog.Attr) []slog.Attr {
	var buf bytes.Buffer
	encoder := slog.NewJSONHandler(&buf, nil).WithGroup("attrs").WithAttrs(attrs)
	if err := encoder.Handle(context.Background(), slog.NewRecord(time.Time{}, slog.LevelInfo, "", 0)); err != nil {
		return slices.Clone(attrs)
	}
	var envelope struct {
		Attrs json.RawMessage `json:"attrs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &envelope); err != nil {
		return slices.Clone(attrs)
	}
	if len(envelope.Attrs) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(envelope.Attrs))
	if _, err := decoder.Token(); err != nil {
		return slices.Clone(attrs)
	}
	var frozen []slog.Attr
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return slices.Clone(attrs)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return slices.Clone(attrs)
		}
		frozen = append(frozen, slog.Any(key.(string), value))
	}
	return frozen
}

func (h *agentLogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	ops := append(slices.Clone(h.ops), agentLogOperation{group: name})
	return &agentLogHandler{agent: h.agent, ops: ops}
}

func (a *AgentLogger) writeRecord(level slog.Level, record []byte) error {
	for {
		a.mu.Lock()
		// Enabled may have accepted the record before a concurrent level change.
		if level < a.level.Level() {
			a.mu.Unlock()
			return nil
		}
		var closeFiles []*os.File
		var fallbackErr error
		failureNotice := "agent debug log file rotation failed; falling back to stdout"
		limit := a.maxFileBytes
		var directory string
		var inFlight *agentLogRotation
		if a.file != nil {
			directory = agentLogDirectoryKey(a.file)
			inFlight = a.rotations[directory]
		}
		if a.file != nil && limit > 0 && a.fileBytes > 0 &&
			(a.fileBytes >= limit || int64(len(record)) > limit-a.fileBytes) && inFlight == nil {
			previous := a.file
			rotate := a.rotate
			if rotate == nil {
				fallbackErr = errors.New("agent log rotation is not configured")
				a.fallbackToStdoutLocked()
				closeFiles = append(closeFiles, previous)
			} else {
				rotation := &agentLogRotation{file: previous}
				if a.rotations == nil {
					a.rotations = make(map[string]*agentLogRotation)
				}
				a.rotations[directory] = rotation
				a.mu.Unlock()
				next, err := a.openRotation(directory, rotation, rotate)
				a.mu.Lock()
				stale := a.rotations[directory] != rotation || rotation.stale || a.file != previous
				if a.rotations[directory] == rotation {
					delete(a.rotations, directory)
				}
				if stale {
					if next != nil && next != a.file && next != previous {
						closeFiles = append(closeFiles, next)
					}
					a.mu.Unlock()
					closeAgentLogFiles(closeFiles)
					continue
				}
				if err == nil && (next == nil || next == previous) {
					err = errors.New("agent log rotation did not open a replacement file")
				}
				if err != nil {
					if next != nil && next != previous {
						closeFiles = append(closeFiles, next)
					}
					fallbackErr = err
					a.fallbackToStdoutLocked()
				} else {
					a.file, a.fileBytes = next, 0
				}
				closeFiles = append(closeFiles, previous)
			}
		}
		var writeErr error
		warnDropped := false
		// Configuration or a fallback may have changed the level during rotation.
		if a.file != nil && level >= a.level.Level() {
			inFlight = a.rotations[agentLogDirectoryKey(a.file)]
			if inFlight != nil && limit > 0 && (a.fileBytes >= limit || int64(len(record)) > limit-a.fileBytes) {
				if !inFlight.warned {
					inFlight.warned = true
					warnDropped = true
				}
			} else {
				var n int
				n, writeErr = a.file.Write(record)
				if writeErr != nil {
					fallbackErr = writeErr
					failureNotice = "agent log file write failed; falling back to stdout"
					closeFiles = append(closeFiles, a.file)
					a.fallbackToStdoutLocked()
				} else {
					a.fileBytes += int64(n)
				}
			}
		}
		stdoutOnly := a.file == nil
		writeStdout := level >= slog.LevelInfo || (stdoutOnly && level >= a.level.Level())
		a.mu.Unlock()
		closeAgentLogFiles(closeFiles)
		if fallbackErr != nil {
			_ = a.writeStdout(logFailureNotice(failureNotice, fallbackErr))
		}
		if warnDropped {
			_ = a.writeStdout([]byte("{\"level\":\"WARN\",\"msg\":\"agent log file limit reached while rotation is pending; file log records are being dropped\"}\n"))
		}
		if writeStdout {
			stdoutErr := a.writeStdout(record)
			if stdoutOnly {
				return stdoutErr
			}
		}
		return writeErr
	}
}

func (a *AgentLogger) fallbackToStdoutLocked() {
	a.file, a.fileBytes, a.rotate = nil, 0, nil
	a.level.Set(slog.LevelInfo)
	select {
	case a.logFallback <- struct{}{}:
	default:
	}
}

func agentLogDirectoryKey(file *os.File) string {
	return hostfs.CanonicalKey(filepath.Dir(file.Name()))
}

func (a *AgentLogger) openRotation(directory string, rotation *agentLogRotation, rotate func() (*os.File, error)) (*os.File, error) {
	completed := false
	defer func() {
		if !completed {
			a.mu.Lock()
			if a.rotations[directory] == rotation {
				delete(a.rotations, directory)
			}
			a.mu.Unlock()
		}
	}()
	file, err := rotate()
	completed = true
	return file, err
}

func (a *AgentLogger) writeStdout(record []byte) error {
	a.stdoutMu.Lock()
	defer a.stdoutMu.Unlock()
	_, err := a.stdout.Write(record)
	return err
}

func closeAgentLogFiles(files []*os.File) {
	for _, file := range files {
		_ = file.Close()
	}
}

func logFailureNotice(message string, err error) []byte {
	notice, _ := json.Marshal(map[string]string{"level": "WARN", "msg": message, "error": err.Error()})
	return append(notice, '\n')
}

// OpenAgentLogFile creates a private log in an existing host directory.
func OpenAgentLogFile(directory string, permits func(resolvedDirectory string) bool) (*os.File, error) {
	if !filepath.IsAbs(directory) || !device.ValidHostPath(directory) {
		return nil, errors.New("Agent log directory must be an absolute host path")
	}
	dir, err := hostfs.OpenDirResolved(filepath.Clean(directory))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if permits != nil && !permits(dir.Path()) {
		return nil, errors.New("Agent log directory must be outside the allowed file roots")
	}
	if err := dir.VerifySecurity(hostfs.SecRestricted, "Agent log directory"); err != nil {
		return nil, err
	}
	// File tools reserve .remote-mcp- names even if a directory is moved later.
	now := time.Now().UTC()
	for range 100 {
		name := now.Format(agentLogFileLayout)
		if !device.ValidHostPath(filepath.Join(dir.Path(), name)) {
			return nil, errors.New("invalid resolved Agent log path")
		}
		file, err := dir.CreatePrivateLogFile(name)
		if errors.Is(err, os.ErrExist) {
			now = now.Add(time.Nanosecond)
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := hostfs.VerifyPersistentSecurity(file); err != nil {
			return nil, errors.Join(err, file.Close(), dir.DeleteNoFollow(name))
		}
		pruneAgentLogFiles(dir, name)
		return file, nil
	}
	return nil, os.ErrExist
}

func pruneAgentLogFiles(dir *hostfs.Dir, keepName string) {
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeType != 0 || len(name) != len(agentLogFileLayout) {
			continue
		}
		if stamp, err := time.Parse(agentLogFileLayout, name); err != nil || stamp.Format(agentLogFileLayout) != name {
			continue
		}
		names = append(names, name)
	}
	removeCount := len(names) - maxRetainedAgentLogFiles
	if removeCount <= 0 {
		return
	}
	slices.Sort(names)
	for _, name := range names {
		if removeCount <= 0 {
			break
		}
		if name == keepName {
			continue
		}
		if err := dir.DeleteNoFollow(name); err == nil || errors.Is(err, os.ErrNotExist) {
			removeCount--
		}
	}
}
