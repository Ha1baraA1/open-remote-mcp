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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func testAgentLogDirectory(t *testing.T) string {
	t.Helper()
	root, err := hostfs.OpenDirResolved(t.TempDir())
	testutil.NoError(t, err)
	defer root.Close()
	dir, err := root.CreateDirNoFollow("logs", hostfs.SecPrivate)
	testutil.NoError(t, err)
	defer dir.Close()
	return dir.Path()
}

func testAgentLogFile(t *testing.T, dir string) *os.File {
	t.Helper()
	file, err := OpenAgentLogFile(dir, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })
	return file
}

func TestAgentLoggerSwitchKeepsLevelAndDestinationTogether(t *testing.T) {
	var stdout bytes.Buffer
	a := NewAgentLogger(&stdout)
	defer a.Close()
	log := a.Logger().With("call_id", "call-1")
	log.Debug("hidden before switch")
	log.Info("before switch")
	file := testAgentLogFile(t, testAgentLogDirectory(t))
	testutil.NoError(t, a.Configure(t.Context(), true, file))
	log.Debug("in debug file", "argument", "concrete value")
	testutil.Require(t, log.Enabled(t.Context(), slog.LevelDebug), "DEBUG did not become enabled")
	testutil.NoError(t, a.Configure(t.Context(), false, nil))
	// The handler may receive a DEBUG record already accepted by Enabled.
	record := slog.NewRecord(time.Now(), slog.LevelDebug, "stale debug record", 0)
	testutil.NoError(t, log.Handler().Handle(t.Context(), record))
	log.Info("after switch")
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("switched away from log file without closing it: %v", err)
	}
	contents, err := os.ReadFile(file.Name())
	testutil.NoError(t, err)
	if !strings.Contains(string(contents), `"call_id":"call-1","argument":"concrete value"`) || strings.Contains(string(contents), "switch") {
		t.Fatalf("unexpected file log %s", contents)
	}
	output := stdout.String()
	if !strings.Contains(output, "before switch") || !strings.Contains(output, "after switch") || strings.Contains(output, `"level":"DEBUG"`) {
		t.Fatalf("unexpected stdout log %s", output)
	}
}

func TestAgentLogFileRetentionAndAutoRotation(t *testing.T) {
	dir := testAgentLogDirectory(t)
	marker := filepath.Join(dir, "keep.txt")
	other := filepath.Join(dir, agentLogFilePrefix+"000-backup"+agentLogFileSuffix)
	for _, path := range []string{marker, other} {
		testutil.NoError(t, os.WriteFile(path, []byte("ok"), 0600))
	}
	for i := 0; i < maxRetainedAgentLogFiles+3; i++ {
		f := testAgentLogFile(t, dir)
		_ = f.Close()
	}
	entries, err := os.ReadDir(dir)
	testutil.NoError(t, err)
	for _, path := range []string{marker, other} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("prune removed unrelated file: %v", err)
		}
	}
	if len(entries) != maxRetainedAgentLogFiles+2 {
		t.Fatalf("retained %d entries, want %d log files and both markers", len(entries), maxRetainedAgentLogFiles)
	}

	// Verify auto-rotation switches files, updates CurrentFile, prunes oldest, and loses no logs.
	rotDir := testAgentLogDirectory(t)
	var stdout bytes.Buffer
	a := NewAgentLogger(&stdout)
	a.maxFileBytes = 256
	defer a.Close()
	rotate := func() (*os.File, error) {
		return OpenAgentLogFile(rotDir, nil)
	}
	first, err := rotate()
	testutil.NoError(t, err)
	testutil.NoError(t, a.Configure(t.Context(), true, first, rotate))
	if a.CurrentFile() != first.Name() {
		t.Fatalf("CurrentFile() = %q, want %q", a.CurrentFile(), first.Name())
	}
	// Write 4 records that will rotate across multiple files without exceeding maxRetainedAgentLogFiles.
	for i := 0; i < 4; i++ {
		a.Logger().Debug("rot-msg", "seq", i, "data", strings.Repeat("a", 150))
	}
	if a.CurrentFile() == first.Name() {
		t.Fatalf("expected rotation to switch away from initial file %q", first.Name())
	}
	if _, err := first.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("rotated file was not closed: %v", err)
	}
	var combined strings.Builder
	rotEntries, err := os.ReadDir(rotDir)
	testutil.NoError(t, err)
	if len(rotEntries) < 2 {
		t.Fatalf("expected at least 2 rotated files, got %d", len(rotEntries))
	}
	for _, entry := range rotEntries {
		raw, err := os.ReadFile(filepath.Join(rotDir, entry.Name()))
		testutil.NoError(t, err)
		combined.Write(raw)
	}
	for i := 0; i < 4; i++ {
		want := `"seq":` + string(rune('0'+i))
		if !strings.Contains(combined.String(), want) {
			t.Fatalf("rotated logs lost record %s: %s", want, combined.String())
		}
	}

	// Write many more records to verify retention cap is enforced during auto-rotation.
	for i := 0; i < 20; i++ {
		a.Logger().Debug("burst", "seq", i, "data", strings.Repeat("b", 150))
	}
	rotEntries, err = os.ReadDir(rotDir)
	testutil.NoError(t, err)
	if len(rotEntries) != maxRetainedAgentLogFiles {
		t.Fatalf("retained %d rotated files, want %d", len(rotEntries), maxRetainedAgentLogFiles)
	}
}

func TestAgentLoggerDualWritesInfoAndAboveToStdout(t *testing.T) {
	dir := testAgentLogDirectory(t)
	var stdout bytes.Buffer
	a := NewAgentLogger(&stdout)
	defer a.Close()
	file := testAgentLogFile(t, dir)
	testutil.NoError(t, a.Configure(t.Context(), true, file))
	a.Logger().Debug("debug-only-event")
	a.Logger().Info("info-dual-event")
	a.Logger().Warn("warn-dual-event")
	a.Close()

	fileRaw, err := os.ReadFile(file.Name())
	testutil.NoError(t, err)
	fileText := string(fileRaw)
	for _, want := range []string{"debug-only-event", "info-dual-event", "warn-dual-event"} {
		testutil.Requiref(t, strings.Contains(fileText, want), "file log missing %q: %s", want, fileText)
	}
	outText := stdout.String()
	testutil.Requiref(t, !strings.Contains(outText, "debug-only-event"), "DEBUG record leaked to stdout: %s", outText)
	for _, want := range []string{"info-dual-event", "warn-dual-event"} {
		testutil.Requiref(t, strings.Contains(outText, want), "stdout missing %q: %s", want, outText)
	}
}

func TestAgentLoggerRotationFailureFallsBackToStdout(t *testing.T) {
	dir := testAgentLogDirectory(t)
	var stdout bytes.Buffer
	a := NewAgentLogger(&stdout)
	a.maxFileBytes = 128
	defer a.Close()
	file := testAgentLogFile(t, dir)
	testutil.NoError(t, a.Configure(t.Context(), true, file, func() (*os.File, error) {
		return nil, errors.New("disk full")
	}))
	a.Logger().Debug("first-record", "data", strings.Repeat("x", 100))
	a.Logger().Debug("private-rotation-trigger", "data", strings.Repeat("y", 100))
	a.Logger().Debug("private-after-failed-rotation")
	a.Logger().Warn("after-fallback-warn")

	if a.CurrentFile() != "" {
		t.Fatalf("CurrentFile() = %q after fallback, want empty", a.CurrentFile())
	}
	select {
	case <-a.LogFallbacks():
	default:
		t.Fatal("rotation fallback did not notify the runtime reporter")
	}
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("old file was not closed on rotation failure: %v", err)
	}
	outText := stdout.String()
	if strings.Contains(outText, "private-") || a.Logger().Enabled(t.Context(), slog.LevelDebug) {
		t.Fatalf("DEBUG remained enabled on fallback: %s", outText)
	}
	for _, want := range []string{
		"agent debug log file rotation failed; falling back to stdout",
		"disk full",
		"after-fallback-warn",
	} {
		testutil.Requiref(t, strings.Contains(outText, want), "stdout missing %q after rotation failure: %s", want, outText)
	}
}

func TestAgentLoggerFallsBackOnWriteFailureAndRestoresDebug(t *testing.T) {
	for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo} {
		t.Run(level.String(), func(t *testing.T) {
			dir := testAgentLogDirectory(t)
			file := testAgentLogFile(t, dir)
			testutil.NoError(t, file.Close())
			readOnly, err := os.Open(file.Name())
			testutil.NoError(t, err)
			defer readOnly.Close()
			var stdout bytes.Buffer
			a := NewAgentLogger(&stdout)
			defer a.Close()
			testutil.NoError(t, a.Configure(t.Context(), true, readOnly))

			log := a.Logger()
			log.Log(t.Context(), level, "failed record")
			log.Debug("private during fallback")
			log.Info("visible during fallback")
			testutil.Require(t, a.CurrentFile() == "" && !log.Enabled(t.Context(), slog.LevelDebug), "failed log file remained active")
			select {
			case <-a.LogFallbacks():
			default:
				t.Fatal("write failure did not report the fallback")
			}
			if _, err := readOnly.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("failed file was not closed: %v", err)
			}

			replacement := testAgentLogFile(t, dir)
			if err := a.Configure(t.Context(), true, replacement); err != nil {
				_ = replacement.Close()
				t.Fatal(err)
			}
			log.Debug("private after recovery")
			a.Close()
			contents, err := os.ReadFile(replacement.Name())
			testutil.Requiref(t, err == nil && strings.Contains(string(contents), "private after recovery"), "restored log missed DEBUG: %s, %v", contents, err)
			output := stdout.String()
			if strings.Contains(output, "private ") || !strings.Contains(output, "visible during fallback") ||
				strings.Count(output, "agent log file write failed") != 1 {
				t.Fatalf("wrong fallback output: %s", output)
			}
			count := strings.Count(output, "failed record")
			if (level == slog.LevelDebug && count != 0) || (level == slog.LevelInfo && count != 1) {
				t.Fatalf("failed %s record was emitted %d times: %s", level, count, output)
			}
		})
	}
}

// triggerLogRotation starts an oversized write and waits for the rotation
// callback to block. The returned function resumes it and joins the writer.
func triggerLogRotation(t *testing.T, a *AgentLogger, entered <-chan struct{}, release chan struct{}) func() {
	t.Helper()
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.Logger().Debug("trigger", "payload", strings.Repeat("x", int(a.maxFileBytes)))
	}()
	await := func(ch <-chan struct{}, action string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("rotation did not %s", action)
		}
	}
	await(entered, "start")
	return func() {
		t.Helper()
		resume()
		await(done, "finish")
	}
}

func blockLogRotation(t *testing.T, a *AgentLogger, dir string, before func()) (*os.File, func() *os.File) {
	t.Helper()
	file := testAgentLogFile(t, dir)
	entered, release := make(chan struct{}), make(chan struct{})
	var opened *os.File
	rotate := func() (*os.File, error) {
		if before != nil {
			before()
		}
		close(entered)
		<-release
		var err error
		opened, err = OpenAgentLogFile(dir, nil)
		return opened, err
	}
	testutil.NoError(t, a.Configure(t.Context(), true, file, rotate))
	a.Logger().Debug("first")
	finish := triggerLogRotation(t, a, entered, release)
	return file, func() *os.File {
		finish()
		return opened
	}
}

func TestAgentLoggerRotationAllowsReentryAndConcurrentReconfiguration(t *testing.T) {
	var stdout bytes.Buffer
	a := NewAgentLogger(&stdout)
	defer a.Close()
	a.maxFileBytes = 512
	file, finish := blockLogRotation(t, a, testAgentLogDirectory(t), func() {
		a.Logger().Info("rotation callback reentered logger")
	})
	progress := make(chan error, 1)
	go func() {
		a.Logger().Debug("parallel record")
		progress <- a.Configure(context.Background(), false, nil)
	}()
	select {
	case err := <-progress:
		testutil.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("logging or configuration blocked behind the rotation callback")
	}
	opened := finish()
	testutil.Require(t, opened != nil, "rotation failed to create a file")
	if _, err := opened.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("stale replacement was not closed: %v", err)
	}
	if a.CurrentFile() != "" || strings.Contains(stdout.String(), `"msg":"trigger"`) {
		t.Fatalf("stale rotation overrode the new configuration: %s", stdout.String())
	}
	contents, err := os.ReadFile(file.Name())
	testutil.NoError(t, err)
	for _, want := range []string{"rotation callback reentered logger", "parallel record"} {
		testutil.Requiref(t, strings.Contains(string(contents), want), "missing %q while rotation was pending: %s", want, contents)
	}
}

func TestAgentLoggerBoundsFileWhileRotationIsPending(t *testing.T) {
	var stdout bytes.Buffer
	a := NewAgentLogger(&stdout)
	defer a.Close()
	a.maxFileBytes = 512
	file, finish := blockLogRotation(t, a, testAgentLogDirectory(t), nil)
	for range 1000 {
		a.Logger().Debug("private-record", "payload", strings.Repeat("x", 512))
	}
	a.Logger().Info("important-record", "payload", strings.Repeat("y", 512))
	info, err := file.Stat()
	if err != nil || info.Size() > a.maxFileBytes {
		t.Fatalf("file grew beyond the limit while rotating: %v, %v", info, err)
	}
	finish()
	output := stdout.String()
	if strings.Contains(output, "private-record") || !strings.Contains(output, "important-record") {
		t.Fatalf("incorrect stdout during rotation: %s", output)
	}
	if count := strings.Count(output, "file log records are being dropped"); count != 1 {
		t.Fatalf("got %d overflow warnings, want 1: %s", count, output)
	}
}

func TestAgentLoggerSerializesRotationAcrossSetDebug(t *testing.T) {
	dir := testAgentLogDirectory(t)
	for range maxRetainedAgentLogFiles - 1 {
		f := testAgentLogFile(t, dir)
		_ = f.Close()
	}
	a := NewAgentLogger(io.Discard)
	defer a.Close()
	a.maxFileBytes = 512
	_, finish := blockLogRotation(t, a, dir, nil)
	var mu sync.Mutex
	rotations := 0
	latest := func() (*os.File, error) {
		mu.Lock()
		rotations++
		mu.Unlock()
		return OpenAgentLogFile(dir, nil)
	}
	for range 5 {
		if _, err := a.SetDebug(t.Context(), true, latest); err != nil {
			t.Fatal(err)
		}
		a.Logger().Debug("concurrent", "payload", strings.Repeat("x", 512))
	}
	mu.Lock()
	started := rotations
	mu.Unlock()
	testutil.Requiref(t, started == 0, "started %d overlapping rotations", started)
	if _, err := os.Stat(a.CurrentFile()); err != nil {
		t.Fatalf("active file disappeared while rotation was pending: %v", err)
	}
	finish()
	a.Logger().Debug("next rotation")
	mu.Lock()
	started = rotations
	mu.Unlock()
	testutil.Requiref(t, started == 1, "latest callback ran %d times, want 1", started)
	if _, err := os.Stat(a.CurrentFile()); err != nil {
		t.Fatalf("active replacement file disappeared: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != maxRetainedAgentLogFiles {
		t.Fatalf("retained %d files: %v", len(entries), err)
	}
}

func TestAgentLoggerNewDirectoryRotatesWhileOldRotationIsBlocked(t *testing.T) {
	oldDir, newDir := testAgentLogDirectory(t), testAgentLogDirectory(t)
	a := NewAgentLogger(io.Discard)
	defer a.Close()
	a.maxFileBytes = 256
	_, finish := blockLogRotation(t, a, oldDir, nil)
	newRotate := func() (*os.File, error) { return OpenAgentLogFile(newDir, nil) }
	newFile, err := newRotate()
	testutil.NoError(t, err)
	testutil.NoError(t, a.Configure(t.Context(), true, newFile, newRotate))
	a.Logger().Debug("new first")
	a.Logger().Debug("new trigger", "payload", strings.Repeat("y", 256))
	if current := a.CurrentFile(); current == newFile.Name() || filepath.Dir(current) != newDir {
		t.Fatalf("new destination did not rotate: %q", current)
	}
	finish()
}

func TestAgentExecutionRetainsPreviewWhenStreamLogIsDropped(t *testing.T) {
	dir := testAgentLogDirectory(t)
	var stdout bytes.Buffer
	a := NewAgentLogger(&stdout)
	defer a.Close()
	a.maxFileBytes = 256
	file := testAgentLogFile(t, dir)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	rotate := func() (*os.File, error) {
		once.Do(func() {
			close(entered)
			<-release
		})
		return OpenAgentLogFile(dir, nil)
	}
	testutil.NoError(t, a.Configure(t.Context(), true, file, rotate))
	ctx := WithAgentExecution(t.Context(), a.Logger(), slog.String("job_id", "dropped-stream"), "pc", "run_command", json.RawMessage(`{}`))
	finish := triggerLogRotation(t, a, entered, release)
	output := "stream-result-marker" + strings.Repeat("x", 512)
	if _, err := AgentCommandWriter(ctx, "stdout", io.Discard).Write([]byte(output)); err != nil {
		t.Fatal(err)
	}
	finish()
	LogAgentResult(ctx, device.Result{Value: map[string]any{"stdout": output}})
	raw, err := os.ReadFile(a.CurrentFile())
	if err != nil || !strings.Contains(string(raw), `"msg":"agent tool result"`) || !strings.Contains(string(raw), "stream-result-marker") {
		t.Fatalf("missing result preview after dropped stream: %s (%v)", raw, err)
	}
	testutil.Require(t, !strings.Contains(stdout.String(), "stream-result-marker"), "DEBUG command output leaked to stdout")
}

func TestAgentLoggerNilOutputs(t *testing.T) {
	a := NewAgentLogger(nil)
	a.Logger().Info("discarded")
	file := testAgentLogFile(t, testAgentLogDirectory(t))
	a.maxFileBytes = 1
	testutil.NoError(t, a.Configure(t.Context(), true, file, func() (*os.File, error) { return nil, nil }))
	a.Logger().Debug("first")
	a.Logger().Debug("fallback")
	testutil.Require(t, a.CurrentFile() == "", "nil rotation replacement did not fall back to stdout")
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("file was not closed after nil rotation replacement: %v", err)
	}
	a.Close()
}

func TestAgentLoggerCanRetryAfterRotationPanic(t *testing.T) {
	dir := testAgentLogDirectory(t)
	a := NewAgentLogger(io.Discard)
	defer a.Close()
	a.maxFileBytes = 1
	file := testAgentLogFile(t, dir)
	rotations := 0
	rotate := func() (*os.File, error) {
		rotations++
		if rotations == 1 {
			panic("rotation panic")
		}
		return OpenAgentLogFile(dir, nil)
	}
	testutil.NoError(t, a.Configure(t.Context(), true, file, rotate))
	a.Logger().Debug("first")
	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected rotation panic")
			}
		}()
		a.Logger().Debug("trigger panic")
	}()
	a.Logger().Debug("retry")
	if rotations != 2 || a.CurrentFile() == file.Name() {
		t.Fatalf("rotation was not retried after panic: rotations=%d, file=%q", rotations, a.CurrentFile())
	}
}

func TestAgentLoggerPreservesAttributesAndGroups(t *testing.T) {
	var out bytes.Buffer
	a := NewAgentLogger(&out)
	defer a.Close()
	value := map[string]int{"n": 1}
	log := a.Logger().With("outer", 1, "snapshot", value).WithGroup("group").With("inner", 2)
	value["n"] = 2
	log.Info("grouped", "record", 3)
	var got struct {
		Outer    int            `json:"outer"`
		Snapshot map[string]int `json:"snapshot"`
		Group    struct {
			Inner  int `json:"inner"`
			Record int `json:"record"`
		} `json:"group"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Outer != 1 || got.Snapshot["n"] != 1 || got.Group.Inner != 2 || got.Group.Record != 3 {
		t.Fatalf("attributes and groups not preserved: %s (error: %v)", out.String(), err)
	}
}

func TestAgentExecutionMidCommandDebugKeepsResultOutput(t *testing.T) {
	var logs bytes.Buffer
	a := NewAgentLogger(&logs)
	defer a.Close()

	// Start command with DEBUG disabled; first half of output is missed by streaming logger.
	ctx := WithAgentExecution(t.Context(), a.Logger(), slog.String("call_id", "mid-1"), "pc", "run_command", json.RawMessage(`{"command":"echo hi"}`))
	w := AgentCommandWriter(ctx, "stdout", io.Discard)
	if _, err := w.Write([]byte("first-half-")); err != nil {
		t.Fatal(err)
	}
	// Enable DEBUG mid-command.
	testutil.NoError(t, a.Configure(t.Context(), true, nil))
	if _, err := w.Write([]byte("second-half")); err != nil {
		t.Fatal(err)
	}
	LogAgentResult(ctx, device.Result{
		Value: map[string]any{"exit_code": 0, "stdout": "first-half-second-half", "stderr": ""},
	})
	out := logs.String()
	if strings.Contains(out, `"msg":"agent tool input"`) || strings.Contains(out, `"output":"first-half-`) {
		t.Fatalf("DEBUG logged input or streamed output captured before enablement: %s", out)
	}
	if !strings.Contains(out, `"msg":"agent command output"`) || !strings.Contains(out, `"output":"second-half"`) {
		t.Fatalf("expected streamed second-half output: %s", out)
	}
	if !strings.Contains(out, `"stdout":"first-half-second-half"`) {
		t.Fatalf("expected full stdout preserved in agent tool result when earlier output was missed: %s", out)
	}
}

func TestAgentExecutionSanitizesImageAndSplitsUTF8AcrossWrites(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// 1) Image data must be summarized without base64 payload.
	ctxImg := WithAgentExecution(context.Background(), logger, slog.String("call_id", "1"), "pc", "read_image", json.RawMessage(`{}`))
	LogAgentResult(ctxImg, device.Result{
		Value: map[string]any{"path": "a.png"},
		Image: &device.Image{MIMEType: "image/png", Data: bytes.Repeat([]byte{0x89, 0x50, 0x4e, 0x47}, 1024)},
	})
	if strings.Contains(logs.String(), "iVBORw") || !strings.Contains(logs.String(), `"bytes":4096`) {
		t.Fatalf("image result not properly summarized: %s", logs.String())
	}

	// 2) Multi-byte UTF-8 rune split across Write() calls must stay utf-8.
	logs.Reset()
	ctxCmd := WithAgentExecution(context.Background(), logger, slog.String("call_id", "2"), "pc", "run_command", json.RawMessage(`{}`))
	w := AgentCommandWriter(ctxCmd, "stdout", io.Discard)
	runeBytes := []byte("中文测试")
	if _, err := w.Write(runeBytes[:4]); err != nil { // splits '文' (bytes 3..5)
		t.Fatal(err)
	}
	if _, err := w.Write(runeBytes[4:]); err != nil {
		t.Fatal(err)
	}
	LogAgentResult(ctxCmd, device.Result{
		Value: map[string]any{"exit_code": 0, "stdout": "中文测试", "stderr": ""},
	})
	out := logs.String()
	testutil.Requiref(t, !strings.Contains(out, `"encoding":"base64"`), "split valid UTF-8 fell back to base64: %s", out)
	testutil.Requiref(t, strings.Contains(out, `"stdout":"中文测试"`), "expected a bounded stdout preview in agent tool result: %s", out)

	// 3) Large non-streamed text field is truncated for debug log.
	logs.Reset()
	ctxFile := WithAgentExecution(context.Background(), logger, slog.String("call_id", "3"), "pc", "read_file", json.RawMessage(`{}`))
	huge := strings.Repeat("界", maxDebugResultJSONBytes)
	LogAgentResult(ctxFile, device.Result{
		Value: map[string]any{"content": huge},
	})
	fileLog := logs.String()
	if !strings.Contains(fileLog, `"log_truncated":true`) || len(fileLog) >= len(huge) {
		t.Fatalf("large read_file result was not truncated for debug log (len=%d)", len(fileLog))
	}
}
