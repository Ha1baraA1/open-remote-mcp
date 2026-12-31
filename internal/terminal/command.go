package terminal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	maxOutput             = limits.TextOutputBytes
	maxInput              = limits.TerminalInputBytes
	maxJobTimeout         = limits.JobMaxTimeoutSeconds * time.Second
	stderrReserve         = 64 << 10
	maxCommandSeconds     = 45
	defaultCommandSeconds = 20
)

type commandArgs struct {
	Command string   `json:"command"`
	Cwd     string   `json:"cwd"`
	Stdin   string   `json:"stdin"`
	Env     envInput `json:"env,omitempty"`
	Timeout *int     `json:"timeout_seconds,omitempty"`
}

type commandResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
}

func decodeArgs(raw json.RawMessage, dst any, rejectNullFields ...string) error {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if len(raw) > (2*maxInput+maxEnvBytes)*6+(32<<10) {
		return errors.New("arguments are too large")
	}
	if err := strictjson.DecodeBytes(raw, dst, strictjson.Options{RejectNullFields: rejectNullFields}); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func decodeCommand(raw json.RawMessage, requestTimeout time.Duration) (commandArgs, time.Duration, error) {
	var args commandArgs
	if err := decodeArgs(raw, &args, "timeout_seconds", "cwd", "stdin", "env"); err != nil {
		return args, 0, err
	}
	if strings.TrimSpace(args.Command) == "" || len(args.Command) > maxInput || strings.ContainsRune(args.Command, 0) {
		return args, 0, fmt.Errorf("command must be nonempty, at most %d KiB and contain no NUL", maxInput>>10)
	}
	if len(args.Stdin) > maxInput || strings.ContainsRune(args.Stdin, 0) {
		return args, 0, fmt.Errorf("stdin must be at most %d KiB and contain no NUL", maxInput>>10)
	}
	timeout, err := effectiveTimeout(args.Timeout, requestTimeout)
	return args, timeout, err
}

func validateRequestTimeout(timeout time.Duration) error {
	if timeout != 0 && (timeout < time.Second || timeout > maxJobTimeout) {
		return errors.New("job timeout must be between 1 second and 2 hours")
	}
	return nil
}

func effectiveTimeout(explicitSeconds *int, requestTimeout time.Duration) (time.Duration, error) {
	if err := validateRequestTimeout(requestTimeout); err != nil {
		return 0, err
	}
	if explicitSeconds == nil {
		if requestTimeout > 0 {
			return requestTimeout, nil
		}
		return defaultCommandSeconds * time.Second, nil
	}
	maximum := maxCommandSeconds
	if requestTimeout > 0 {
		maximum = limits.JobMaxTimeoutSeconds
	}
	if *explicitSeconds < 1 || *explicitSeconds > maximum {
		return 0, fmt.Errorf("timeout_seconds must be between 1 and %d", maximum)
	}
	timeout := time.Duration(*explicitSeconds) * time.Second
	if requestTimeout > 0 {
		timeout = min(timeout, requestTimeout)
	}
	return timeout, nil
}

func commandDirectory(workspace, value string) (string, error) {
	if value == "" {
		return workspace, nil
	}
	if strings.ContainsRune(value, 0) || len(value) > 4096 {
		return "", errors.New("invalid working directory")
	}
	if !filepath.IsAbs(value) {
		if filepath.VolumeName(value) != "" || os.IsPathSeparator(value[0]) {
			return "", errors.New("working directory must be absolute or relative to the workspace")
		}
		value = filepath.Join(workspace, value)
	}
	path, err := filepath.Abs(value)
	if err != nil {
		return "", errors.New("invalid working directory")
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return "", errors.New("working directory does not exist or is not a directory")
	}
	return path, nil
}

type commandCapture struct {
	mu        sync.Mutex
	stdout    bytes.Buffer
	stderr    bytes.Buffer
	truncated bool
}

type commandStream struct {
	capture *commandCapture
	stderr  bool
}

func (w commandStream) Write(p []byte) (int, error) {
	capture := w.capture
	capture.mu.Lock()
	defer capture.mu.Unlock()
	dest := &capture.stdout
	if w.stderr {
		dest = &capture.stderr
		reserved := min(stderrReserve, capture.stderr.Len()+len(p))
		if limit := maxOutput - reserved; capture.stdout.Len() > limit {
			capture.stdout.Truncate(limit)
			capture.truncated = true
		}
	}
	space := maxOutput - capture.stdout.Len() - capture.stderr.Len()
	n := min(space, len(p))
	_, _ = dest.Write(p[:n])
	capture.truncated = capture.truncated || n < len(p)
	return len(p), nil
}

// result runs after both command writers have finished. The result budget
// includes both JSON strings; TextOutputBytes reserves room for the outer frame.
func (c *commandCapture) result(err error, commandTimeout bool) device.Result {
	stdout, stderr := c.stdout.String(), c.stderr.String()
	_, reservedJSON := limits.JSONEscapedStringPrefix(stderr[:min(stderrReserve, len(stderr))], maxOutput)
	budget := maxOutput
	truncated := c.truncated
	message, status := "", ""
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
			// The wire uses a signed 32-bit exit code. -1 also represents
			// process exits for which the OS reports no portable exit code.
			if code < -1 || code > math.MaxInt32 {
				code = -1
			}
		} else {
			rawMessage := err.Error()
			var messageJSON int
			message, messageJSON = limits.JSONEscapedStringPrefix(rawMessage, budget-reservedJSON-2)
			budget -= messageJSON
			truncated = truncated || len(message) < len(rawMessage)
			switch {
			case errors.Is(err, context.DeadlineExceeded):
				if commandTimeout {
					status = device.StatusCommandTimeout
				} else {
					status = device.StatusTimeout
				}
			case errors.Is(err, context.Canceled):
				status = device.StatusCancelled
			default:
				status = device.StatusCommandFailed
			}
		}
	}
	out, outJSON := limits.JSONEscapedStringPrefix(stdout, budget-reservedJSON)
	errOut, _ := limits.JSONEscapedStringPrefix(stderr, budget-outJSON)
	if len(out) < len(stdout) {
		out = strings.Clone(out)
		truncated = true
	}
	if len(errOut) < len(stderr) {
		errOut = strings.Clone(errOut)
		truncated = true
	}
	meta := &device.ResultMeta{Truncated: truncated, Status: status}
	if status != "" {
		return device.Result{
			IsError: true,
			Meta:    meta,
			Value:   map[string]any{"error": message, "status": status, "stdout": out, "stderr": errOut, "truncated": truncated},
		}
	}
	meta.ExitCode = &code
	return device.Result{Meta: meta, Value: commandResult{ExitCode: code, Stdout: out, Stderr: errOut, Truncated: truncated}}
}

type limitedBuffer struct {
	mu        sync.Mutex
	buf       []byte
	start     int // Oldest byte when a tail buffer wraps.
	limit     int
	truncated bool
	tail      bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	size, n := len(b.buf), len(p)
	needed := min(size+n, b.limit)
	if needed > cap(b.buf) {
		grown := make([]byte, needed, min(b.limit, max(needed, 2*cap(b.buf))))
		copy(grown, b.buf)
		b.buf = grown
	} else {
		b.buf = b.buf[:needed]
	}
	overflow := size+n > b.limit
	b.truncated = b.truncated || overflow
	switch {
	case !b.tail || !overflow:
		copy(b.buf[size:], p)
	case n >= b.limit:
		copy(b.buf, p[n-b.limit:])
		b.start = 0
	default:
		end := (b.start + size) % b.limit
		first := copy(b.buf[end:], p)
		copy(b.buf, p[first:])
		b.start = (end + n) % b.limit
	}
	return n, nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.start == 0 {
		return string(b.buf)
	}
	var result strings.Builder
	result.Grow(len(b.buf))
	result.Write(b.buf[b.start:])
	result.Write(b.buf[:b.start])
	return result.String()
}

func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
