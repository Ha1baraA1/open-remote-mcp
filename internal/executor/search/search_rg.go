//go:build linux || windows || darwin

package search

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/procgroup"
	"golang.org/x/sync/semaphore"
)

const (
	maxSearchStreamBytes = limits.TextReadBytes
	rgNegativeCacheTTL   = 60 * time.Second
	rgStartFailBackoff   = 30 * time.Second
	rgNotFound           = "rg_not_found"
	rgProbeFailed        = "rg_probe_failed"
	rgStartFailed        = "rg_start_failed"
	rgPathUnsafe         = "rg_path_unsafe"
)

var rgProcessOptions = procgroup.Options{GracePeriod: 0, HideWindow: true}

// Searches and capability probes share these slots across all engines.
var rgProcessSlots = semaphore.NewWeighted(2)

type rgProbeState struct {
	path      string
	reason    string
	expiresAt time.Time
}

type rgUnavailableError struct {
	reason string
	err    error
}

func (e *rgUnavailableError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("rg unavailable (%s)", e.reason)
}

func (e *rgUnavailableError) Unwrap() error { return e.err }

type rgStartError struct {
	err error
}

func (e *rgStartError) Error() string { return fmt.Sprintf("start rg: %v", e.err) }
func (e *rgStartError) Unwrap() error { return e.err }

// An unsafe working path affects this search, not the cached rg executable.
type rgPathError struct{ reason string }

func (e *rgPathError) Error() string { return "rg cannot safely search this path: " + e.reason }

var globNameEscaper = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`, `{`, `\{`, `}`, `\}`)

func rgBaseArgs() []string {
	return []string{"--no-config", "--no-follow", "--no-require-git", "--no-ignore-global", "--no-ignore-exclude", "--no-ignore-parent", "--color=never"}
}

func rgContentArgs(pattern string) []string {
	return []string{"--null", "--no-heading", "--with-filename", "--line-number", "--crlf", "--max-columns=500", "--max-columns-preview", "--", pattern}
}

func (e *Engine) rgArguments(root fspolicy.Path, includeIgnored bool) []string {
	args := rgBaseArgs()
	noiseDirs := defaultSearchNoiseDirs
	if includeIgnored {
		args = append(args, "--no-ignore")
		noiseDirs = vcsSearchDirs
	}
	denied, excludeRemote := e.policy.SearchExclusions(root)
	names := make([]string, 0, len(noiseDirs)+len(denied))
	names = append(names, noiseDirs...)
	names = append(names, denied...)
	globFlag := rgGlobFlag()
	for _, name := range names {
		escaped := globNameEscaper.Replace(name)
		args = append(args, globFlag, "!**/"+escaped, globFlag, "!**/"+escaped+"/**")
	}
	if excludeRemote {
		args = append(args, globFlag, "!**/.remote-mcp-*")
	}
	return args
}

func (e *Engine) probeRG(ctx context.Context, path string) error {
	if err := rgProcessSlots.Acquire(ctx, 1); err != nil {
		return err
	}
	defer rgProcessSlots.Release(1)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rgPath, release, err := e.pinRGExecutable(ctx, path)
	if err != nil {
		return err
	}
	if release != nil {
		defer release()
	}

	run := func(stdin io.Reader, args ...string) (string, error) {
		out := &cappedBuffer{max: 1024}
		cmd := exec.Command(rgPath, args...)
		cmd.Env, cmd.WaitDelay = cleanProbeEnv(e.env), time.Second
		cmd.Stdin, cmd.Stdout = stdin, out
		err := procgroup.Run(ctx, cmd, rgProcessOptions)
		return out.String(), err
	}
	version, err := run(nil, "--version")
	if err != nil {
		return fmt.Errorf("rg --version probe failed: %w", err)
	}
	if !strings.HasPrefix(version, "ripgrep ") {
		return errors.New("executable is not ripgrep")
	}
	dry, err := run(strings.NewReader("probe\n"), append(rgBaseArgs(), rgContentArgs("probe")...)...)
	if err != nil {
		return fmt.Errorf("rg capability probe failed: %w", err)
	}
	if !strings.Contains(dry, "\x001:probe") {
		return errors.New("rg capability probe produced unexpected output")
	}
	return nil
}

func (s *rgProbeState) current(now time.Time) bool {
	return s != nil && (s.path != "" || now.Before(s.expiresAt))
}

func (s *rgProbeState) result() (*rgProbeState, error) {
	if s.path == "" {
		return nil, &rgUnavailableError{reason: s.reason}
	}
	return s, nil
}

func (e *Engine) resolveRG(ctx context.Context) (*rgProbeState, error) {
	if cached := e.rgState.Load(); cached.current(e.now()) {
		return cached.result()
	}
	unlock, err := e.rgLock.Lock(ctx, struct{}{})
	if err != nil {
		return nil, err
	}
	defer unlock()
	if cached := e.rgState.Load(); cached.current(e.now()) {
		return cached.result()
	}

	rg, err := e.rgLocate(ctx, e.env, e.permitsRGExecutable)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		e.rgState.Store(&rgProbeState{reason: rgNotFound, expiresAt: e.now().Add(rgNegativeCacheTTL)})
		return nil, &rgUnavailableError{reason: rgNotFound, err: err}
	}
	if err := e.probeRG(ctx, rg); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		e.rgState.Store(&rgProbeState{reason: rgProbeFailed, expiresAt: e.now().Add(rgNegativeCacheTTL)})
		return nil, &rgUnavailableError{reason: rgProbeFailed, err: err}
	}
	resolved := &rgProbeState{path: rg}
	e.rgState.Store(resolved)
	return resolved, nil
}

func (e *Engine) permitsRGExecutable(resolved string) bool {
	return !e.policy.InsideAllowedRoots(resolved)
}

func (e *Engine) pinRGExecutable(ctx context.Context, path string) (string, func(), error) {
	resolved, release, err := e.rgCheck(ctx, path, true)
	if err != nil {
		return "", nil, err
	}
	if !e.permitsRGExecutable(resolved) {
		if release != nil {
			release()
		}
		return "", nil, &rgPathError{reason: "rg executable is inside the allowed roots"}
	}
	return resolved, release, nil
}

func (e *Engine) runRG(ctx context.Context, root searchRoot, args []string, consume func(*bufio.Reader) (bool, error)) error {
	return e.runRGProcess(ctx, func(executable string, run func(*exec.Cmd) error) error {
		return runRGCommand(ctx, executable, root, args, run)
	}, consume)
}

func (e *Engine) runRGProcess(ctx context.Context, command func(string, func(*exec.Cmd) error) error, consume func(*bufio.Reader) (bool, error)) error {
	resolved, err := e.resolveRG(ctx)
	if err != nil {
		return err
	}
	if err := rgProcessSlots.Acquire(ctx, 1); err != nil {
		return err
	}
	defer rgProcessSlots.Release(1)

	return command(resolved.path, func(cmd *exec.Cmd) error {
		path, release, err := e.pinRGExecutable(ctx, resolved.path)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			e.rgState.CompareAndSwap(resolved, nil)
			return &rgPathError{reason: "rg executable could not be verified"}
		}
		if release != nil {
			defer release()
		}
		cmd.Path, cmd.Args[0] = path, path
		cmd.Env = e.env
		if err := ctx.Err(); err != nil {
			return err
		}
		// Give rg the OS pipe directly. exec must not time out its own
		// stdout copier while a slow reader is still parsing the last output.
		out, writer, err := os.Pipe()
		if err != nil {
			return fmt.Errorf("open rg output pipe: %w", err)
		}
		defer out.Close()
		cmd.Stdout = writer
		process, err := procgroup.Start(cmd, rgProcessOptions)
		_ = writer.Close()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if cmd.Process == nil {
				e.rgState.CompareAndSwap(resolved, &rgProbeState{reason: rgStartFailed, expiresAt: e.now().Add(rgStartFailBackoff)})
				return &rgStartError{err: err}
			}
			return errRGSearch
		}
		stopRead := context.AfterFunc(ctx, func() {
			process.Kill()
			_ = out.Close()
		})
		defer stopRead()

		stop, readErr := consume(bufio.NewReaderSize(out, 8192))
		if stop || readErr != nil {
			process.Kill()
		}
		runErr := process.Wait(ctx)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case readErr != nil:
			return readErr
		case stop:
			return nil
		case runErr == nil:
			return nil
		}
		var exit *exec.ExitError
		if errors.As(runErr, &exit) && exit.ExitCode() == 1 {
			return nil
		}
		return errRGSearch
	})
}

// A child diagnostic can contain paths that are not authorized to return.
var errRGSearch = errors.New("rg search failed; check the regular expression and file permissions")

type rgBackend struct {
	e *Engine
}

func (b rgBackend) SearchFiles(ctx context.Context, req searchRequest) (FileResult, error) {
	return collectRG(ctx, b, req, fileSearchSelection(req),
		func(res *resultCollector[string], path, _ string) (bool, error) {
			p, f, _, err := b.e.openFile(path)
			if err != nil {
				res.Skipped++
				return false, nil
			}
			_ = f.Close()
			return !res.add(p.Display, searchJSONStringSize(p.Display)), nil
		})
}

func (b rgBackend) SearchContent(ctx context.Context, req searchRequest) (ContentResult, error) {
	cache := &searchReaderCache{}
	defer cache.close()
	selection := searchSelection{glob: compileSearchGlob(req.Glob), useGlob: req.Glob != "", content: true}
	return collectRG(ctx, b, req, selection, func(res *resultCollector[ContentMatch], path, line string) (bool, error) {
		prefix, _, ok := strings.Cut(line, ":")
		if !ok || prefix == "" {
			return false, errors.New("unexpected rg line record")
		}
		number, err := strconv.Atoi(prefix)
		if err != nil || number < 1 {
			return false, errors.New("unexpected rg line number")
		}
		state := cache.get(path)
		match, cut, err := b.e.searchPreview(ctx, state, path, number, req.ContextLines)
		if err != nil {
			res.Skipped++
			return false, ctx.Err()
		}
		res.Truncated = res.Truncated || cut
		return !res.add(match, match.jsonSize()), nil
	})
}

func collectRG[T any](ctx context.Context, b rgBackend, req searchRequest, selection searchSelection,
	visit func(*resultCollector[T], string, string) (bool, error)) (searchResult[T], error) {
	args := []string{"--files", "--null", "--"}
	delimiter, limit := byte(0), 4096
	if selection.content {
		// Binary diagnostics have no NUL separator. Read a line at a time
		// so such a diagnostic cannot hide the next file.
		args = rgContentArgs(req.Pattern)
		delimiter, limit = '\n', 8192
	}
	res := collect[T](req)
	scanned := 0
	var pending []byte
	skipped, truncated, err := b.runRequest(ctx, req, args, selection, func(reader *bufio.Reader, resolve rgPathResolver) (bool, error) {
		for {
			record, err := reader.ReadSlice(delimiter)
			if errors.Is(err, io.EOF) && len(record) == 0 {
				pending = pending[:0]
				return false, nil
			}
			if len(pending)+len(record) > limit || errors.Is(err, bufio.ErrBufferFull) {
				return false, errors.New("rg output record exceeds limit")
			}
			if err != nil {
				return false, err
			}
			scanned += len(record)
			if scanned > maxSearchStreamBytes {
				res.Truncated = true
				return true, nil
			}
			full := record
			if len(pending) > 0 {
				full = append(pending, record...)
			}
			nul := bytes.IndexByte(full, 0)
			if nul < 0 {
				if selection.content && !bytes.Contains(record, []byte(": binary file matches (found ")) {
					// File paths containing '\n' span multiple ReadSlice('\n') chunks before the NUL separator.
					pending = append(pending[:0], full...)
				} else {
					pending = pending[:0]
				}
				continue
			}
			pending = pending[:0]
			raw, line := string(full[:nul]), string(full[nul+1:])
			path, rel, err := resolve(raw)
			if err != nil || !selection.content && !selection.matchesSearch(rel, req.Root.path, req.Root.meta.IsDir) {
				continue
			}
			if stop, err := visit(&res, path, line); err != nil || stop {
				return stop, err
			}
		}
	})
	if err != nil {
		return searchResult[T]{}, err
	}
	res.Skipped += skipped
	res.Truncated = res.Truncated || truncated
	return res.searchResult, nil
}

func rgFallbackReason(err error) string {
	var unavail *rgUnavailableError
	var startErr *rgStartError
	var pathErr *rgPathError
	switch {
	case errors.As(err, &unavail):
		return unavail.reason
	case errors.As(err, &startErr):
		return rgStartFailed
	case errors.As(err, &pathErr):
		return rgPathUnsafe
	default:
		return ""
	}
}

type cappedBuffer struct {
	data []byte
	max  int
}

func (w *cappedBuffer) String() string { return string(w.data) }

func (w *cappedBuffer) Write(p []byte) (int, error) {
	w.data = append(w.data, p[:min(len(p), w.max-len(w.data))]...)
	return len(p), nil
}
