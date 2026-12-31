//go:build linux || windows || darwin

package search

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os/exec"
	"path/filepath"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

type rgInput struct {
	searchInput
	rel string
}

type rgPathResolver func(raw string) (path, rel string, err error)
type rgConsumer func(*bufio.Reader, rgPathResolver) (bool, error)

func (b rgBackend) runRequest(ctx context.Context, req searchRequest, args []string, selectFiles searchSelection, consume rgConsumer) (int, bool, error) {
	root := req.Root
	// rg ignores size and glob limits on explicit file arguments, including
	// /proc/self/fd paths. Apply both before rg can emit any matching lines.
	if root.dir == nil && selectFiles.content {
		if selectFiles.useGlob && !selectFiles.glob.matchesSearch(filepath.Base(root.path.GlobRel), root.path, false) {
			return 0, false, b.validatePattern(ctx, args)
		}
		if root.meta.Size > maxReadBytes {
			return 1, false, b.validatePattern(ctx, args)
		}
	}
	if root.dir == nil || (!selectFiles.content && (req.IncludeIgnored || root.path.Rel == ".")) {
		return 0, false, b.runDirect(ctx, root, req.IncludeIgnored, args, consume)
	}
	if _, err := b.e.resolveRG(ctx); err != nil {
		return 0, false, err
	}

	// rg's parent-ignore lookup cannot stop at an allowed root. Inspect the
	// in-root ancestors using the same checked directories as native search.
	if err := acquireNativeSearch(ctx); err != nil {
		return 0, false, err
	}
	snap := b.e.policy.SnapshotProtected()
	ignores := searchIgnores{stack: newIgnoreStack()}
	if !req.IncludeIgnored {
		if err := b.e.loadAncestorSearchIgnores(ctx, root, ignores, snap); err != nil {
			<-nativeSearchSem
			return 0, false, err
		}
	}
	if !selectFiles.content && len(ignores.stack.layers) == 0 {
		<-nativeSearchSem
		return 0, false, b.runDirect(ctx, root, false, args, consume)
	}
	defer func() { <-nativeSearchSem }()
	return b.runScoped(ctx, req, args, selectFiles, ignores, snap, consume)
}

func (b rgBackend) runDirect(ctx context.Context, root searchRoot, includeIgnored bool, args []string, consume rgConsumer) error {
	return b.e.runRG(ctx, root, append(b.e.rgArguments(root.path, includeIgnored), args...), func(reader *bufio.Reader) (bool, error) {
		return consume(reader, func(raw string) (string, string, error) {
			return searchResultPath(root.path, root.meta.IsDir, raw)
		})
	})
}

// Empty selections still use rg's regexp syntax, with an empty stdin.
func (b rgBackend) validatePattern(ctx context.Context, args []string) error {
	args = append([]string{"--no-config"}, args...)
	return b.e.runRGProcess(ctx, func(executable string, run func(*exec.Cmd) error) error {
		return run(exec.Command(executable, append(args, "-")...))
	}, func(reader *bufio.Reader) (bool, error) {
		_, err := io.Copy(io.Discard, reader)
		return false, err
	})
}

func (b rgBackend) runScoped(ctx context.Context, req searchRequest, args []string, selectFiles searchSelection, ignores searchIgnores, snap fspolicy.ProtectedSnapshot, consume rgConsumer) (int, bool, error) {
	root := req.Root
	// The shared ignore stack chooses inputs before rg can read them. Pass
	// only these checked files to rg and keep its original regexp engine.
	batchArgs := append([]string{"--no-config", "--no-follow", "--no-ignore", "--color=never"}, args...)
	inputs := make([]rgInput, 0, rgInputBatchSize)
	closeBatch := func() {
		for _, input := range inputs {
			_ = input.file.Close()
		}
		clear(inputs)
		inputs = inputs[:0]
	}
	defer closeBatch()
	var runErr error
	ran := false
	flush := func() bool {
		defer closeBatch()
		var stop bool
		var resolve rgPathResolver
		ran = true
		runErr = b.e.runRGProcess(ctx, func(executable string, run func(*exec.Cmd) error) error {
			return runRGFileBatch(ctx, executable, batchArgs, inputs, func(cmd *exec.Cmd, paths []string) error {
				resultPaths := make(map[string]rgInput, len(paths))
				for i, path := range paths {
					resultPaths[hostfs.CanonicalKey(path)] = inputs[i]
				}
				resolve = func(raw string) (string, string, error) {
					if input, ok := resultPaths[hostfs.CanonicalKey(raw)]; ok {
						return input.path.Display, input.rel, nil
					}
					return "", "", errors.New("unexpected rg file path")
				}
				return run(cmd)
			})
		}, func(reader *bufio.Reader) (bool, error) {
			var err error
			stop, err = consume(reader, resolve)
			return stop, err
		})
		return stop || runErr != nil
	}
	walker := nativeSearchWalker{
		ctx: ctx, e: b.e, ignores: ignores, snap: snap,
		includeIgnored: req.IncludeIgnored, searchSelection: selectFiles, rg: true,
	}
	walker.onFile = func(input searchInput) bool {
		rel, err := filepath.Rel(root.path.Abs(), input.path.Abs())
		if err != nil || !filepath.IsLocal(rel) || b.e.policy.CheckLiveProtected(input.path, input.meta) != nil {
			_ = input.file.Close()
			walker.skipped++
			return false
		}
		inputs = append(inputs, rgInput{input, rel})
		return len(inputs) == rgInputBatchSize && flush()
	}
	walker.walk(root.dir, root.path, "", 0, false, false)
	if runErr == nil && ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	if runErr == nil && len(inputs) > 0 {
		flush()
	}
	if !ran && selectFiles.content {
		runErr = b.validatePattern(ctx, args)
	}
	return walker.skipped, walker.truncated, runErr
}
