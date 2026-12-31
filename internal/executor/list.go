//go:build linux || windows || darwin

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	searchengine "github.com/Ha1baraA1/open-remote-mcp/internal/executor/search"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	maxListDepth             = 10
	maxWalkEntries           = 10000
	maxListPathBytes         = 4096
	maxUnexpandedDirectories = 50
)

type walkState struct {
	visited, skipped            int
	depthLimitHit, walkLimitHit bool
	partialDirectory            string
	remainingEntries            int
	pending                     []walkQueueItem
}
type walkFn func(fspolicy.Path, hostfs.FileMeta) (bool, error)

type walkOptions struct {
	includeIgnored bool
}

type walkQueueItem struct {
	path        fspolicy.Path
	expectedID  hostfs.FileID
	relSlash    string
	depth       int
	transitOnly bool
	ignoreScope searchengine.ListIgnoreScope
}

func (s *snapshot) walk(ctx context.Context, name string, maxDepth int, visit walkFn) (walkState, error) {
	return s.walkWithOptions(ctx, name, maxDepth, walkOptions{includeIgnored: true}, visit)
}

func (s *snapshot) walkWithOptions(ctx context.Context, name string, maxDepth int, opts walkOptions, visit walkFn) (walkState, error) {
	state := walkState{}
	root, err := s.policy.Resolve(name)
	if err != nil {
		return state, err
	}
	if err := s.policy.CheckPrefix(root, false); err != nil {
		return state, err
	}
	rootDir, rootMeta, err := s.policy.OpenDir(root)
	if err != nil {
		return state, err
	}
	defer func() {
		if rootDir != nil {
			_ = rootDir.Close()
		}
	}()
	if err := s.policy.CheckOpened(root, rootMeta, rootDir.Path(), false); err != nil {
		return state, err
	}
	if err := checkDirLocation(rootDir, root.Abs()); err != nil {
		return state, err
	}
	protected := s.policy.SnapshotProtected()

	var filter *searchengine.ListIgnoreFilter
	var rootScope searchengine.ListIgnoreScope
	if !opts.includeIgnored {
		filter, rootScope, err = s.search.NewListIgnoreFilter(ctx, root, rootMeta, protected)
		if err != nil {
			return state, err
		}
	}

	queue := []walkQueueItem{{
		path:        root,
		expectedID:  rootMeta.ID,
		depth:       1,
		ignoreScope: rootScope,
	}}

	openQueuedDir := func(item walkQueueItem) (*hostfs.Dir, bool) {
		dir, opened, openErr := s.policy.OpenDir(item.path)
		if openErr != nil {
			state.skipped++
			return nil, false
		}
		if opened.ID != item.expectedID ||
			s.policy.CheckOpened(item.path, opened, dir.Path(), false) != nil ||
			checkDirLocation(dir, item.path.Abs()) != nil {
			_ = dir.Close()
			state.skipped++
			return nil, false
		}
		return dir, true
	}

	processDir := func(dir *hostfs.Dir, item walkQueueItem) (bool, error) {
		defer dir.Close()
		var names []string
		for {
			if err := ctx.Err(); err != nil {
				return true, err
			}
			if err := checkDirLocation(dir, item.path.Abs()); err != nil {
				state.skipped++
				return false, nil
			}
			entries, readErr := dir.ReadDir(128)
			for _, entry := range entries {
				state.visited++
				if state.visited > maxWalkEntries {
					state.walkLimitHit = true
					break
				}
				names = append(names, entry.Name())
			}
			if state.walkLimitHit || errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				return true, readErr
			}
		}
		slices.Sort(names)

		scope := item.ignoreScope
		if filter != nil && !state.walkLimitHit {
			scope = filter.EnterDir(scope, dir, item.path, item.relSlash, item.transitOnly, names)
		}

		for i, entryName := range names {
			if err := ctx.Err(); err != nil {
				return true, err
			}
			child, transitOnly, childErr := s.policy.Child(item.path, entryName)
			if childErr != nil || len(child.Display) > maxListPathBytes {
				state.skipped++
				continue
			}
			// Open the entry relative to the directory being enumerated. A
			// configured nested root cannot turn an alias into a real child.
			entryHandle, meta, final, openErr := dir.OpenEntryNoFollow(entryName)
			if openErr != nil {
				state.skipped++
				continue
			}
			_ = entryHandle.Close()
			if (!meta.IsDir && (!meta.IsRegular || transitOnly)) || protected.Check(meta) != nil ||
				s.policy.CheckOpened(child, meta, final, false) != nil {
				state.skipped++
				continue
			}
			if err := checkDirLocation(dir, item.path.Abs()); err != nil {
				state.skipped++
				return state.walkLimitHit, nil
			}
			if !transitOnly {
				stop, visitErr := visit(child, meta)
				if visitErr != nil || stop {
					// Include the first unreturned name. Later names have not been checked against policy.
					state.remainingEntries = len(names) - i
					return true, visitErr
				}
			}
			if !meta.IsDir || state.walkLimitHit {
				continue
			}
			childRelSlash := entryName
			if item.relSlash != "" {
				childRelSlash = item.relSlash + "/" + entryName
			}
			nextScope := scope
			nextRelSlash := childRelSlash
			if filter != nil {
				var descend bool
				descend, nextScope, nextRelSlash = filter.ChildDir(scope, child, childRelSlash, entryName, item.transitOnly, transitOnly)
				if !descend {
					continue
				}
			}
			if item.depth == maxDepth {
				state.depthLimitHit = true
				continue
			}
			queue = append(queue, walkQueueItem{
				path:        child,
				expectedID:  meta.ID,
				relSlash:    nextRelSlash,
				depth:       item.depth + 1,
				transitOnly: transitOnly,
				ignoreScope: nextScope,
			})
		}
		return state.walkLimitHit, nil
	}

	for head := 0; head < len(queue); head++ {
		if err := ctx.Err(); err != nil {
			return state, err
		}
		item := queue[head]
		queue[head] = walkQueueItem{}
		var dir *hostfs.Dir
		if head == 0 {
			dir, rootDir = rootDir, nil
		} else {
			var ok bool
			dir, ok = openQueuedDir(item)
			if !ok {
				continue
			}
		}
		stop, err := processDir(dir, item)
		if err != nil {
			return state, err
		}
		if stop {
			if !item.transitOnly {
				state.partialDirectory = item.path.Display
			}
			state.pending = queue[head+1:]
			return state, nil
		}
	}
	return state, nil
}

func (s *snapshot) listDirectory(ctx context.Context, raw json.RawMessage) (any, bool, error) {
	return s.listDirectoryWithBudget(ctx, raw, maxOutputBytes)
}

func (s *snapshot) listDirectoryWithBudget(ctx context.Context, raw json.RawMessage, limitBytes int) (any, bool, error) {
	var a struct {
		Path           string      `json:"path"`
		Depth          optionalInt `json:"depth"`
		Max            optionalInt `json:"max_entries"`
		IncludeIgnored bool        `json:"include_ignored"`
	}
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if err := strictjson.DecodeBytes(raw, &a, strictjson.Options{RejectNullFields: []string{"include_ignored"}}); err != nil {
		return nil, false, fmt.Errorf("invalid arguments: %w", err)
	}
	depth, err := checkedMax(a.Depth, 1, maxListDepth)
	if err != nil {
		return nil, false, err
	}
	max, err := checkedMax(a.Max, 200, 1000)
	if err != nil {
		return nil, false, err
	}
	entries := make([]map[string]any, 0)
	reason := ""
	// Reserve the result fields (including optional depth_limited) and worst-case JSON escaping of partial_directory.
	budget := 288
	const partialPathBudget = 6*maxListPathBytes + 2
	state, err := s.walkWithOptions(ctx, a.Path, depth, walkOptions{includeIgnored: a.IncludeIgnored}, func(p fspolicy.Path, info hostfs.FileMeta) (bool, error) {
		if len(entries) >= max {
			reason = "max_entries"
			return true, nil
		}
		_, encodedPath := limits.JSONEscapedStringPrefix(p.Display, limitBytes)
		entryBudget := encodedPath + 200
		if budget+entryBudget+partialPathBudget > limitBytes {
			reason = "output_bytes"
			return true, nil
		}
		entries = append(entries, pathInfo(p, info))
		budget += entryBudget
		return false, nil
	})
	if err != nil {
		return nil, false, err
	}
	if state.walkLimitHit {
		reason = "max_walk_entries"
	}
	truncated := reason != ""
	result := map[string]any{"entries": entries, "truncated": truncated, "skipped": state.skipped}
	if state.depthLimitHit {
		result["depth_limited"] = true
	}
	if !truncated {
		return result, false, nil
	}
	result["truncated_reason"] = reason
	if state.partialDirectory != "" {
		result["partial_directory"] = state.partialDirectory
		_, encoded := limits.JSONEscapedStringPrefix(state.partialDirectory, limitBytes)
		budget += encoded
		if !state.walkLimitHit {
			result["remaining_entries"] = state.remainingEntries
		}
	}
	unexpanded := make([]string, 0)
	count := 0
	for _, item := range state.pending {
		if item.transitOnly {
			continue
		}
		count++
		if len(unexpanded) == maxUnexpandedDirectories || budget >= limitBytes {
			continue
		}
		_, encoded := limits.JSONEscapedStringPrefix(item.path.Display, limitBytes)
		budget += encoded + 1
		if budget <= limitBytes {
			unexpanded = append(unexpanded, item.path.Display)
		}
	}
	result["unexpanded_directories"] = unexpanded
	result["unexpanded_count"] = count
	return result, true, nil
}
