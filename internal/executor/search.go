//go:build linux || windows || darwin

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	searchengine "github.com/Ha1baraA1/open-remote-mcp/internal/executor/search"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// UpdateSearchConfig installs a complete replacement search configuration under
// the current file policy. beforeInstall runs after preparation and before the switch.
func (e *Executor) UpdateSearchConfig(cfg config.SearchConfig, beforeInstall func() error) error {
	return e.updateSearchConfig(cfg, beforeInstall, false)
}

// RestoreSearchConfig keeps the Agent reachable even when a saved path no
// longer exists or falls outside the current startup permissions. Searches
// fail closed when that configuration cannot be enforced.
func (e *Executor) RestoreSearchConfig(cfg config.SearchConfig) error {
	return e.updateSearchConfig(cfg, nil, true)
}

func (e *Executor) updateSearchConfig(search config.SearchConfig, beforeInstall func() error, restoring bool) error {
	e.mu.Lock()
	cfg, base := e.cfg, e.current
	e.mu.Unlock()
	cfg.Search = search
	prepared, err := e.Prepare(cfg, restoring)
	if err != nil {
		return err
	}
	if beforeInstall != nil {
		if err := beforeInstall(); err != nil {
			prepared.Discard()
			return err
		}
	}
	return prepared.install(base)
}

func checkedMax(value optionalInt, fallback, max int) (int, error) {
	if !value.present {
		return fallback, nil
	}
	if value.value < 1 || value.value > max {
		return 0, fmt.Errorf("limit must be between 1 and %d", max)
	}
	return value.value, nil
}

func decodeSearchArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if err := strictjson.DecodeBytes(raw, v, strictjson.Options{RejectNullFields: []string{"include_ignored", "exclude", "glob"}}); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func (s *snapshot) searchFiles(ctx context.Context, raw json.RawMessage) (searchengine.FileResult, error) {
	var a struct {
		Path           string      `json:"path"`
		Pattern        string      `json:"pattern"`
		Exclude        string      `json:"exclude"`
		Max            optionalInt `json:"max_results"`
		IncludeIgnored bool        `json:"include_ignored"`
	}
	if err := decodeSearchArgs(raw, &a); err != nil {
		return searchengine.FileResult{}, err
	}
	max, err := checkedMax(a.Max, 100, 200)
	if err != nil {
		return searchengine.FileResult{}, err
	}
	if err := searchengine.ValidateGlob(a.Pattern, true); err != nil {
		return searchengine.FileResult{}, err
	}
	if a.Exclude != "" {
		if err := searchengine.ValidateGlob(a.Exclude, false); err != nil {
			return searchengine.FileResult{}, err
		}
	}
	return s.search.Files(ctx, a.Path, a.Pattern, a.Exclude, max, maxOutputBytes, a.IncludeIgnored)
}

func (s *snapshot) searchContent(ctx context.Context, raw json.RawMessage, outputBudget int) (searchengine.ContentResult, error) {
	var a struct {
		Path           string      `json:"path"`
		Pattern        string      `json:"pattern"`
		Glob           string      `json:"glob"`
		Max            optionalInt `json:"max_results"`
		ContextLines   optionalInt `json:"context_lines"`
		IncludeIgnored bool        `json:"include_ignored"`
	}
	if err := decodeSearchArgs(raw, &a); err != nil {
		return searchengine.ContentResult{}, err
	}
	max, err := checkedMax(a.Max, 100, 200)
	if err != nil {
		return searchengine.ContentResult{}, err
	}
	if a.Pattern == "" || len(a.Pattern) > 4096 || strings.ContainsRune(a.Pattern, 0) {
		return searchengine.ContentResult{}, errors.New("pattern must contain 1 to 4096 bytes without NUL")
	}
	if a.ContextLines.value < 0 || a.ContextLines.value > searchengine.MaxContextLines {
		return searchengine.ContentResult{}, fmt.Errorf("context_lines must be between 0 and %d", searchengine.MaxContextLines)
	}
	if a.Glob != "" {
		if err := searchengine.ValidateGlob(a.Glob, true); err != nil {
			return searchengine.ContentResult{}, err
		}
	}
	return s.search.Content(ctx, a.Path, a.Pattern, a.Glob, a.ContextLines.value, max, outputBudget, a.IncludeIgnored)
}
