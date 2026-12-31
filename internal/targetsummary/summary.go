// Package targetsummary builds bounded execution history summaries.
package targetsummary

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	maxBytes   = 16 << 10 // Matches the PostgreSQL target_summary column constraint.
	maxEnvKeys = 8
)

// Clamp normalizes control characters and bounds a summary to 16 KiB of valid UTF-8.
func Clamp(s string) string {
	s = normalizeMultilineText(s)
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "…"
	trimmed := strings.TrimRightFunc(limits.TruncateValidUTF8(s, maxBytes-len(ellipsis)), unicode.IsSpace)
	return trimmed + ellipsis
}

// Text scrubs a single-line Hub tool summary.
func Text(text string, reviewRedactor *config.Redactor) string {
	return finalizeSummary(scrubSingleLine(text, reviewRedactor, nil), reviewRedactor, nil)
}

// ToolArgs summarizes validated device tool arguments, excluding file contents,
// stdin, terminal input text and environment variable values.
func ToolArgs(tool string, raw json.RawMessage, reviewRedactor *config.Redactor, outputRedactor *config.OutputRedactor) string {
	if reviewRedactor == nil {
		reviewRedactor = config.BuiltinReviewRedactor()
	}
	scrub := func(s string) string {
		return scrubSingleLine(s, reviewRedactor, outputRedactor)
	}

	var summary string
	switch tool {
	case device.ToolRunCommand:
		var a struct {
			Command string                     `json:"command"`
			Cwd     string                     `json:"cwd"`
			Env     map[string]json.RawMessage `json:"env"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		cmd := scrubPreservingLines(a.Command, reviewRedactor, outputRedactor)
		if cmd == "" {
			return ""
		}
		summary = cmd
		if cwd := scrub(a.Cwd); cwd != "" {
			summary = "[" + cwd + "] " + summary
		}
		if envSuffix := formatEnvKeys(a.Env, reviewRedactor, outputRedactor); envSuffix != "" {
			summary += envSuffix
		}

	case device.ToolReadFile:
		var a struct {
			Path      string `json:"path"`
			StartLine *int   `json:"start_line"`
			EndLine   *int   `json:"end_line"`
			TailLines *int   `json:"tail_lines"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		path := scrub(a.Path)
		if path == "" {
			return ""
		}
		switch {
		case a.TailLines != nil && *a.TailLines > 0:
			summary = fmt.Sprintf("%s (tail %d)", path, *a.TailLines)
		case a.StartLine != nil && a.EndLine != nil:
			summary = fmt.Sprintf("%s:%d-%d", path, *a.StartLine, *a.EndLine)
		case a.StartLine != nil:
			summary = fmt.Sprintf("%s:%d+", path, *a.StartLine)
		case a.EndLine != nil:
			summary = fmt.Sprintf("%s:1-%d", path, *a.EndLine)
		default:
			summary = path
		}

	case device.ToolWriteFile:
		var a struct {
			Path string `json:"path"`
			Mode string `json:"mode"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		path := scrub(a.Path)
		if path == "" {
			return ""
		}
		summary = path
		if mode := scrub(a.Mode); mode != "" {
			summary += " (mode " + mode + ")"
		}

	case device.ToolEditFile:
		var a struct {
			Path      string            `json:"path"`
			StartLine *int              `json:"start_line"`
			EndLine   *int              `json:"end_line"`
			Edits     []json.RawMessage `json:"edits"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		path := scrub(a.Path)
		if path == "" {
			return ""
		}
		switch {
		case len(a.Edits) == 1:
			summary = path + " (1 edit)"
		case len(a.Edits) > 1:
			summary = fmt.Sprintf("%s (%d edits)", path, len(a.Edits))
		case a.StartLine != nil && a.EndLine != nil:
			summary = fmt.Sprintf("%s:%d-%d", path, *a.StartLine, *a.EndLine)
		default:
			summary = path
		}

	case device.ToolMoveFile:
		var a struct {
			Source      string `json:"source"`
			Destination string `json:"destination"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		src, dst := scrub(a.Source), scrub(a.Destination)
		if src == "" && dst == "" {
			return ""
		}
		if dst == "" {
			summary = src
		} else {
			summary = src + " → " + dst
		}

	case device.ToolListDirectory:
		var a struct {
			Path  string `json:"path"`
			Depth *int   `json:"depth"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		path := scrub(a.Path)
		if path == "" {
			return ""
		}
		summary = path
		if a.Depth != nil && *a.Depth > 1 {
			summary = fmt.Sprintf("%s (depth %d)", path, *a.Depth)
		}

	case device.ToolGetFileInfo, device.ToolReadImage:
		var a struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		summary = scrub(a.Path)

	case device.ToolSearchContent:
		var a struct {
			Path    string `json:"path"`
			Pattern string `json:"pattern"`
			Glob    string `json:"glob"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		path, pattern := scrub(a.Path), scrub(a.Pattern)
		switch {
		case pattern != "" && path != "":
			summary = "/" + pattern + "/ in " + path
		case pattern != "":
			summary = "/" + pattern + "/"
		default:
			summary = path
		}
		if glob := scrub(a.Glob); glob != "" && summary != "" {
			summary += " (" + glob + ")"
		}

	case device.ToolSearchFiles:
		var a struct {
			Path    string `json:"path"`
			Pattern string `json:"pattern"`
			Exclude string `json:"exclude"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		path, pattern := scrub(a.Path), scrub(a.Pattern)
		switch {
		case pattern != "" && path != "":
			summary = pattern + " in " + path
		case pattern != "":
			summary = pattern
		default:
			summary = path
		}
		if exclude := scrub(a.Exclude); exclude != "" && summary != "" {
			summary += " (!" + exclude + ")"
		}

	case device.ToolSessionStart:
		var a struct {
			Name string                     `json:"name"`
			Cwd  string                     `json:"cwd"`
			Env  map[string]json.RawMessage `json:"env"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		name := scrub(a.Name)
		if name == "" {
			return ""
		}
		summary = name
		if cwd := scrub(a.Cwd); cwd != "" {
			summary += " [" + cwd + "]"
		}
		if envSuffix := formatEnvKeys(a.Env, reviewRedactor, outputRedactor); envSuffix != "" {
			summary += envSuffix
		}

	case device.ToolSessionSend:
		// Interactive input may be a bare password with no recognizable label.
		var a struct {
			Name  string `json:"name"`
			Key   string `json:"key"`
			Enter bool   `json:"enter"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		action := "[text]"
		if a.Key != "" {
			action = "key:" + scrub(a.Key)
		} else if a.Enter {
			action += " ⏎"
		}
		summary = scrub(a.Name) + " ← " + action

	case device.ToolSessionRead:
		var a struct {
			Name  string `json:"name"`
			Lines *int   `json:"lines"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		name := scrub(a.Name)
		if name == "" {
			return ""
		}
		summary = name
		if a.Lines != nil && *a.Lines > 0 {
			summary = fmt.Sprintf("%s (%d lines)", name, *a.Lines)
		}

	case device.ToolSessionKill:
		var a struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return ""
		}
		summary = scrub(a.Name)

	case device.ToolSessionList:
		return ""

	default:
		if device.IsCapabilityTool(tool) {
			summary = summarizeCapabilityArgs(raw, reviewRedactor, outputRedactor)
		}
	}

	return finalizeSummary(summary, reviewRedactor, outputRedactor)
}

func summarizeCapabilityArgs(raw json.RawMessage, reviewRedactor *config.Redactor, outputRedactor *config.OutputRedactor) string {
	var envelope struct {
		Arguments map[string]json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Arguments) == 0 {
		return ""
	}
	fields := envelope.Arguments
	reviewRedactor.ScrubCapabilityFields(fields)
	keys := slices.Sorted(maps.Keys(fields))
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		val := fields[key]
		var str string
		if val[0] == '"' && json.Unmarshal(val, &str) == nil {
			clean := scrubSingleLine(str, reviewRedactor, outputRedactor)
			if clean == "" || strings.ContainsAny(clean, " \t") {
				parts = append(parts, key+"="+strconv.Quote(clean))
			} else {
				parts = append(parts, key+"="+clean)
			}
			continue
		}
		parts = append(parts, key+"="+collapseSingleLine(string(val)))
	}
	return strings.Join(parts, " ")
}

func formatEnvKeys(env map[string]json.RawMessage, reviewRedactor *config.Redactor, outputRedactor *config.OutputRedactor) string {
	if len(env) == 0 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(env))
	limit := min(len(keys), maxEnvKeys)
	shown := make([]string, 0, limit)
	for _, k := range keys[:limit] {
		shown = append(shown, scrubSingleLine(k, reviewRedactor, outputRedactor))
	}
	suffix := strings.Join(shown, ", ")
	if extra := len(keys) - limit; extra > 0 {
		suffix += fmt.Sprintf(", +%d", extra)
	}
	return " (env: " + suffix + ")"
}
