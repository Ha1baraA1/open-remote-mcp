package mcpserver

import (
	"bytes"
	"encoding/json"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

// Project only the executor's JSON value. Device routing, job cursors, images
// and the actual command/file contents on the host never pass through regexes.
// Decode a private copy to preserve integer metadata and avoid mutating shared data.
func redactResult(result device.Result, r *config.OutputRedactor, tool string) (device.Result, bool) {
	raw, err := json.Marshal(result.Value)
	if err != nil {
		return device.Failure("tool result could not be encoded"), false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if dec.Decode(&value) != nil {
		return device.Failure("tool result could not be decoded"), false
	}
	var sourceField string
	switch tool {
	case device.ToolReadFile:
		sourceField = "content"
	case device.ToolEditFile:
		sourceField = "diff"
	}
	// redactValue scrubs this private object in place.
	fields, isObject := value.(map[string]any)
	var revision, status string
	if isObject && (tool == device.ToolReadFile || device.IsConditionalFileTool(tool)) {
		revision, _ = fields["file_revision"].(string)
		// These fixed receipts carry commit semantics. Never exempt arbitrary Agent strings.
		if device.IsConditionalFileTool(tool) && result.IsError && result.Meta != nil && fields["status"] == result.Meta.Status {
			switch result.Meta.Status {
			case device.StatusFileChanged, device.StatusFileExists, device.StatusFilePublishedUnsynced, device.StatusExecutionOutcomeUnknown:
				status = device.ToolErrorCode(tool, result.Meta.Status)
				delete(fields, "status")
			}
		}
	}
	clean, changed := redactValue(value, r, sourceField, tool == device.ToolSearchContent)
	if status != "" {
		fields["status"] = status
	}
	if isObject && changed {
		if revision != "" && fields["file_revision"] != revision {
			delete(fields, "file_revision")
			fields["revision_unavailable"] = true
		}
		fields["redacted"] = true
	}
	result.Value = clean
	return result, changed
}

func redactValue(value any, r *config.OutputRedactor, sourceField string, searchResult bool) (any, bool) {
	changed := false
	switch v := value.(type) {
	case string:
		return r.ScrubReport(v)
	case map[string]any:
		// Capture the original path before the policy can rewrite it.
		path, _ := v["path"].(string)
		window := sourceField == "text" && (v["before"] != nil || v["after"] != nil)
		for key, child := range v {
			if window && (key == "before" || key == "text" || key == "after") {
				continue
			}
			if r.SensitiveKey(key) {
				switch c := child.(type) {
				case bool, nil:
					continue
				case map[string]any:
					if len(c) == 0 {
						continue
					}
				case []any:
					if len(c) == 0 {
						continue
					}
				case string:
					if c == "[redacted]" {
						continue
					}
				}
				v[key] = "[redacted]"
				changed = true
				continue
			}
			var replaced bool
			if text, ok := child.(string); ok && sourceField != "" && key == sourceField {
				if sourceField == "content" {
					v[key], replaced = scrubReadFileContent(r, path, text, v["start_line"], v["end_line"])
				} else {
					v[key], replaced = r.ScrubFileReport(path, text)
				}
			} else if matches, ok := child.([]any); ok && searchResult && key == "matches" {
				replaced = redactItems(matches, r, "text")
			} else {
				v[key], replaced = redactValue(child, r, "", false)
			}
			changed = changed || replaced
		}
	case []any:
		changed = redactItems(v, r, "")
	}
	return value, changed
}

const readFileLineSep = "│"

func jsonInt64(raw any) (int64, bool) {
	n, ok := raw.(json.Number)
	if !ok {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil
}

// scrubReadFileContent strips executor-added "<line>│" prefixes before scanning
// so line-start anchors match the file body and multiline key scanners cannot
// mistake the next line's number prefix for a value literal.
func scrubReadFileContent(r *config.OutputRedactor, path, text string, rawStart, rawEnd any) (string, bool) {
	startLine, okStart := jsonInt64(rawStart)
	endLine, okEnd := jsonInt64(rawEnd)
	if text == "" || !okStart || !okEnd || startLine < 1 || endLine < startLine {
		return r.ScrubFileReport(path, text)
	}
	firstPrefix := strconv.FormatInt(startLine, 10) + readFileLineSep
	if !strings.HasPrefix(text, firstPrefix) {
		return r.ScrubFileReport(path, text)
	}
	trailingNewline := strings.HasSuffix(text, "\n")
	rawLines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if int64(len(rawLines)) != endLine-startLine+1 {
		return r.ScrubFileReport(path, text)
	}
	for i, line := range rawLines {
		prefix := strconv.FormatInt(startLine+int64(i), 10) + readFileLineSep
		if !strings.HasPrefix(line, prefix) {
			return r.ScrubFileReport(path, text)
		}
		rawLines[i] = line[len(prefix):]
	}
	rawBody := strings.Join(rawLines, "\n")
	if trailingNewline {
		rawBody += "\n"
	}
	cleanBody, replaced := r.ScrubFileReport(path, rawBody)
	if !replaced {
		return text, false
	}
	if !trailingNewline || strings.HasSuffix(cleanBody, "\n") {
		trimmed := cleanBody
		if trailingNewline {
			trimmed = strings.TrimSuffix(cleanBody, "\n")
		}
		cleanLines := strings.Split(trimmed, "\n")
		if len(cleanLines) == len(rawLines) {
			var out strings.Builder
			out.Grow(len(cleanBody) + len(cleanLines)*8)
			for i, line := range cleanLines {
				out.WriteString(strconv.FormatInt(startLine+int64(i), 10))
				out.WriteString(readFileLineSep)
				out.WriteString(line)
				if i < len(cleanLines)-1 || trailingNewline {
					out.WriteByte('\n')
				}
			}
			return out.String(), true
		}
	}
	// A multiline match (such as a PEM block) collapsed line breaks. Scrub the
	// numbered text so surviving line numbers stay aligned, then re-scrub each
	// surviving line body without its prefix so line-start anchors still apply.
	fallback, _ := r.ScrubFileReport(path, text)
	return rescrubNumberedLines(r, path, fallback), true
}

func rescrubNumberedLines(r *config.OutputRedactor, path, text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		sep := strings.Index(line, readFileLineSep)
		if sep <= 0 {
			continue
		}
		validDigits := true
		for j := 0; j < sep; j++ {
			if line[j] < '0' || line[j] > '9' {
				validDigits = false
				break
			}
		}
		if !validDigits {
			continue
		}
		bodyOffset := sep + len(readFileLineSep)
		clean, changed := r.ScrubFileReport(path, line[bodyOffset:])
		if !changed {
			continue
		}
		if strings.ContainsRune(clean, '\n') {
			clean = "[redacted]"
		}
		lines[i] = line[:bodyOffset] + clean
	}
	return strings.Join(lines, "\n")
}

// Preserve single-line rules (including anchored expressions) and also scan
// each contiguous window for credentials split across lines.
func redactSearchWindows(items []any, r *config.OutputRedactor) bool {
	type position struct {
		path string
		line int64
	}
	type window struct {
		hit           map[string]any
		before, after []any
		first         position
	}
	var windows []window
	replacements := make(map[position]string)
	changed := false
	for _, item := range items {
		hit, ok := item.(map[string]any)
		if !ok || hit["before"] == nil && hit["after"] == nil {
			continue
		}
		path, _ := hit["path"].(string)
		number, _ := hit["line"].(json.Number)
		line, err := number.Int64()
		before, beforeOK := hit["before"].([]any)
		after, afterOK := hit["after"].([]any)
		lines := make([]string, 0, len(before)+1+len(after))
		for _, group := range [][]any{before, {hit["text"]}, after} {
			for _, raw := range group {
				if s, ok := raw.(string); ok && !strings.ContainsRune(s, '\n') {
					lines = append(lines, s)
				}
			}
		}
		if err != nil || line <= int64(len(before)) || len(lines) != len(before)+1+len(after) ||
			!beforeOK && hit["before"] != nil || !afterOK && hit["after"] != nil {
			delete(hit, "before")
			delete(hit, "after")
			hit["text"] = "[redacted]"
			changed = true
			continue
		}
		first := position{path, line - int64(len(before))}
		windows = append(windows, window{hit, before, after, first})
		clean, _ := r.ScrubFileReport(path, strings.Join(lines, "\n"))
		parts := strings.Split(clean, "\n")
		for i, original := range lines {
			pos := position{path, first.line + int64(i)}
			if len(parts) != len(lines) {
				// A multiline replacement destroyed line boundaries. Withhold the whole window.
				replacements[pos] = "[redacted]"
				continue
			}
			single, _ := r.ScrubFileReport(path, original)
			for _, candidate := range []string{parts[i], single} {
				if candidate == original {
					continue
				}
				if prior, exists := replacements[pos]; exists && prior != candidate {
					candidate = "[redacted]"
				}
				replacements[pos] = candidate
			}
		}
	}
	// Apply the same protection to every copy of a line in overlapping hits.
	for _, w := range windows {
		pos := w.first
		for i := range w.before {
			if replacement, ok := replacements[pos]; ok {
				w.before[i] = replacement
			}
			pos.line++
		}
		if replacement, ok := replacements[pos]; ok {
			w.hit["text"] = replacement
		}
		for i := range w.after {
			pos.line++
			if replacement, ok := replacements[pos]; ok {
				w.after[i] = replacement
			}
		}
	}
	return changed || len(replacements) > 0
}

func redactItems(items []any, r *config.OutputRedactor, sourceField string) bool {
	changed := false
	if sourceField == "text" {
		changed = redactSearchWindows(items, r)
	}
	for i, item := range items {
		clean, replaced := redactValue(item, r, sourceField, false)
		items[i] = clean
		changed = changed || replaced
	}
	return changed
}

func projectToolOutput(result device.Result, r *config.OutputRedactor, tool string) (device.Result, bool) {
	if r == nil {
		return result, false
	}
	result, changed := redactResult(result, r, tool)
	if _, ok := result.Value.(map[string]any); !ok && changed {
		result.Value = map[string]any{"result": result.Value, "redacted": true}
	}
	return fitRedactedResult(result), changed
}

// Candidates belong to different devices. Only use IDs supplied by the resolver,
// never the requested ID or an executor-controlled "device" field.
func (s *server) projectRoutingFailure(owner string, result device.Result) device.Result {
	global := s.db.OutputRedactor()
	fields, _ := result.Value.(map[string]any)
	candidates, ok := fields["candidates"].([]device.RoutingCandidate)
	if !ok {
		projected, _ := projectToolOutput(result, global, "")
		return projected
	}
	// The resolver built this response for the current call. Project metadata
	// under the baseline, keeping candidate IDs intact until policy selection.
	if global != nil {
		delete(fields, "candidates")
		result, _ = redactResult(result, global, "")
		fields, ok = result.Value.(map[string]any)
		if !ok {
			return result
		}
		fields["candidates"] = candidates
	}
	filtered := global != nil
	for i := range candidates {
		c := &candidates[i]
		original := *c
		if r := s.db.DeviceOutputRedactor(owner, c.ID); r != nil {
			filtered = true
			c.Description = r.Scrub(c.Description)
		}
		if global != nil {
			c.ID = global.Scrub(c.ID)
		}
		if *c != original {
			fields["redacted"] = true
		}
	}
	if !filtered {
		return result
	}
	return fitRedactedResult(result)
}

// Only the L3 copy loses sensitive constraints. Redaction markers are neither
// valid replacement defaults nor values that the host would accept in an enum.
func scrubCapabilityManifest(r *config.OutputRedactor, out device.CapabilityManifest) (device.CapabilityManifest, bool, error) {
	if r == nil {
		return out, false, nil
	}
	var summaryChanged, descriptionChanged bool
	out.Summary, summaryChanged = r.ScrubReport(out.Summary)
	out.Description, descriptionChanged = r.ScrubReport(out.Description)
	var schema device.CapabilityInputSchema
	if err := json.Unmarshal(out.InputSchema, &schema); err != nil {
		return device.CapabilityManifest{}, false, err
	}
	sensitive := func(text string) bool {
		_, changed := r.ScrubReport(text)
		return changed
	}
	schemaChanged := false
	for name, prop := range schema.Properties {
		if clean, replaced := r.ScrubReport(prop.Description); replaced {
			prop.Description = clean
			schemaChanged = true
		}
		sensitiveParam := r.SensitiveKey(name)
		if prop.Default != nil {
			value := string(prop.Default)
			if prop.Type == "string" {
				if err := json.Unmarshal(prop.Default, &value); err != nil {
					return device.CapabilityManifest{}, false, err
				}
			}
			if sensitiveParam || sensitive(value) {
				prop.Default = nil
				sensitiveParam = true
				schemaChanged = true
			}
		}
		if prop.Enum != nil && (sensitiveParam || slices.ContainsFunc(prop.Enum, sensitive)) {
			prop.Enum = nil
			sensitiveParam = true
			schemaChanged = true
		}
		if prop.Pattern != nil && (sensitiveParam || sensitive(*prop.Pattern) || sensitivePatternLiteral(r, *prop.Pattern)) {
			prop.Pattern = nil
			schemaChanged = true
		}
	}
	if schemaChanged {
		encoded, err := json.Marshal(schema)
		if err != nil {
			return device.CapabilityManifest{}, false, err
		}
		out.InputSchema = encoded
	}
	return out, summaryChanged || descriptionChanged || schemaChanged, nil
}

// A regular expression can spell a credential or address with escapes that
// hide it from a scan of the pattern text, e.g. ^10\.0\.0\.8$.
func sensitivePatternLiteral(r *config.OutputRedactor, pattern string) bool {
	expr, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return true
	}
	var sensitive func(*syntax.Regexp) bool
	sensitive = func(node *syntax.Regexp) bool {
		if node.Op == syntax.OpLiteral {
			_, changed := r.ScrubReport(string(node.Rune))
			return changed
		}
		return slices.ContainsFunc(node.Sub, sensitive)
	}
	return sensitive(expr)
}

// Reserve space for the authoritative device field (IDs are at most 32 bytes).
const redactedResultBudget = limits.ToolResultBytes - 64

// Replacement markers can be longer than the original text.
func fitRedactedResult(result device.Result) device.Result {
	result, _ = limits.FitJSONResult(result, redactedResultBudget, func(candidate device.Result) ([]byte, error) {
		return json.Marshal(candidate)
	})
	return result
}

// Progress chunks are arbitrary byte boundaries, not independent records.
// Scan each retained stream before applying the caller's cursor. Assign a line
// to the event that completes it, withholding partial lines while running.
func redactProgress(view *jobs.View, cursor jobs.ProgressCursor, r *config.OutputRedactor) bool {
	if view.EventsTruncated {
		// With a missing prefix (eviction or transport gap), even apparently
		// complete lines may be inside a PEM key or a multi-line match.
		view.Events = []jobs.Event{}
		return false
	}
	type tail struct {
		index    int
		chunk    string
		redacted bool
	}
	tails := make([]tail, 0, 3)
	events := slices.Clone(view.Events)
	var lastRedacted int64
	for _, stream := range []string{"stdout", "stderr", "status"} {
		var buf strings.Builder
		last := -1
		for i, event := range events {
			if event.Stream == stream {
				buf.WriteString(event.Chunk)
				last = i
			}
		}
		if last < 0 {
			continue
		}
		text := buf.String()
		clean, replaced := r.ScrubReport(text)
		if strings.Count(clean, "\n") != strings.Count(text, "\n") {
			// A multiline replacement crossed record boundaries. Don't guess
			// where the cursor belongs; the final result is still available.
			view.EventsTruncated = true
			for i := range events {
				if events[i].Stream == stream {
					events[i].Chunk = ""
				}
			}
			continue
		}
		for i, event := range events {
			if event.Stream != stream {
				continue
			}
			rawEnd, end := 0, 0
			for range strings.Count(event.Chunk, "\n") {
				rawEnd += strings.IndexByte(text[rawEnd:], '\n') + 1
				end += strings.IndexByte(clean[end:], '\n') + 1
			}
			if replaced && clean[:end] != text[:rawEnd] {
				lastRedacted = max(lastRedacted, event.Seq)
			}
			text = text[rawEnd:]
			events[i].Chunk, clean = clean[:end], clean[end:]
		}
		if view.Job.Status.Terminal() && clean != "" {
			tails = append(tails, tail{index: last, chunk: clean, redacted: clean != text})
		}
	}
	// Running polls may have consumed every raw sequence. Release tails at EOF
	// in the order of each stream's last chunk, before checking the MCP cursor.
	slices.SortFunc(tails, func(a, b tail) int { return a.index - b.index })
	for _, t := range tails {
		view.LastSeq++
		events = append(events, jobs.Event{Seq: view.LastSeq, Stream: events[t.index].Stream, Chunk: t.chunk})
		if t.redacted {
			lastRedacted = view.LastSeq
		}
	}
	if cursor.Generation != "" && cursor.Generation != view.StreamGeneration || cursor.Seq > view.LastSeq {
		view.EventsTruncated = true
		cursor.Seq = 0
	}
	view.Events = slices.DeleteFunc(events, func(e jobs.Event) bool { return e.Seq <= cursor.Seq || e.Chunk == "" })
	return lastRedacted > cursor.Seq
}
