package limits

import (
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

// FitJSONResult bounds the full frame produced by encode, including its
// envelope. If even the size-limit error cannot be encoded within the budget,
// it returns that failure with a nil frame.
func FitJSONResult(result device.Result, maxBytes int, encode func(device.Result) ([]byte, error)) (device.Result, []byte) {
	full, err := encode(result)
	if err != nil || len(full) == 0 {
		return resultTooLarge(maxBytes, encode)
	}
	if len(full) <= maxBytes {
		return result, full
	}

	fields, err := resultFields(result.Value)
	if err != nil {
		return resultTooLarge(maxBytes, encode)
	}
	// A revision is optional and indivisible. Try the original page without
	// it before trimming any text or changing the caller's resume cursor.
	if _, ok := fields["file_revision"]; ok {
		fields = maps.Clone(fields)
		delete(fields, "file_revision")
		result.Value = fields
		if frame := encodeWithin(result, maxBytes, encode); frame != nil {
			return result, frame
		}
	}
	meta := device.ResultMeta{}
	if result.Meta != nil {
		meta = *result.Meta
	}
	meta.Truncated = true
	result.Meta = &meta

	trimmed := map[string]any{"truncated": true}
	if result.Image != nil {
		result.Image = nil
		fields = maps.Clone(fields)
		fields["image_omitted"] = true
		trimmed["image_omitted"] = true
		result.Value = fields
		if frame := encodeWithin(result, maxBytes, encode); frame != nil {
			return result, frame
		}
	}

	var pageContent string
	if fields["path"] != nil && fields["file_bytes"] != nil && fields["content"] != nil &&
		fields["start_line"] != nil && fields["end_line"] != nil && fields["truncated"] != nil {
		switch content := fields["content"].(type) {
		case string:
			pageContent = content
		case json.RawMessage:
			if json.Unmarshal(content, &pageContent) != nil {
				return resultTooLarge(maxBytes, encode)
			}
		default:
			return resultTooLarge(maxBytes, encode)
		}
		// Reserve the complete read_file metadata before budgeting its text.
		for _, key := range []string{"path", "file_bytes", "start_line", "end_line", "total_lines", "redacted", "revision_unavailable", "lossy", "device"} {
			if value, ok := fields[key]; ok {
				trimmed[key] = value
			}
		}
		if flag, _ := json.Marshal(fields["truncated"]); string(flag) == `"[redacted]"` {
			trimmed["truncated"] = fields["truncated"]
		}
		trimmed["content"] = ""
	}

	result.Value = trimmed
	base := encodeWithin(result, maxBytes, encode)
	if base == nil {
		return resultTooLarge(maxBytes, encode)
	}
	remaining := maxBytes - len(base)
	if pageContent != "" {
		prefix, size := JSONEscapedStringPrefix(pageContent, remaining+2)
		trimmed["content"] = prefix
		remaining -= size - 2 // The empty string in base already includes quotes.
		if len(prefix) < len(pageContent) && !updateReadPageEnd(trimmed, pageContent, prefix) {
			failure := device.StatusFailure(device.StatusResultTooLarge, "retry read_file with a smaller line range")
			failure.Meta.Truncated = true
			if redacted, _ := json.Marshal(fields["redacted"]); string(redacted) == "true" {
				failure.Value.(map[string]any)["redacted"] = true
			}
			return failure, encodeWithin(failure, maxBytes, encode)
		}
	}
	ordered := make([]resultField, 0, len(fields))
	for name, value := range fields {
		if _, fixed := trimmed[name]; fixed {
			continue
		}
		field, err := newResultField(name, value)
		if err != nil {
			return resultTooLarge(maxBytes, encode)
		}
		ordered = append(ordered, field)
	}
	sort.Slice(ordered, func(i, j int) bool {
		left, right := ordered[i], ordered[j]
		if left.summary != right.summary {
			return left.summary
		}
		if left.size != right.size {
			return left.size < right.size
		}
		return left.name < right.name
	})

	for _, field := range ordered {
		key, _ := json.Marshal(field.name)
		overhead := len(key) + 2 // comma and colon
		if value, size := field.fit(remaining - overhead); size > 0 {
			trimmed[field.name] = value
			remaining -= overhead + size
		}
	}
	if frame := encodeWithin(result, maxBytes, encode); frame != nil {
		return result, frame
	}
	return resultTooLarge(maxBytes, encode)
}

func updateReadPageEnd(page map[string]any, content, prefix string) bool {
	endRaw, _ := json.Marshal(page["end_line"])
	if string(endRaw) == `"[redacted]"` {
		return true
	}
	startRaw, _ := json.Marshal(page["start_line"])
	start, startErr := strconv.Atoi(string(startRaw))
	end, endErr := strconv.Atoi(string(endRaw))
	// A multiline replacement can merge source lines. Never guess a resume cursor.
	if startErr != nil || endErr != nil || start < 1 || end < start || end-start != strings.Count(strings.TrimSuffix(content, "\n"), "\n") {
		return false
	}
	if prefix == "" {
		page["end_line"] = 0
	} else {
		page["end_line"] = start + strings.Count(strings.TrimSuffix(prefix, "\n"), "\n")
	}
	return true
}

func encodeWithin(result device.Result, maxBytes int, encode func(device.Result) ([]byte, error)) []byte {
	frame, err := encode(result)
	if err != nil || len(frame) == 0 || len(frame) > maxBytes {
		return nil
	}
	return frame
}

func resultTooLarge(maxBytes int, encode func(device.Result) ([]byte, error)) (device.Result, []byte) {
	failure := device.StatusFailure(device.StatusResultTooLarge, "tool result exceeded the size limit")
	failure.Meta.Truncated = true
	return failure, encodeWithin(failure, maxBytes, encode)
}

func resultFields(value any) (map[string]any, error) {
	switch v := value.(type) {
	case map[string]any:
		if v != nil {
			return v, nil
		}
	case string, []any:
		return map[string]any{"content": value}, nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if raw[0] != '{' {
		return map[string]any{"content": value}, nil
	}
	var encodedFields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &encodedFields); err != nil {
		return nil, err
	}
	fields := make(map[string]any, len(encodedFields))
	for name, field := range encodedFields {
		fields[name] = field
	}
	return fields, nil
}

type resultField struct {
	name    string
	value   any
	size    int
	encoded []byte
	summary bool
}

func newResultField(name string, value any) (resultField, error) {
	field := resultField{name: name, value: value}
	switch name {
	case "exit_code", "path", "status", "device", "image_omitted", "redacted", "revision_unavailable", "lossy":
		field.summary = true
	}
	if text, ok := value.(string); ok {
		_, field.size = JSONEscapedStringPrefix(text, math.MaxInt)
		return field, nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return resultField{}, err
	}
	field.size = len(encoded)
	if encoded[0] == '"' || encoded[0] == '[' {
		field.encoded = encoded
	}
	return field, nil
}

func (field resultField) fit(budget int) (any, int) {
	if field.size <= budget {
		return field.value, field.size
	}
	if budget < 2 {
		return nil, 0
	}
	if text, ok := field.value.(string); ok {
		return JSONEscapedStringPrefix(text, budget)
	}
	if len(field.encoded) == 0 {
		return nil, 0
	}
	if field.encoded[0] == '"' {
		var text string
		if json.Unmarshal(field.encoded, &text) != nil {
			return nil, 0
		}
		return JSONEscapedStringPrefix(text, budget)
	}
	end, count := fittingArrayPrefix(field.encoded, budget)
	if items, ok := field.value.([]any); ok {
		return slices.Clone(items[:count]), end + 1
	}
	return json.RawMessage(append(bytes.Clone(field.encoded[:end]), ']')), end + 1
}

func fittingArrayPrefix(encoded []byte, budget int) (end, count int) {
	decoder := json.NewDecoder(bytes.NewReader(encoded[:budget]))
	_, _ = decoder.Token() // '[' is guaranteed by the encoder.
	end = 1
	var item json.RawMessage
	for decoder.More() {
		if err := decoder.Decode(&item); err != nil {
			break
		}
		next := int(decoder.InputOffset())
		// Reserve one byte for the closing bracket. Check the original
		// delimiter so a number cut in the middle cannot look complete.
		if next >= budget || encoded[next] != ',' && encoded[next] != ']' {
			break
		}
		end, count = next, count+1
	}
	return end, count
}
