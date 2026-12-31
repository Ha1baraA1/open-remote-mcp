package limits

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"unicode/utf8"
)

// Go <=1.26 marshals invalid UTF-8 bytes as `\ufffd` (6 bytes); Go 1.27+
// writes literal UTF-8 U+FFFD (3 bytes). Measure once against encoding/json.
var invalidUTF8JSONCost = func() int {
	encoded, _ := json.Marshal("\xff")
	return len(encoded) - 2
}()

// JSONEscapedStringPrefix returns the longest prefix that fits within maxBytes
// when marshaled by encoding/json, and its encoded size including both quotes.
// A budget smaller than two bytes returns the empty string and its size.
func JSONEscapedStringPrefix(s string, maxBytes int) (string, int) {
	used, i := 2, 0
	for i < len(s) {
		b := s[i]
		width, cost := 1, 1
		if b < utf8.RuneSelf {
			switch b {
			case '"', '\\', '\b', '\f', '\n', '\r', '\t':
				cost = 2
			case '<', '>', '&':
				cost = 6
			default:
				if b < 0x20 {
					cost = 6
				}
			}
		} else {
			r, size := utf8.DecodeRuneInString(s[i:])
			width, cost = size, size
			if r == utf8.RuneError && size == 1 {
				cost = invalidUTF8JSONCost
			} else if r == '\u2028' || r == '\u2029' {
				cost = 6
			}
		}
		if used+cost > maxBytes {
			break
		}
		used += cost
		i += width
	}
	return s[:i], used
}

// PreviewJSONArgs returns a bounded JSON preview and whether the input was
// truncated or replaced. Smaller fields such as path and cwd are kept first.
func PreviewJSONArgs(raw json.RawMessage, maxBytes int) (json.RawMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	if maxBytes <= 0 {
		return nil, true
	}
	validUTF8 := utf8.Valid(raw)
	if len(raw) <= maxBytes && validUTF8 && json.Valid(raw) {
		return bytes.Clone(raw), false
	}
	if maxBytes == 1 {
		return json.RawMessage("0"), true
	}

	var fields map[string]json.RawMessage
	if !validUTF8 || json.Unmarshal(raw, &fields) != nil || fields == nil {
		prefix, _ := JSONEscapedStringPrefix(string(raw), maxBytes)
		encoded, _ := json.Marshal(prefix)
		return encoded, true
	}
	preview, _ := PreviewJSONFields(fields, maxBytes)
	return preview, true
}

// PreviewJSONFields bounds a decoded argument copy without re-encoding large
// fields before the preview budget is applied.
func PreviewJSONFields(fields map[string]json.RawMessage, maxBytes int) (json.RawMessage, bool) {
	if maxBytes <= 0 {
		return nil, true
	}
	if maxBytes == 1 {
		return json.RawMessage("0"), true
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left, right := keys[i], keys[j]
		if len(fields[left]) == len(fields[right]) {
			return left < right
		}
		return len(fields[left]) < len(fields[right])
	})
	preview := make(map[string]json.RawMessage)
	truncated := false
	remaining := maxBytes - 2 // braces
	for _, key := range keys {
		rawValue := fields[key]
		encodedKey, _ := json.Marshal(key)
		overhead := len(encodedKey) + 1 // key and colon
		if len(preview) > 0 {
			overhead++ // comma
		}
		value, cut := previewField(rawValue, remaining-overhead)
		truncated = truncated || cut
		if value != nil {
			preview[key] = value
			remaining -= overhead + len(value)
		}
	}
	// The Console receives JSON text. HTML escaping here can hide an entire batch of edits.
	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(preview)
	return bytes.TrimSuffix(encoded.Bytes(), []byte{'\n'}), truncated
}

func previewField(raw json.RawMessage, budget int) (json.RawMessage, bool) {
	if budget <= 0 {
		return nil, true
	}
	if len(raw) <= budget {
		return raw, false
	}
	var text string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &text) == nil {
		marker := fmt.Sprintf("... (truncated, %d bytes total)", len(text))
		if budget < len(marker)+2 {
			return nil, true
		}
		prefix, _ := JSONEscapedStringPrefix(text, budget-len(marker))
		encoded, _ := json.Marshal(prefix + marker)
		return encoded, true
	}
	marker, _ := json.Marshal(fmt.Sprintf("... (truncated, %d bytes)", len(raw)))
	if len(marker) <= budget {
		return marker, true
	}
	return nil, true
}

// ArgumentShape counts top-level JSON field types without returning names or values.
func ArgumentShape(raw json.RawMessage) map[string]int {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		fields = nil
	}
	return ArgumentShapeFromFields(fields)
}

// ArgumentShapeFromFields counts types from already decoded top-level fields.
func ArgumentShapeFromFields(fields map[string]json.RawMessage) map[string]int {
	shape := map[string]int{"fields": len(fields), "string": 0, "number": 0, "boolean": 0, "object": 0, "array": 0, "null": 0}
	for _, raw := range fields {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		switch raw[0] {
		case '"':
			shape["string"]++
		case '{':
			shape["object"]++
		case '[':
			shape["array"]++
		case 't', 'f':
			shape["boolean"]++
		case 'n':
			shape["null"]++
		case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			shape["number"]++
		}
	}
	return shape
}
