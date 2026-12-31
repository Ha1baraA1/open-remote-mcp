package diagnostics

import (
	"encoding"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

// This limits the complete result JSON attribute, including image metadata,
// not the surrounding log record.
const maxDebugResultJSONBytes = 16 << 10

const maxDebugPreviewFields = 32

type loggedImage struct {
	MIMEType      string `json:"mime_type"`
	Bytes         int    `json:"bytes"`
	MIMETypeBytes int    `json:"mime_type_bytes,omitempty"`
}

type loggedResult struct {
	Value        any                `json:"value"`
	Image        *loggedImage       `json:"image,omitempty"`
	IsError      bool               `json:"is_error,omitempty"`
	Meta         *device.ResultMeta `json:"meta,omitempty"`
	LogTruncated bool               `json:"log_truncated,omitempty"`
}

// sanitizeResultForLog never alters the result returned to the caller. Small
// values use encoding/json unchanged; large values are sampled before encoding.
func sanitizeResultForLog(result device.Result) json.RawMessage {
	logged := loggedResult{Value: result.Value, IsError: result.IsError}
	if result.Image != nil {
		mime, _ := limits.JSONEscapedStringPrefix(result.Image.MIMEType, 256)
		logged.Image = &loggedImage{MIMEType: mime, Bytes: len(result.Image.Data)}
		if len(mime) != len(result.Image.MIMEType) {
			logged.Image.MIMETypeBytes = len(result.Image.MIMEType)
			logged.LogTruncated = true
		}
	}
	if result.Meta != nil {
		meta := *result.Meta
		meta.Status, _ = limits.JSONEscapedStringPrefix(meta.Status, 128)
		logged.LogTruncated = logged.LogTruncated || len(meta.Status) < len(result.Meta.Status)
		logged.Meta = &meta
	}
	// Leave space for the bounded metadata and result envelope.
	budget := maxDebugResultJSONBytes - 512
	if fitsSmallJSON(reflect.ValueOf(logged.Value), &budget, 0) {
		if raw, err := json.Marshal(logged); err == nil && len(raw) <= maxDebugResultJSONBytes {
			return raw
		}
	}

	// Also cap the total number of visited values when results nest lists or maps.
	for textBytes, items := 1024, 8; items > 0; textBytes, items = textBytes/2, items/2 {
		valuesLeft := maxDebugPreviewFields * items
		logged.Value = previewValue(reflect.ValueOf(result.Value), textBytes, items, 0, &valuesLeft)
		logged.LogTruncated = true
		if raw, err := json.Marshal(logged); err == nil && len(raw) <= maxDebugResultJSONBytes {
			return raw
		}
	}
	logged.Value = nil
	raw, _ := json.Marshal(logged)
	return raw
}

// fitsSmallJSON is a bounded preflight for the ordinary result types. It stops
// as soon as the budget is exhausted, so encoding a large list or text is never
// necessary just to find out it is too big. Unsupported JSON features take the
// preview path instead of guessing the size of a custom marshaler's output.
func fitsSmallJSON(v reflect.Value, budget *int, depth int) bool {
	use := func(n int) bool { *budget -= n; return *budget >= 0 }
	if depth > 12 || *budget < 0 {
		return false
	}
	v, ok := indirectResult(v)
	if !ok || !v.IsValid() {
		return ok && use(4)
	}
	if v.Type() == reflect.TypeFor[time.Time]() {
		return use(64)
	}
	if v.Type() == reflect.TypeFor[json.RawMessage]() {
		if v.IsNil() {
			return use(4)
		}
		// Quoting the raw bytes overestimates the compacted JSON, accounting
		// for HTML and Unicode escaping without encoding an oversized value.
		if v.Len() > *budget {
			return false
		}
		raw := string(v.Bytes())
		prefix, size := limits.JSONEscapedStringPrefix(raw, *budget)
		return len(prefix) == len(raw) && use(size)
	}
	if isCustomJSON(v) {
		return false
	}
	switch v.Kind() {
	case reflect.Bool:
		return use(5)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return use(len(strconv.FormatInt(v.Int(), 10)))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return use(len(strconv.FormatUint(v.Uint(), 10)))
	case reflect.Float32, reflect.Float64:
		return use(32)
	case reflect.String:
		prefix, size := limits.JSONEscapedStringPrefix(v.String(), *budget)
		return len(prefix) == v.Len() && use(size)
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return use(4)
		}
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			if customJSONType(reflect.PointerTo(v.Type().Elem())) {
				return false
			}
			if v.Len() > (*budget-2)/4*3 {
				return false
			}
			return use(2 + ((v.Len()+2)/3)*4)
		}
		if v.Len() > *budget || !use(2+max(0, v.Len()-1)) {
			return false
		}
		for i := 0; i < v.Len(); i++ {
			if !fitsSmallJSON(v.Index(i), budget, depth+1) {
				return false
			}
		}
		return true
	case reflect.Map:
		if v.IsNil() {
			return use(4)
		}
		if v.Type().Key().Kind() != reflect.String || v.Len() > *budget/4 || !use(2+max(0, v.Len()-1)) {
			return false
		}
		iter := v.MapRange()
		for iter.Next() {
			key := iter.Key().String()
			prefix, size := limits.JSONEscapedStringPrefix(key, *budget)
			if len(prefix) != len(key) || !use(size+1) || !fitsSmallJSON(iter.Value(), budget, depth+1) {
				return false
			}
		}
		return true
	case reflect.Struct:
		if !use(2) {
			return false
		}
		for i := 0; i < v.NumField(); i++ {
			field := v.Type().Field(i)
			if field.Anonymous {
				return false
			}
			if !field.IsExported() {
				continue
			}
			tag := field.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, options, _ := strings.Cut(tag, ",")
			if strings.Contains(","+options+",", ",string,") {
				return false
			}
			if name == "" {
				name = field.Name
			}
			prefix, size := limits.JSONEscapedStringPrefix(name, *budget)
			if len(prefix) != len(name) || !use(size+2) || !fitsSmallJSON(v.Field(i), budget, depth+1) {
				return false
			}
		}
		return true
	}
	return false
}

// Check types without copying potentially large arrays into an interface.
func customJSONType(t reflect.Type) bool {
	return t.Implements(reflect.TypeFor[json.Marshaler]()) || t.Implements(reflect.TypeFor[encoding.TextMarshaler]())
}

func isCustomJSON(v reflect.Value) bool {
	return customJSONType(v.Type()) || v.CanAddr() && customJSONType(v.Addr().Type())
}

// Distinguish nil (JSON null) from cycles and unknown encoders.
func indirectResult(v reflect.Value) (reflect.Value, bool) {
	for links := 0; v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer; links++ {
		if links >= 12 {
			return reflect.Value{}, false
		}
		if v.Kind() == reflect.Pointer && !v.IsNil() && v.Type().Elem() != reflect.TypeFor[time.Time]() && isCustomJSON(v) {
			return reflect.Value{}, false
		}
		v = v.Elem()
	}
	return v, true
}

// resultFields handles the flat maps and JSON-tagged structs used by the
// executor, including terminal.commandResult. It never copies a large map.
func resultFields(v reflect.Value) map[string]reflect.Value {
	fields := make(map[string]reflect.Value)
	switch v.Kind() {
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return nil
		}
		iter := v.MapRange()
		for len(fields) < maxDebugPreviewFields && iter.Next() {
			fields[iter.Key().String()] = iter.Value()
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			field := v.Type().Field(i)
			if !field.IsExported() || field.Tag.Get("json") == "-" {
				continue
			}
			if field.Anonymous || len(fields) >= maxDebugPreviewFields {
				break
			}
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "" {
				name = field.Name
			}
			fields[name] = v.Field(i)
		}
	}
	return fields
}

type previewText struct {
	Preview string `json:"preview"`
	Bytes   int    `json:"bytes"`
}

type previewList struct {
	Sample []any `json:"sample"`
	Total  int   `json:"total"`
}

// previewValue retains a few elements and the original field names. Long
// strings get a sibling *_bytes; shortened lists get a sibling *_count.
func previewValue(v reflect.Value, textBytes, items, depth int, valuesLeft *int) any {
	if *valuesLeft == 0 {
		return nil
	}
	*valuesLeft--
	v, _ = indirectResult(v)
	if !v.IsValid() || depth > 4 {
		return nil
	}
	if v.Type() == reflect.TypeFor[time.Time]() {
		return v.Interface()
	}
	if isCustomJSON(v) {
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		text := v.String()
		prefix, _ := limits.JSONEscapedStringPrefix(text, textBytes)
		if len(prefix) != len(text) {
			return previewText{Preview: prefix, Bytes: len(text)}
		}
		return text
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return v.Interface()
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return nil
		}
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return map[string]any{"bytes": v.Len()}
		}
		count := min(v.Len(), items)
		sample := make([]any, 0, count)
		for i := 0; i < count && *valuesLeft > 0; i++ {
			sample = append(sample, previewValue(v.Index(i), textBytes, items, depth+1, valuesLeft))
		}
		if len(sample) < v.Len() {
			return previewList{Sample: sample, Total: v.Len()}
		}
		return sample
	case reflect.Map, reflect.Struct:
		fields := resultFields(v)
		if fields == nil {
			return nil
		}
		out := make(map[string]any, len(fields))
		for key, original := range fields {
			if *valuesLeft == 0 {
				break
			}
			// Very large keys can consume the entire log on their own.
			prefix, _ := limits.JSONEscapedStringPrefix(key, 256)
			if len(prefix) != len(key) {
				continue
			}
			value := previewValue(original, textBytes, items, depth+1, valuesLeft)
			// Keep familiar field types when adding unambiguous size metadata.
			switch summary := value.(type) {
			case previewText:
				if _, collision := fields[key+"_bytes"]; !collision {
					out[key], out[key+"_bytes"] = summary.Preview, summary.Bytes
					continue
				}
			case previewList:
				if _, collision := fields[key+"_count"]; !collision {
					out[key], out[key+"_count"] = summary.Sample, summary.Total
					continue
				}
			}
			out[key] = value
		}
		return out
	}
	return nil
}
