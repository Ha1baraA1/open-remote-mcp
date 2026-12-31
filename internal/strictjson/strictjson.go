// Package strictjson validates and decodes one JSON object at an input boundary.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"unicode/utf8"
)

const (
	defaultMaxBytes = 64 << 10
	defaultMaxDepth = 16
)

type Options struct {
	MaxBytes               int64 // HTTP only, defaults to 64 KiB.
	MaxDepth               int   // Object and array depth, including the root, defaults to 16.
	AllowUnknownFields     bool
	AllowQuery             bool     // HTTP only.
	RejectNullFields       []string // Names of top-level fields that may not be null.
	RejectNullValues       bool     // Reject null anywhere in the document, including arrays and maps.
	RequireExactFieldNames bool     // Reject case-insensitive matches to named struct fields.
	FieldRules             FieldRules
}

// FieldRules applies to each object of the given struct type, including nested
// objects. Keys are non-pointer types and canonical JSON field names. An absent
// parent does not trigger child rules; mark the parent required if needed.
type FieldRules map[reflect.Type]map[string]FieldRule

type FieldRule uint8

const (
	Required            FieldRule = iota + 1 // Present and non-null.
	RequiredNullable                         // Present, including an explicit null.
	OptionalNonNull                          // Absent or non-null.
	OptionalNonNullTree                      // Absent or free of null throughout this field's value.
)

// Error classifies an HTTP decoding failure. Status and Code are safe to use
// in responses. The error chain retains the underlying diagnostic.
type Error struct {
	Status int
	Code   string
	cause  error
}

func (e *Error) Error() string { return e.Code }
func (e *Error) Unwrap() error { return e.cause }

// CheckContentType requires a single application/json media type.
func CheckContentType(r *http.Request) *Error {
	contentType := r.Header.Values("Content-Type")
	if len(contentType) != 1 {
		return &Error{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type"}
	}
	mediaType, _, err := mime.ParseMediaType(contentType[0])
	if err != nil || mediaType != "application/json" {
		return &Error{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type", cause: err}
	}
	return nil
}

// DecodeHTTP checks the request metadata and reads a bounded body before decoding.
func DecodeHTTP(w http.ResponseWriter, r *http.Request, dst any, opts Options) error {
	if err := CheckContentType(r); err != nil {
		return err
	}
	if !opts.AllowQuery && r.URL.RawQuery != "" {
		return invalidRequest(errors.New("unexpected query string"))
	}

	limit := opts.MaxBytes
	if limit <= 0 {
		limit = defaultMaxBytes
	}
	body := r.Body
	if body == nil {
		body = http.NoBody
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, body, limit))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return &Error{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", cause: err}
	case err != nil:
		return invalidRequest(err)
	}
	if err := DecodeBytes(data, dst, opts); err != nil {
		return invalidRequest(err)
	}
	return nil
}

func invalidRequest(cause error) *Error {
	return &Error{Status: http.StatusBadRequest, Code: "invalid_request", cause: cause}
}

// DecodeBytes validates object shape, depth, and duplicate names before
// decoding into dst with encoding/json.
func DecodeBytes(data []byte, dst any, opts Options) error {
	if !utf8.Valid(data) {
		return errors.New("JSON must be valid UTF-8")
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}

	scan := validator{
		dec: json.NewDecoder(bytes.NewReader(data)), maxDepth: maxDepth, exactFields: opts.RequireExactFieldNames,
		rules: opts.FieldRules, rejectNullValues: opts.RejectNullValues,
	}
	scan.dec.UseNumber()
	token, err := scan.dec.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('{') {
		return errors.New("expected a JSON object")
	}
	if err := scan.object(jsonType(reflect.TypeOf(dst)), 1, opts.RejectNullFields); err != nil {
		return err
	}
	if _, err := scan.dec.Token(); err != io.EOF {
		return errors.New("expected a single JSON object")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	if !opts.AllowUnknownFields {
		dec.DisallowUnknownFields()
	}
	return dec.Decode(dst)
}

type validator struct {
	dec              *json.Decoder
	maxDepth         int
	exactFields      bool
	rules            FieldRules
	rejectNullValues bool
}

func (v validator) object(t reflect.Type, depth int, rejectNullFields []string) error {
	var fields fieldNames
	var rules map[string]FieldRule
	var elem reflect.Type
	switch {
	case t != nil && t.Kind() == reflect.Struct:
		fields = namesFor(t)
		rules = v.rules[t]
	case t != nil && t.Kind() == reflect.Map:
		elem = t.Elem()
	}
	var rejectNull map[string]bool
	if len(rejectNullFields) > 0 {
		rejectNull = make(map[string]bool, len(rejectNullFields))
		for _, name := range rejectNullFields {
			key, _ := fields.resolve(name)
			rejectNull[key] = true
		}
	}
	seen := make(map[string]bool)
	for v.dec.More() {
		token, err := v.dec.Token()
		if err != nil {
			return err
		}
		name, ok := token.(string)
		if !ok {
			return errors.New("expected a JSON object key")
		}
		key, child := fields.resolve(name)
		if v.exactFields && key != name {
			return fmt.Errorf("invalid casing for JSON field %q", name)
		}
		if seen[key] {
			return fmt.Errorf("duplicate JSON field %q", name)
		}
		seen[key] = true

		value, err := v.dec.Token()
		if err != nil {
			return err
		}
		rule := rules[key]
		next := v
		next.rejectNullValues = v.rejectNullValues || rule == OptionalNonNullTree
		if value == nil && (next.rejectNullValues || rejectNull[key] || rule == Required || rule == OptionalNonNull) {
			return fmt.Errorf("JSON field %q must not be null", name)
		}
		if child == nil {
			child = elem
		}
		if err := next.value(value, child, depth+1); err != nil {
			return err
		}
	}
	if err := v.end('}'); err != nil {
		return err
	}
	for name, rule := range rules {
		if (rule == Required || rule == RequiredNullable) && !seen[name] {
			return fmt.Errorf("missing JSON field %q", name)
		}
	}
	return nil
}

func (v validator) value(token json.Token, typ reflect.Type, depth int) error {
	delim, container := token.(json.Delim)
	if !container {
		return nil
	}
	if depth > v.maxDepth {
		return fmt.Errorf("JSON nesting exceeds %d levels", v.maxDepth)
	}
	t := jsonType(typ)
	switch delim {
	case '{':
		return v.object(t, depth, nil)
	case '[':
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		for v.dec.More() {
			value, err := v.dec.Token()
			if err != nil {
				return err
			}
			if value == nil && v.rejectNullValues {
				return errors.New("JSON array must not contain null")
			}
			if err := v.value(value, elem, depth+1); err != nil {
				return err
			}
		}
		return v.end(']')
	default:
		return errors.New("expected a JSON value")
	}
}

func (v validator) end(delim json.Delim) error {
	token, err := v.dec.Token()
	if err != nil {
		return err
	}
	if token != delim {
		return fmt.Errorf("expected %q in JSON", delim)
	}
	return nil
}
