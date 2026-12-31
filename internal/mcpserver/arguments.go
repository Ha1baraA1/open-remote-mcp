package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

const (
	largeArgumentStringBytes = 64 << 10
	maxArgumentNestedDepth   = 9999 // encoding/json permits 10000 levels, including the argument object.
	maxReportedFieldBytes    = 64
)

var (
	errInvalidArgumentObject = errors.New("arguments must be a JSON object")
	errDuplicateArgumentKey  = errors.New("duplicate argument key")
	errArgumentSchema        = errors.New("arguments do not match the tool schema")
)

type argumentSchemaError struct {
	message string
}

func (e argumentSchemaError) Error() string { return e.message }
func (e argumentSchemaError) Unwrap() error { return errArgumentSchema }

func schemaErrorf(format string, args ...any) error {
	return argumentSchemaError{message: fmt.Sprintf(format, args...)}
}

func fieldLabel(path string) string {
	if path == "" {
		return "arguments"
	}
	if strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return strconv.Quote(path)
	}
	return path
}

func truncateField(s string) string {
	if len(s) > maxReportedFieldBytes {
		return limits.TruncateUTF8(s, maxReportedFieldBytes) + "..."
	}
	return s
}

func joinFieldPath(prefix string, loc []string, leaf string) string {
	var b strings.Builder
	if prefix != "" {
		b.WriteString(prefix)
	}
	for _, seg := range loc {
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(truncateField(seg))
	}
	if leaf != "" {
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(truncateField(leaf))
	}
	return b.String()
}

func firstUnexpectedKey(fields map[string]json.RawMessage, schema *jsonschema.Schema) string {
	best := ""
	found := false
	for key := range fields {
		if schema.Properties[key] != nil {
			continue
		}
		if !found || key < best {
			best, found = key, true
		}
	}
	return best
}

func formatEnumWant(want []any) string {
	// Enum values were decoded from the compiled JSON schema.
	parts := make([]string, len(want))
	for i, item := range want {
		b, _ := json.Marshal(item)
		parts[i] = string(b)
	}
	return strings.Join(parts, ", ")
}

func formatSchemaRat(r *big.Rat) string {
	if r.IsInt() {
		return r.Num().String()
	}
	return strings.TrimRight(strings.TrimRight(r.FloatString(6), "0"), ".")
}

// formatSchemaError turns jsonschema validation errors into field-path messages
// without echoing caller-supplied argument values.
func formatSchemaError(err error, prefix string) error {
	return formatSchemaErrorWithOptions(err, prefix, false)
}

// formatCapabilitySchemaError formats capability argument validation errors
// without echoing caller-supplied values or raw host-declared enum literals.
func formatCapabilitySchemaError(err error, prefix string) error {
	return formatSchemaErrorWithOptions(err, prefix, true)
}

func formatSchemaErrorWithOptions(err error, prefix string, hideEnumValues bool) error {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return errArgumentSchema
	}
	var messages []string
	collectSchemaErrors(ve, prefix, hideEnumValues, &messages)
	if len(messages) == 0 {
		return errArgumentSchema
	}
	slices.Sort(messages)
	return argumentSchemaError{message: messages[0]}
}

func collectSchemaErrors(ve *jsonschema.ValidationError, prefix string, hideEnumValues bool, out *[]string) {
	if prop, ok := ve.ErrorKind.(*kind.PropertyNames); ok {
		loc := ve.InstanceLocation
		// jsonschema v6.0.3 reuses the propertyNames instance path for siblings.
		// The compiled env schema location remains stable.
		if strings.HasSuffix(ve.SchemaURL, "#/properties/env/propertyNames") {
			loc = []string{"env"}
		}
		path := joinFieldPath(prefix, loc, "")
		if path != "" {
			*out = append(*out, fmt.Sprintf("%s contains invalid property name %q", fieldLabel(path), truncateField(prop.Property)))
		} else {
			*out = append(*out, fmt.Sprintf("invalid property name %q", truncateField(prop.Property)))
		}
		return
	}
	if len(ve.Causes) > 0 {
		for _, cause := range ve.Causes {
			collectSchemaErrors(cause, prefix, hideEnumValues, out)
		}
		return
	}
	path := joinFieldPath(prefix, ve.InstanceLocation, "")
	switch k := ve.ErrorKind.(type) {
	case *kind.AdditionalProperties:
		for _, name := range k.Properties {
			*out = append(*out, fmt.Sprintf("unexpected field %q", joinFieldPath(prefix, ve.InstanceLocation, name)))
		}
	case *kind.FalseSchema:
		if path != "" {
			*out = append(*out, fmt.Sprintf("unexpected field %q", path))
		}
	case *kind.Required:
		if len(k.Missing) == 1 {
			*out = append(*out, fmt.Sprintf("missing required field %q", joinFieldPath(prefix, ve.InstanceLocation, k.Missing[0])))
		} else if len(k.Missing) > 1 {
			missing := slices.Clone(k.Missing)
			slices.Sort(missing)
			quoted := make([]string, len(missing))
			for i, name := range missing {
				quoted[i] = strconv.Quote(joinFieldPath(prefix, ve.InstanceLocation, name))
			}
			*out = append(*out, fmt.Sprintf("missing required fields %s", strings.Join(quoted, ", ")))
		}
	case *kind.Enum:
		if hideEnumValues {
			*out = append(*out, fmt.Sprintf("%s must be one of the allowed enum values", fieldLabel(path)))
		} else {
			*out = append(*out, fmt.Sprintf("%s must be one of %s", fieldLabel(path), formatEnumWant(k.Want)))
		}
	case *kind.MinLength:
		*out = append(*out, fmt.Sprintf("%s must be at least %d characters", fieldLabel(path), k.Want))
	case *kind.MaxLength:
		*out = append(*out, fmt.Sprintf("%s must be at most %d characters", fieldLabel(path), k.Want))
	case *kind.Pattern:
		*out = append(*out, fmt.Sprintf("%s has an invalid format", fieldLabel(path)))
	case *kind.MinItems:
		*out = append(*out, fmt.Sprintf("%s must have at least %d items", fieldLabel(path), k.Want))
	case *kind.MaxItems:
		*out = append(*out, fmt.Sprintf("%s must have at most %d items", fieldLabel(path), k.Want))
	case *kind.MinProperties:
		*out = append(*out, fmt.Sprintf("%s must have at least %d properties", fieldLabel(path), k.Want))
	case *kind.MaxProperties:
		*out = append(*out, fmt.Sprintf("%s must have at most %d properties", fieldLabel(path), k.Want))
	case *kind.Type:
		*out = append(*out, fmt.Sprintf("%s must be of type %s", fieldLabel(path), strings.Join(k.Want, " or ")))
	case *kind.Minimum:
		*out = append(*out, fmt.Sprintf("%s must be >= %s", fieldLabel(path), formatSchemaRat(k.Want)))
	case *kind.Maximum:
		*out = append(*out, fmt.Sprintf("%s must be <= %s", fieldLabel(path), formatSchemaRat(k.Want)))
	case *kind.ExclusiveMinimum:
		*out = append(*out, fmt.Sprintf("%s must be > %s", fieldLabel(path), formatSchemaRat(k.Want)))
	case *kind.ExclusiveMaximum:
		*out = append(*out, fmt.Sprintf("%s must be < %s", fieldLabel(path), formatSchemaRat(k.Want)))
	default:
		if path != "" {
			*out = append(*out, fmt.Sprintf("%s does not match the tool schema", fieldLabel(path)))
		}
	}
}

// scanObjectFields returns read-only views into the request. Keys are decoded
// before duplicate detection so alternate escape spellings match the same key.
func scanObjectFields(raw []byte, schema *jsonschema.Schema, path string) (map[string]json.RawMessage, error) {
	fields := make(map[string]json.RawMessage)
	if len(raw) == 0 {
		return fields, nil
	}
	raw = trimArgumentSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, errInvalidArgumentObject
	}
	raw = trimArgumentSpace(raw[1:])
	if len(raw) > 0 && raw[0] != '}' {
		for {
			// Bound map allocation before decoding environment or capability values.
			if schema != nil && schema.MaxProperties != nil && len(fields) == *schema.MaxProperties {
				return nil, schemaErrorf("%s must have at most %d properties", fieldLabel(path), *schema.MaxProperties)
			}
			n := scanArgumentString(raw)
			var key string
			if n == 0 || json.Unmarshal(raw[:n], &key) != nil {
				return nil, errInvalidArgumentObject
			}
			if _, exists := fields[key]; exists {
				return nil, errDuplicateArgumentKey
			}

			raw = trimArgumentSpace(raw[n:])
			if len(raw) == 0 || raw[0] != ':' {
				return nil, errInvalidArgumentObject
			}
			raw = trimArgumentSpace(raw[1:])
			n = scanArgumentValue(raw)
			if n == 0 {
				return nil, errInvalidArgumentObject
			}
			fields[key] = raw[:n:n]
			raw = trimArgumentSpace(raw[n:])
			if len(raw) == 0 || raw[0] != ',' {
				break
			}
			raw = trimArgumentSpace(raw[1:])
		}
	}
	if len(raw) == 0 || raw[0] != '}' || len(trimArgumentSpace(raw[1:])) != 0 {
		return nil, errInvalidArgumentObject
	}
	return fields, nil
}

func trimArgumentSpace(raw []byte) []byte {
	return bytes.TrimLeft(raw, " \t\n\r")
}

func scanArgumentValue(raw []byte) int {
	if len(raw) > 0 && raw[0] == '"' {
		return scanArgumentString(raw)
	}
	depth, end := 0, 0
scan:
	for ; end < len(raw); end++ {
		switch raw[end] {
		case '"':
			n := scanArgumentString(raw[end:])
			if n == 0 {
				return 0
			}
			end += n - 1
		case '{', '[':
			depth++
			if depth > maxArgumentNestedDepth {
				return 0
			}
		case '}', ']':
			if depth == 0 {
				break scan
			}
			depth--
		case ',', ' ', '\t', '\n', '\r':
			if depth == 0 {
				break scan
			}
		}
	}
	if !json.Valid(raw[:end]) {
		return 0
	}
	return end
}

// Find the closing quote without copying long strings. Leave escape validation
// to encoding/json so that key and value escaping follow the same rules.
func scanArgumentString(raw []byte) int {
	if len(raw) == 0 || raw[0] != '"' {
		return 0
	}
	escaped := false
	for i := 1; i < len(raw); i++ {
		switch b := raw[i]; {
		case b == '"':
			if escaped && !json.Valid(raw[:i+1]) {
				return 0
			}
			return i + 1
		case b == '\\':
			escaped = true
			i++
		case b < 0x20:
			return 0
		}
	}
	return 0
}

// scanObjectFields has already validated JSON syntax. Move the decimal point
// exactly, keeping at most 19 digits regardless of mantissa or exponent size.
func parseArgumentInteger(raw []byte) (int64, error) {
	negative := raw[0] == '-'
	if negative {
		raw = raw[1:]
	} else if raw[0] < '0' || raw[0] > '9' {
		return 0, strconv.ErrSyntax
	}
	shift := 0
	if i := bytes.IndexAny(raw, "eE"); i >= 0 {
		exponent := raw[i+1:]
		raw = raw[:i]
		minus := exponent[0] == '-'
		if minus || exponent[0] == '+' {
			exponent = exponent[1:]
		}
		for _, digit := range exponent {
			// Beyond this point no nonzero mantissa can yield an int64.
			if shift > len(raw)+19 {
				break
			}
			shift = shift*10 + int(digit-'0')
		}
		if minus {
			shift = -shift
		}
	}
	digits := [20]byte{'-'}
	count, lastNonzero := 0, 0
	for i, digit := range raw {
		if digit == '.' {
			shift -= len(raw) - i - 1
			continue
		}
		if count == 0 && digit == '0' {
			continue
		}
		count++
		if count < len(digits) {
			digits[count] = digit
		}
		if digit != '0' {
			lastNonzero = count
		}
	}
	if count == 0 {
		return 0, nil
	}
	width := count + shift
	if width < lastNonzero {
		return 0, strconv.ErrSyntax
	}
	if width >= len(digits) {
		return 0, strconv.ErrRange
	}
	for i := count + 1; i <= width; i++ {
		digits[i] = '0'
	}
	start := 1
	if negative {
		start = 0
	}
	return strconv.ParseInt(string(digits[start:width+1]), 10, 64)
}

// Keep large strings in the immutable request. Only numerical changes require
// new JSON. The full compiled schema decides references and combinations.
func decodeArgumentObject(fields map[string]json.RawMessage, schema *jsonschema.Schema, prefix string) (map[string]any, bool, error) {
	value := make(map[string]any, len(fields))
	changed := false
	for key, raw := range fields {
		var property *jsonschema.Schema
		path := prefix
		if schema != nil {
			property = schema.Properties[key]
			if property != nil {
				path += key
			} else if len(schema.PatternProperties) == 0 {
				// Reject unexpected containers before expanding them into maps.
				if schema.AdditionalProperties == false {
					return nil, false, schemaErrorf("unexpected field %q", prefix+truncateField(firstUnexpectedKey(fields, schema)))
				}
				property, _ = schema.AdditionalProperties.(*jsonschema.Schema)
				path += "*"
			}
		}
		decoded, replacement, err := decodeArgumentValue(raw, property, path)
		if err != nil {
			return nil, false, err
		}
		value[key] = decoded
		if replacement != nil {
			fields[key] = replacement
			changed = true
		}
	}
	return value, changed, nil
}

func decodeArgumentValue(raw json.RawMessage, property *jsonschema.Schema, path string) (any, json.RawMessage, error) {
	var kind string
	if property != nil && property.Types != nil {
		if types := property.Types.ToStrings(); len(types) == 1 {
			kind = types[0]
		}
	}
	switch kind {
	case "integer":
		low, high := int64(math.MinInt64), int64(math.MaxInt64)
		if min := property.Minimum; min != nil && min.IsInt() && min.Num().IsInt64() {
			low = min.Num().Int64()
		}
		if max := property.Maximum; max != nil && max.IsInt() && max.Num().IsInt64() {
			high = max.Num().Int64()
		}
		n, err := parseArgumentInteger(raw)
		if err == strconv.ErrSyntax {
			return nil, nil, fmt.Errorf("%s must be an integer in [%d, %d]", path, low, high)
		}
		if err != nil || n < low || n > high {
			return nil, nil, fmt.Errorf("%s is out of range [%d, %d]", path, low, high)
		}
		return n, canonicalInteger(raw, n), nil
	case "string":
		if property.MinLength != nil && *property.MinLength == 1 && (raw[0] != '"' || len(raw) == 2) {
			return nil, nil, fmt.Errorf("%s must be a non-empty string", path)
		}
		if raw[0] != '"' {
			return nil, nil, fmt.Errorf("%s must be a string", path)
		}
	case "boolean":
		if raw[0] != 't' && raw[0] != 'f' {
			return nil, nil, fmt.Errorf("%s must be a boolean", path)
		}
	case "number":
		if raw[0] == '[' || raw[0] == '{' {
			return nil, nil, schemaErrorf("%s must be a number", fieldLabel(path))
		}
	case "null":
		if raw[0] == '[' || raw[0] == '{' {
			return nil, nil, schemaErrorf("%s must be null", fieldLabel(path))
		}
	case "object":
		if raw[0] != '{' {
			return nil, nil, schemaErrorf("%s must be an object", fieldLabel(path))
		}
	case "array":
		if raw[0] != '[' {
			return nil, nil, schemaErrorf("%s must be an array", fieldLabel(path))
		}
	}
	switch raw[0] {
	case '{':
		fields, err := scanObjectFields(raw, property, path)
		if err != nil {
			return nil, nil, err
		}
		obj, changed, err := decodeArgumentObject(fields, property, path+".")
		if err != nil || !changed {
			return obj, nil, err
		}
		return obj, encodeArgumentObject(fields), nil
	case '[':
		return decodeArgumentArray(raw, property, path)
	case '"':
		if len(raw) >= largeArgumentStringBytes && bytes.IndexByte(raw, '\\') < 0 && utf8.Valid(raw) {
			return unsafe.String(&raw[1], len(raw)-2), nil, nil
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, nil, errArgumentSchema
		}
		return value, nil, nil
	case 't', 'f':
		return raw[0] == 't', nil, nil
	case 'n':
		return nil, nil, nil
	}
	// A number in a union or referenced schema may also require an integer.
	n, err := parseArgumentInteger(raw)
	if err == nil {
		return n, canonicalInteger(raw, n), nil
	}
	// Bound arbitrary-precision validation of custom non-integer numbers.
	// Built-in integer arguments never allocate according to the exponent.
	if err == strconv.ErrRange || len(raw) > 4096 {
		return nil, nil, errArgumentSchema
	}
	if i := bytes.IndexAny(raw, "eE"); i >= 0 && len(bytes.TrimLeft(raw[i+1:], "+-0")) > 4 {
		return nil, nil, errArgumentSchema
	}
	return json.Number(raw), nil, nil
}

func canonicalInteger(raw []byte, n int64) json.RawMessage {
	if bytes.ContainsAny(raw, ".eE") || bytes.Equal(raw, []byte("-0")) {
		return strconv.AppendInt(nil, n, 10)
	}
	return nil
}

func decodeArgumentArray(raw json.RawMessage, property *jsonschema.Schema, path string) (any, json.RawMessage, error) {
	items := []any{}
	var replacement []byte
	copied := 0
	rest := trimArgumentSpace(raw[1:])
	for rest[0] != ']' {
		var itemSchema *jsonschema.Schema
		if property != nil {
			// Check maxItems before expanding edit_file.edits into maps.
			if property.MaxItems != nil && len(items) == *property.MaxItems {
				return nil, nil, schemaErrorf("%s must have at most %d items", fieldLabel(path), *property.MaxItems)
			}
			itemSchema = property.Items2020
			if len(items) < len(property.PrefixItems) {
				itemSchema = property.PrefixItems[len(items)]
			}
		}
		end := scanArgumentValue(rest)
		item, normalized, err := decodeArgumentValue(rest[:end], itemSchema, fmt.Sprintf("%s[%d]", path, len(items)))
		if err != nil {
			return nil, nil, err
		}
		items = append(items, item)
		if normalized != nil {
			at := len(raw) - len(rest)
			replacement = append(replacement, raw[copied:at]...)
			replacement = append(replacement, normalized...)
			copied = at + end
		}
		rest = trimArgumentSpace(rest[end:])
		if rest[0] == ',' {
			rest = trimArgumentSpace(rest[1:])
		}
	}
	if replacement != nil {
		replacement = append(replacement, raw[copied:]...)
	}
	return items, replacement, nil
}
