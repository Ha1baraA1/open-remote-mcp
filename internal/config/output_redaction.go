package config

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// OutputRedactionConfig is independent of the Hub's diagnostic redaction.
// It only changes the projection returned to MCP clients.
type OutputRedactionConfig struct {
	Enabled    bool         `json:"enabled"`
	Phones     bool         `json:"phones"`
	PublicIPs  bool         `json:"publicIPs"`
	PrivateIPs bool         `json:"privateIPs"`
	Exceptions []string     `json:"exceptions"`
	Rules      []OutputRule `json:"rules"`
}

type OutputRule struct {
	Name       string   `json:"name,omitempty"`
	Pattern    string   `json:"pattern"`
	Exceptions []string `json:"exceptions"`
}

// Require a complete replacement, so a missing switch cannot silently turn
// protection off. The same shape is used for preview, save and startup.
func OutputRedactionFields() strictjson.FieldRules {
	return strictjson.FieldRules{
		reflect.TypeFor[OutputRedactionConfig](): {
			"enabled": strictjson.Required, "phones": strictjson.Required,
			"publicIPs": strictjson.Required, "privateIPs": strictjson.Required,
			"exceptions": strictjson.Required, "rules": strictjson.Required,
		},
		reflect.TypeFor[OutputRule](): {"name": strictjson.OptionalNonNull, "pattern": strictjson.Required, "exceptions": strictjson.Required},
	}
}

// OutputRedactor is immutable after compilation and shared by concurrent calls.
type OutputRedactor struct {
	overlay               *OutputRedactor
	rules                 []outputRule
	publicIPs, privateIPs bool
}

type outputRule struct {
	pattern    *regexp.Regexp
	group      int
	exceptions []string
}

var (
	ErrOutputRedaction = errors.New("invalid MCP output redaction rules")
	// Check neighboring characters separately; Go's regexp has no lookaround.
	phoneNumber = regexp.MustCompile(strings.Join([]string{
		`(?:\+?86[ -]?)?(?:1[3-9][0-9]{9}|1[3-9][0-9]-[0-9]{4}-[0-9]{4}|1[3-9][0-9] [0-9]{4} [0-9]{4})`,                                     // Mainland mobile
		`(?:\+86[ -]?0(?:10|2[0-9])[ -]?[0-9]{8}|\+86[ -]?0[3-9][0-9]{2}[ -]?[0-9]{7,8}|0(?:10|2[0-9])-[0-9]{8}|0[3-9][0-9]{2}-[0-9]{7,8})`, // Area code and subscriber number
		`\+[1-9][0-9]{0,2}[ -](?:\([0-9]{2,4}\)|[0-9]{2,4})[ -][0-9]{3,4}[ -][0-9]{3,4}`,
		`\+[1-9][0-9]{7,14}`, // E.164, without consuming a following IP or phone
	}, "|"))
	// A candidate must still parse as an address. Keep brackets, ports and
	// CIDR lengths outside the replacement, including on IPv4-mapped IPv6.
	ipAddress = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}|` +
		`(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{0,4}:|::)[0-9A-Fa-f:]*(?:(?:\.[0-9]{1,3}){3})?`)
	standardCIDR = regexp.MustCompile(`^(?:2000::/3|64:ff9b::/96|64:ff9b:1::/48)(?:$|[\s"')*,;\]}\x60，。；）]|\.(?:\s|$))`)
	// IANA non-routable documentation prefixes (RFC 5737 and RFC 3849).
	documentationIPPrefixes = [...]netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
)

// OutputRedactionError wraps ErrOutputRedaction with non-sensitive field indices.
type OutputRedactionError struct {
	Errors []FieldError
}

func (e OutputRedactionError) Error() string { return ErrOutputRedaction.Error() }
func (e OutputRedactionError) Unwrap() error { return ErrOutputRedaction }

func validExceptions(values []string) bool {
	if len(values) > 64 {
		return false
	}
	for _, value := range values {
		if strings.TrimSpace(value) == "" || len(value) > 512 || strings.ContainsAny(value, "\r\n\x00") {
			return false
		}
	}
	return true
}

func NewOutputRedactor(c OutputRedactionConfig) (*OutputRedactor, error) {
	var problems []FieldError
	if len(c.Rules) > 32 {
		problems = append(problems, FieldError{Field: "rules", Code: CodeTooMany, Message: "at most 32 rules are allowed"})
	}
	if !validExceptions(c.Exceptions) {
		problems = append(problems, FieldError{Field: "exceptions", Code: CodeInvalid, Message: "invalid exception list"})
	}
	r := &OutputRedactor{publicIPs: c.PublicIPs, privateIPs: c.PrivateIPs}
	if c.Phones {
		r.rules = append(r.rules, outputRule{pattern: phoneNumber, exceptions: slices.Clone(c.Exceptions)})
	}
	if c.PublicIPs || c.PrivateIPs {
		r.rules = append(r.rules, outputRule{pattern: ipAddress, exceptions: slices.Clone(c.Exceptions)})
	}
	for i, rule := range c.Rules {
		if utf8.RuneCountInString(rule.Name) > 64 || strings.IndexFunc(rule.Name, unicode.IsControl) >= 0 {
			problems = append(problems, FieldError{
				Field:   fmt.Sprintf("rules[%d].name", i),
				Code:    CodeInvalid,
				Message: "rule name must be at most 64 characters without control characters",
			})
		}
		patternField := fmt.Sprintf("rules[%d].pattern", i)
		switch {
		case strings.TrimSpace(rule.Pattern) == "":
			problems = append(problems, FieldError{Field: patternField, Code: CodeRequired, Message: "regular expression is required"})
		case len(rule.Pattern) > 512 || strings.ContainsAny(rule.Pattern, "\r\n\x00"):
			problems = append(problems, FieldError{Field: patternField, Code: CodeTooLarge, Message: "regular expression must be a single line up to 512 bytes"})
		default:
			re, err := regexp.Compile(rule.Pattern)
			switch {
			case err != nil:
				problems = append(problems, FieldError{Field: patternField, Code: CodeInvalid, Message: "invalid Go regular expression"})
			case re.MatchString(""):
				problems = append(problems, FieldError{Field: patternField, Code: CodeInvalid, Message: "regular expression must not match empty string"})
			case re.NumSubexp() > 16:
				problems = append(problems, FieldError{Field: patternField, Code: CodeTooMany, Message: "at most 16 capture groups are allowed"})
			default:
				if len(problems) == 0 {
					group := max(0, re.SubexpIndex("secret"))
					r.rules = append(r.rules, outputRule{re, group, slices.Clone(rule.Exceptions)})
				}
			}
		}
		if !validExceptions(rule.Exceptions) {
			problems = append(problems, FieldError{
				Field:   fmt.Sprintf("rules[%d].exceptions", i),
				Code:    CodeInvalid,
				Message: "invalid rule exceptions",
			})
		}
	}
	if len(problems) > 0 {
		return nil, OutputRedactionError{Errors: problems}
	}
	return r, nil
}

// WithDeviceRules combines two independently validated layers. A disabled
// layer is nil. The compiled patterns and their per-layer exceptions are shared.
func (r *OutputRedactor) WithDeviceRules(device *OutputRedactor) *OutputRedactor {
	if r == nil {
		return device
	}
	if device == nil {
		return r
	}
	combined := *r
	combined.overlay = device
	return &combined
}

func (*OutputRedactor) SensitiveKey(key string) bool {
	return isOutputBuiltinSensitiveKey(key)
}

func (r *OutputRedactor) maskIP(value string) bool {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	for _, prefix := range documentationIPPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return r.privateIPs
	}
	if addr.Is4() {
		return r.publicIPs
	}
	b := addr.As16()
	// Limit public IPv6 masking to global unicast (2000::/3) and NAT64 prefixes
	// (64:ff9b::/96, 64:ff9b:1::/48) so short hex/colon literals are not masked.
	if b[0]&0xe0 == 0x20 || (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b) {
		return r.publicIPs
	}
	return false
}

func digitAt(s string, i int) bool { return i >= 0 && i < len(s) && isASCIIDigit(s[i]) }

func isASCIIAlnum(b byte) bool { return isASCIIDigit(b) || isASCIIUpper(b) || isASCIILower(b) }

func alnumAt(s string, i int) bool { return i >= 0 && i < len(s) && isASCIIAlnum(s[i]) }

func isIPBoundaryBlocked(text string, start, end int, ipv6 bool) bool {
	if start > 0 {
		prev := text[start-1]
		if isASCIIAlnum(prev) || prev == '_' || prev == '.' || (prev == ':' && text[start] == ':') {
			return true
		}
	}
	if end < len(text) {
		next := text[end]
		if isASCIIAlnum(next) || next == '_' {
			return true
		}
		if next == ':' && (ipv6 || (end+1 < len(text) && text[end+1] == ':')) {
			return true
		}
		if next == '.' {
			if ipv6 {
				if alnumAt(text, end+1) {
					return true
				}
			} else if digitAt(text, end+1) {
				return true
			}
		}
	}
	return false
}

// ScrubReport distinguishes an actual rewrite from a literal marker in the input.
func (r *OutputRedactor) ScrubReport(text string) (string, bool) {
	clean := r.Scrub(text)
	return clean, clean != text
}

// ScrubFileReport uses the original file path for reads, edits and search hits.
func (r *OutputRedactor) ScrubFileReport(path, text string) (string, bool) {
	clean := r.scrub(text, isSourcePath(path))
	return clean, clean != text
}

func isSourcePath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".cs", ".csx", ".go", ".rs", ".py", ".qml",
		".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
		".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".java", ".kt", ".swift":
		return true
	}
	return false
}

// Scrub applies mandatory credential protection first. Other rules run against
// the same text: shorter matches cannot hide overlapping matches, and broad
// rules cannot recursively expand earlier replacements.
func (r *OutputRedactor) Scrub(text string) string {
	return r.scrub(text, false)
}

type redactionSpan struct{ start, end int }

func (r *OutputRedactor) scrub(text string, skipKeys bool) string {
	if text == "" {
		return text
	}
	text, _ = outputBuiltinRedactor().scrub(text, skipKeys)
	spans, ok := r.matchSpans(text, nil)
	if !ok {
		return redacted
	}
	if r.overlay != nil {
		if spans, ok = r.overlay.matchSpans(text, spans); !ok {
			return redacted
		}
	}
	if len(spans) == 0 {
		return text
	}
	slices.SortFunc(spans, func(a, b redactionSpan) int { return cmp.Compare(a.start, b.start) })
	var out strings.Builder
	end := 0
	for _, m := range spans {
		if m.start >= end {
			out.WriteString(text[end:m.start])
			out.WriteString(redacted)
		}
		end = max(end, m.end)
	}
	out.WriteString(text[end:])
	return out.String()
}

func (r *OutputRedactor) matchSpans(text string, spans []redactionSpan) ([]redactionSpan, bool) {
	for _, rule := range r.rules {
		var matches [][]int
		if rule.group == 0 {
			matches = rule.pattern.FindAllStringIndex(text, maxRedactionMatches+1)
		} else {
			matches = rule.pattern.FindAllStringSubmatchIndex(text, maxRedactionMatches+1)
		}
		if len(matches) > maxRedactionMatches {
			return nil, false
		}
		for _, m := range matches {
			start, end := m[2*rule.group], m[2*rule.group+1]
			if start == end {
				continue
			}
			value := text[start:end]
			switch rule.pattern {
			case phoneNumber:
				if alnumAt(text, start-1) || alnumAt(text, end) ||
					(strings.ContainsRune(value, ' ') && end < len(text) && text[end] == '-' && digitAt(text, end+1)) {
					continue
				}
			case ipAddress:
				if isIPBoundaryBlocked(text, start, end, strings.ContainsRune(value, ':')) || !r.maskIP(value) {
					continue
				}
				if standardCIDR.MatchString(text[start:]) {
					continue
				}
			}
			if slices.Contains(rule.exceptions, value) {
				continue
			}
			spans = append(spans, redactionSpan{start: start, end: end})
			if len(spans) > maxRedactionMatches {
				return nil, false
			}
		}
	}
	return spans, true
}
