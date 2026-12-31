package config

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const redacted = "[redacted]"

// MCP tool text can be several MiB. Bound regexp index allocations and mask
// the whole field rather than returning an unprocessed tail on overflow.
const maxRedactionMatches = 64 << 10

// RedactionConfig lets an instance administrator add to, but never relax, the
// built-in credential detection rules.
type RedactionConfig struct {
	ExtraKeys     []string `json:"extra_keys"`
	ExtraPatterns []string `json:"extra_patterns"`
}

// Keep credential formats shared by diagnostics and MCP output. Compile the
// fixed patterns once; only operator-supplied patterns need runtime validation.
const (
	remoteMCPTokenPattern = `rmcp_pat_[A-Za-z0-9_-]{20,}`
	githubTokenPattern    = `gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`
	gitlabTokenPattern    = `glpat-[A-Za-z0-9_-]{16,}`
	awsAccessKeyPattern   = `(?:AKIA|ASIA)[0-9A-Z]{16}`
	googleAPIKeyPattern   = `AIza[A-Za-z0-9_-]{35}`
	// Includes sk-proj-*, sk-ant-* and other long sk- credentials.
	skTokenPattern    = `sk-[A-Za-z0-9_-]{16,}`
	stripeKeyPattern  = `(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`
	slackTokenPattern = `xox[baprs]-[A-Za-z0-9-]{16,}`
	jwtPattern        = `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`
	bearerPattern     = `(?i:\bBearer[ \t]+[A-Za-z0-9._~+/-]+=*)`
)

var (
	builtinSensitiveKeys    = []string{"token", "secret", "password", "passwd", "key", "credential", "auth"}
	builtinTokenCredentials = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(` + strings.Join([]string{
		remoteMCPTokenPattern, githubTokenPattern, gitlabTokenPattern, awsAccessKeyPattern,
		googleAPIKeyPattern, skTokenPattern, stripeKeyPattern, slackTokenPattern, jwtPattern,
	}, "|") + `)`)
	bearerCredential    = regexp.MustCompile(bearerPattern)
	pemPattern          = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	envRefPrefixPattern = regexp.MustCompile("^" + envRefPattern)
	escapedJSONKey      = regexp.MustCompile(`("(?:\\.|[^"\\\r\n])*\\(?:u[0-9A-Fa-f]{4}|["\\/bfnrt])(?:\\.|[^"\\\r\n])*")[ \t\r\n]*:[ \t\r\n]*`)
	jsonValuePrefix     = regexp.MustCompile(`^(?:` + jsonValue + `)`)
	parameterList       = regexp.MustCompile(`\b(?:func|function|def|fn|fun)\s+[a-zA-Z_$][a-zA-Z0-9_$]*\s*\([^(){};]*$`)
	parameterType       = regexp.MustCompile(`^[*&]?[A-Za-z_][A-Za-z0-9_.]*(?:\[[A-Za-z0-9_.]*\]|<[A-Za-z0-9_.]+>)?\??\s*[,)=]`)
	// Narrow value-side exemptions for MCP output/review redaction (never for
	// diagnostic logs): pure shell variable expansions without literal payloads,
	// and pure template attribute references.
	pureShellVarRef = regexp.MustCompile(`^(?:\$(?:[A-Za-z_][A-Za-z0-9_]*|[1-9][0-9]*)|` +
		`\$\{[A-Za-z_][A-Za-z0-9_]*(?::?-|%{1,2}\$'\\[rnt]'|:[0-9]+(?::(?:\$\{#[A-Za-z_][A-Za-z0-9_]*\}|[0-9+\-*/ ])+)?)?\})$`)
	pureTemplateRef = regexp.MustCompile(`^\$\{\{[ \t]*(?:secrets|vars|env|github|inputs|needs|steps)\.[A-Za-z0-9_.-]+[ \t]*\}\}$`)

	outputSensitiveWords = map[string]struct{}{
		"password": {}, "passwd": {}, "secret": {}, "credential": {}, "credentials": {}, "authorization": {},
		"apikey": {}, "accesskey": {}, "privatekey": {}, "signingkey": {}, "encryptionkey": {},
		"masterkey": {}, "clientkey": {}, "authkey": {}, "appkey": {}, "sessionkey": {},
		"hmackey": {}, "consumerkey": {}, "licensekey": {}, "passkey": {}, "sshkey": {}, "secretkey": {},
		"authtoken": {}, "accesstoken": {}, "refreshtoken": {}, "idtoken": {}, "apitoken": {},
		"sessiontoken": {}, "bearertoken": {}, "oauthtoken": {}, "csrftoken": {},
		"basicauth": {}, "proxyauth": {},
	}
	outputSensitiveKeyPrefixes = map[string]struct{}{
		"api": {}, "access": {}, "private": {}, "signing": {}, "encryption": {},
		"master": {}, "client": {}, "auth": {}, "app": {}, "session": {},
		"hmac": {}, "consumer": {}, "license": {}, "pass": {}, "ssh": {},
		"secret": {}, "token": {},
	}
	outputMetadataSuffixes = map[string]struct{}{
		"re": {}, "regex": {}, "pattern": {}, "len": {}, "length": {}, "count": {},
		"type": {}, "mode": {}, "enabled": {},
		"min": {}, "mins": {}, "minute": {}, "minutes": {}, "sec": {}, "secs": {}, "second": {}, "seconds": {},
		"ms": {}, "msec": {}, "hour": {}, "hours": {}, "day": {}, "days": {},
		"ttl": {}, "timeout": {}, "interval": {}, "period": {}, "max": {}, "limit": {}, "size": {},
		"retries": {}, "attempts": {}, "age": {}, "expiry": {}, "lifetime": {}, "window": {},
		"dir": {}, "path": {}, "file": {},
	}
)

const jsonValue = `"(?:\\.|[^"\\\r\n])*"|"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null|[\[{]`

func quoteMetaAll(values []string) []string {
	escaped := make([]string, len(values))
	for i, value := range values {
		escaped[i] = regexp.QuoteMeta(value)
	}
	return escaped
}

func compileAssignmentPattern(keyPattern, jsonKeyPattern string) (*regexp.Regexp, error) {
	// Stop at the operator so a skipped key or expression cannot consume a
	// nested assignment. The optional opening quote belongs to "KEY=value".
	return regexp.Compile(`"(` + jsonKeyPattern + `)"[ \t\r\n]*:|` +
		`["']?(` + keyPattern + `)[ \t]*(::|:=|=>|[!=]==?|[<>]=|[=:])`)
}

func assignmentKeys(keys []string) (string, string) {
	sensitive := `(?i:(?:` + strings.Join(quoteMetaAll(keys), "|") + `))`
	key := `(?:` + sensitive + `[A-Za-z0-9_.-]*|[A-Za-z_][A-Za-z0-9_.-]*` + sensitive + `[A-Za-z0-9_.-]*)`
	jsonKey := `[^"\\\r\n]*` + sensitive + `[^"\\\r\n]*`
	return key, jsonKey
}

func outputKeyAnyPosStem(sep string) string {
	return `password|passwd|secret|credential|authorization|` +
		`(?:auth|access|refresh|id|api|session|bearer|oauth|csrf)token|` +
		`(?:api|access|private|signing|encryption|master|client|auth|app|session|hmac|consumer|license|pass|ssh|token)` + sep + `key|` +
		`(?:basic|proxy)` + sep + `auth|auth` + sep + `header`
}

func outputKeyEndStem(sep string) string {
	return `token(?:` + sep + `(?:value|[0-9]+))?` + sep
}

func outputAssignmentPattern(extraKeys []string) (*regexp.Regexp, error) {
	keyAny := outputKeyAnyPosStem(`[_.-]*`)
	jsonAny := outputKeyAnyPosStem(`[^A-Za-z0-9"\\\r\n]*`)
	keyEnd := outputKeyEndStem(`[_.-]*`)
	jsonEnd := outputKeyEndStem(`[^A-Za-z0-9"\\\r\n]*`)
	keyXAuth := `x[_.-]+auth[A-Za-z0-9_.-]*`
	jsonXAuth := `x[^A-Za-z0-9"\\\r\n]+auth[^"\\\r\n]*`
	keyTail := `(?i:(?:(?:` + keyAny + `)[A-Za-z0-9_.-]*|` + keyEnd + `))`
	key := `(?:` + keyTail + `|[A-Za-z_][A-Za-z0-9_.-]*` + keyTail + `|(?i:(?:[A-Za-z_][A-Za-z0-9_.-]*[_.-])?` + keyXAuth + `))`
	jsonKey := `(?i:[^"\\\r\n]*(?:(?:` + jsonAny + `)[^"\\\r\n]*|` + jsonEnd + `)|(?:[^"\\\r\n]*[^A-Za-z0-9"\\\r\n])?` + jsonXAuth + `)`
	if len(extraKeys) > 0 {
		extra, extraJSON := assignmentKeys(extraKeys)
		key += "|" + extra
		jsonKey += "|" + extraJSON
	}
	return compileAssignmentPattern(key, jsonKey)
}

func normalizeExtraKeys(extraKeys []string) ([]string, error) {
	if len(extraKeys) > 64 {
		return nil, errors.New("redaction allows at most 64 extra keys")
	}
	normalized := make([]string, 0, len(extraKeys))
	for _, key := range extraKeys {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" || len(key) > 64 {
			return nil, errors.New("redaction.extra_keys entries must be nonempty and at most 64 bytes")
		}
		normalized = append(normalized, strings.ToLower(trimmed))
	}
	return normalized, nil
}

// Redactor decides which configuration values are credentials.
type Redactor struct {
	keys           []string
	outputKeyMatch bool
	patterns       []*regexp.Regexp
	assignments    *regexp.Regexp
}

func NewRedactor(cfg RedactionConfig) (*Redactor, error) {
	return newRedactor(cfg, false)
}

// NewReviewRedactor combines the built-in output credential rules with the
// operator's extra keys and patterns, independently of MCP output settings.
func NewReviewRedactor(cfg RedactionConfig) (*Redactor, error) {
	return newRedactor(cfg, true)
}

func newRedactor(cfg RedactionConfig, outputKeyMatch bool) (*Redactor, error) {
	if len(cfg.ExtraKeys) > 64 || len(cfg.ExtraPatterns) > 32 {
		return nil, errors.New("redaction allows at most 64 extra keys and 32 extra patterns")
	}
	extraKeys, err := normalizeExtraKeys(cfg.ExtraKeys)
	if err != nil {
		return nil, err
	}
	r := &Redactor{keys: extraKeys, outputKeyMatch: outputKeyMatch}
	switch {
	case !outputKeyMatch:
		r.keys = append(slices.Clone(builtinSensitiveKeys), extraKeys...)
		r.assignments, err = compileAssignmentPattern(assignmentKeys(r.keys))
	case len(extraKeys) == 0:
		r.assignments = outputBuiltinRedactor().assignments
	default:
		r.assignments, err = outputAssignmentPattern(extraKeys)
	}
	if err != nil {
		return nil, errors.New("redaction.extra_keys cannot be compiled")
	}
	for _, pattern := range cfg.ExtraPatterns {
		if len(pattern) > 512 {
			return nil, errors.New("redaction.extra_patterns entries must be at most 512 bytes")
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, errors.New("redaction.extra_patterns contains an invalid regular expression")
		}
		r.patterns = append(r.patterns, re)
	}
	return r, nil
}

func (c RedactionConfig) Validate() error {
	_, err := NewRedactor(c)
	return err
}

var builtinRedactor = sync.OnceValue(func() *Redactor {
	r, err := NewRedactor(RedactionConfig{})
	if err != nil {
		panic(err)
	}
	return r
})

var outputBuiltinRedactor = sync.OnceValue(func() *Redactor {
	assignments, err := outputAssignmentPattern(nil)
	if err != nil {
		panic(err)
	}
	return &Redactor{outputKeyMatch: true, assignments: assignments}
})

// BuiltinRedactor applies only the built-in rules, as an Agent without Hub settings does.
func BuiltinRedactor() *Redactor {
	return builtinRedactor()
}

// BuiltinReviewRedactor applies the review rules without instance overrides.
func BuiltinReviewRedactor() *Redactor {
	return outputBuiltinRedactor()
}

func isASCIIUpper(b byte) bool { return b >= 'A' && b <= 'Z' }
func isASCIILower(b byte) bool { return b >= 'a' && b <= 'z' }
func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

func splitKeyWords(name string) []string {
	var words []string
	for i := 0; i < len(name); {
		b := name[i]
		switch {
		case isASCIIDigit(b):
			start := i
			for i < len(name) && isASCIIDigit(name[i]) {
				i++
			}
			words = append(words, name[start:i])
		case isASCIILower(b):
			start := i
			for i < len(name) && isASCIILower(name[i]) {
				i++
			}
			words = append(words, name[start:i])
		case isASCIIUpper(b):
			start := i
			for i < len(name) && isASCIIUpper(name[i]) {
				i++
			}
			if i-start == 1 {
				for i < len(name) && isASCIILower(name[i]) {
					i++
				}
			} else if i < len(name) && isASCIILower(name[i]) {
				i--
			}
			words = append(words, strings.ToLower(name[start:i]))
		default:
			i++
		}
	}
	return words
}

func isOutputBuiltinSensitiveKey(name string) bool {
	words := splitKeyWords(name)
	if len(words) == 0 {
		return false
	}
	_, metadataSuffix := outputMetadataSuffixes[words[len(words)-1]]
	boolPrefix := words[0] == "is" || words[0] == "has"
	for i, w := range words {
		if _, ok := outputSensitiveWords[w]; ok && !metadataSuffix && !boolPrefix {
			return true
		}
		if w == "token" && !(i > 0 && (words[i-1] == "cancel" || words[i-1] == "cancellation")) &&
			(i == len(words)-1 || (i == len(words)-2 && (words[i+1] == "value" || isAllASCIIDigits(words[i+1])))) {
			return true
		}
		if i+1 < len(words) {
			next := words[i+1]
			if next == "key" && !metadataSuffix && !boolPrefix {
				if _, ok := outputSensitiveKeyPrefixes[w]; ok {
					return true
				}
			}
			if next == "auth" && (w == "basic" || w == "proxy" || w == "x") {
				return true
			}
			if w == "auth" && next == "header" {
				return true
			}
		}
	}
	return false
}

// SensitiveKey reports whether a variable name must be treated as a credential.
func (r *Redactor) SensitiveKey(name string) bool {
	if len(r.keys) > 0 {
		lower := strings.ToLower(name)
		if slices.ContainsFunc(r.keys, func(key string) bool { return strings.Contains(lower, key) }) {
			return true
		}
	}
	return r.outputKeyMatch && isOutputBuiltinSensitiveKey(name)
}

// ScrubCapabilityFields rewrites a private approval copy of already decoded,
// schema-checked scalars. Keep ordinary integer literals at their full precision.
func (r *Redactor) ScrubCapabilityFields(fields map[string]json.RawMessage) {
	for name, raw := range fields {
		switch {
		case r.SensitiveKey(name):
			fields[name] = json.RawMessage(`"[redacted]"`)
		case raw[0] == '"':
			var value string
			_ = json.Unmarshal(raw, &value)
			fields[name], _ = json.Marshal(r.Scrub(value))
		case r.SensitiveText(string(raw)):
			fields[name] = json.RawMessage(`"[redacted]"`)
		}
	}
}

func isCredentialTokenByte(b byte) bool {
	return isASCIIUpper(b) || isASCIILower(b) || isASCIIDigit(b) || b == '_' || b == '-'
}

func validSkCredential(token string) bool {
	for _, prefix := range []string{"sk-proj-", "sk-ant-", "sk-svcacct-", "sk-admin-", "sk-or-v1-"} {
		if strings.HasPrefix(token, prefix) {
			return true
		}
	}
	for i := len("sk-"); i < len(token); i++ {
		if isASCIIDigit(token[i]) || isASCIIUpper(token[i]) {
			return true
		}
	}
	return false
}

func scrubBuiltinTokenCredentials(segment string) (string, bool, bool) {
	matches := builtinTokenCredentials.FindAllStringSubmatchIndex(segment, maxRedactionMatches+1)
	if len(matches) > maxRedactionMatches {
		return "", false, true
	}
	if len(matches) == 0 {
		return segment, false, false
	}
	var out strings.Builder
	start := 0
	changed := false
	for _, m := range matches {
		tokStart, tokEnd := m[2], m[3]
		if tokEnd < len(segment) && isCredentialTokenByte(segment[tokEnd]) {
			continue
		}
		token := segment[tokStart:tokEnd]
		if strings.HasPrefix(token, "sk-") && !validSkCredential(token) {
			continue
		}
		if !changed {
			out.Grow(len(segment))
			changed = true
		}
		out.WriteString(segment[start:tokStart])
		out.WriteString(redacted)
		start = tokEnd
	}
	if !changed {
		return segment, false, false
	}
	out.WriteString(segment[start:])
	return out.String(), true, false
}

// SensitiveText reports whether free text contains a recognizable credential.
func (r *Redactor) SensitiveText(text string) bool {
	_, sensitive := r.scrub(text, false)
	return sensitive
}

// Scrub replaces recognizable credentials inside free text.
func (r *Redactor) Scrub(text string) string {
	scrubbed, _ := r.scrub(text, false)
	return scrubbed
}

func (r *Redactor) scrub(text string, skipKeys bool) (string, bool) {
	sensitive := false
	replace := func(string) string {
		sensitive = true
		return redacted
	}
	if strings.Contains(text, "-----BEGIN ") {
		text = pemPattern.ReplaceAllStringFunc(text, replace)
	}
	if !skipKeys && strings.ContainsAny(text, "=:") {
		for _, scrub := range []func(string) (string, bool){r.scrubEscapedJSONKeys, r.scrubAssignments, r.scrubQueries} {
			var changed bool
			text, changed = scrub(text)
			sensitive = sensitive || changed
		}
	}

	// References name an environment variable but contain no credential value.
	// Keep them intact even when a configured text pattern matches their name.
	scrubPatterns := func(segment string) (string, bool) {
		segment = bearerCredential.ReplaceAllStringFunc(segment, replace)
		var changed, overflow bool
		segment, changed, overflow = scrubBuiltinTokenCredentials(segment)
		if overflow {
			return "", true
		}
		sensitive = sensitive || changed
		for _, re := range r.patterns {
			segment = re.ReplaceAllStringFunc(segment, replace)
		}
		return segment, false
	}
	refs := envRefTextPattern.FindAllStringIndex(text, maxRedactionMatches+1)
	if len(refs) > maxRedactionMatches {
		return redacted, true
	}
	if len(refs) == 0 {
		scrubbed, overflow := scrubPatterns(text)
		if overflow {
			return redacted, true
		}
		return scrubbed, sensitive
	}
	var out strings.Builder
	start := 0
	for _, ref := range refs {
		if start < ref[0] {
			scrubbed, overflow := scrubPatterns(text[start:ref[0]])
			if overflow {
				return redacted, true
			}
			out.WriteString(scrubbed)
		}
		out.WriteString(text[ref[0]:ref[1]])
		start = ref[1]
	}
	if start < len(text) {
		scrubbed, overflow := scrubPatterns(text[start:])
		if overflow {
			return redacted, true
		}
		out.WriteString(scrubbed)
	}
	return out.String(), sensitive
}

// The scanners supply ordered, non-overlapping value ranges. Only allocate
// output if a value actually needs redacting. covered tracks both replaced and
// exempted spans so an exempted expression is not re-scanned by inner operators.
type scrubber struct {
	text         string
	out          strings.Builder
	start        int
	covered      int
	keepLiterals bool
}

type redactTarget struct {
	start, end   int
	key, op      string
	keyStart     int
	jsonValue    bool
	singleQuoted bool
	closingQuote byte
}

func (s *scrubber) result() (string, bool) {
	if s.start == 0 {
		return s.text, false
	}
	s.out.WriteString(s.text[s.start:])
	return s.out.String(), true
}

// Escaped JSON keys need decoding before checking sensitivity. Match only the
// key and colon so a non-sensitive key cannot hide an assignment in its value.
func (r *Redactor) scrubEscapedJSONKeys(text string) (string, bool) {
	if !strings.Contains(text, `\`) {
		return text, false
	}
	matches := escapedJSONKey.FindAllStringSubmatchIndex(text, maxRedactionMatches+1)
	if len(matches) > maxRedactionMatches {
		return redacted, true
	}
	s := scrubber{text: text, keepLiterals: r.outputKeyMatch}
	for _, match := range matches {
		if match[0] < s.covered || escapedAt(text, match[0]) {
			continue
		}
		var key string
		if json.Unmarshal([]byte(text[match[2]:match[3]]), &key) != nil || !r.SensitiveKey(key) {
			continue
		}
		valueStart := match[1]
		value := jsonValuePrefix.FindStringIndex(text[valueStart:])
		if value == nil {
			continue
		}
		s.redact(redactTarget{
			start:     valueStart,
			end:       valueStart + value[1],
			key:       key,
			op:        ":",
			keyStart:  match[2],
			jsonValue: true,
		})
	}
	return s.result()
}

// Query parameters have different boundaries from ordinary assignments: '&'
// separates parameters, but is also a valid character in an ordinary value.
func (r *Redactor) scrubQueries(text string) (string, bool) {
	if !strings.ContainsAny(text, "?&\\") {
		return text, false
	}
	s := scrubber{text: text}
	limit := jsonStringLimit(text)
	quotesAt := lineQuoteTracker(text)
	search := 0
	for search < len(text) {
		for search < len(text) && text[search] != '?' && querySeparatorLen(text, search) == 0 {
			search++
		}
		if search == len(text) {
			break
		}
		if r.outputKeyMatch && strings.HasPrefix(text[search:], "&&") {
			search += 2
			continue
		}
		scan := text[:limit(search)]
		openQuotes := quotesAt(search)
		pos := search + 1
		if scan[search] != '?' {
			pos = search + querySeparatorLen(scan, search)
		}
		for pos < len(scan) {
			keyStart := pos
			for pos < len(scan) && scan[pos] != '=' && querySeparatorLen(scan, pos) == 0 && !queryTerminator(scan, pos, openQuotes) {
				pos++
			}
			if pos == len(scan) || queryTerminator(scan, pos, openQuotes) {
				break
			}
			if separator := querySeparatorLen(scan, pos); separator > 0 {
				pos += separator
				continue
			}
			key := text[keyStart:pos]
			if strings.Contains(key, `\`) {
				var decoded string
				if json.Unmarshal([]byte(`"`+key+`"`), &decoded) == nil {
					key = decoded
				}
			}
			if decoded, err := url.QueryUnescape(key); err == nil {
				key = decoded
			}
			pos++
			valueStart := pos
			if pos < len(scan) && (scan[pos] == '"' || scan[pos] == '\'') && !isOuterQuoteEnd(scan, pos, openQuotes, false) {
				pos, _, _ = lineClosingQuoteEnd(scan, pos+1, scan[pos], openQuotes)
			}
			var parenDepth, squareDepth, braceDepth int
			for pos < len(scan) && querySeparatorLen(scan, pos) == 0 && !queryTerminator(scan, pos, openQuotes) {
				switch scan[pos] {
				case '(':
					parenDepth++
				case '[':
					squareDepth++
				case '{':
					braceDepth++
				case ')':
					if parenDepth > 0 {
						parenDepth--
					} else if isOuterBracketEnd(scan, pos, openQuotes) {
						goto queryValueDone
					}
				case ']':
					if squareDepth > 0 {
						squareDepth--
					} else if isOuterBracketEnd(scan, pos, openQuotes) {
						goto queryValueDone
					}
				case '}':
					if braceDepth > 0 {
						braceDepth--
					} else if isOuterBracketEnd(scan, pos, openQuotes) {
						goto queryValueDone
					}
				}
				pos = advanceValue(scan, valueStart, pos)
			}
		queryValueDone:
			if r.SensitiveKey(key) && pos > valueStart {
				s.redact(redactTarget{start: valueStart, end: pos, key: key, op: "=", keyStart: keyStart})
			}
			separator := querySeparatorLen(scan, pos)
			if separator == 0 {
				break
			}
			pos += separator
		}
		search = pos + 1
	}
	return s.result()
}

// Scanners visit offsets in ascending order. Track the enclosing JSON string
// so an unterminated quote cannot consume the next field.
func jsonStringLimit(text string) func(int) int {
	if !json.Valid([]byte(text)) {
		return func(int) int { return len(text) }
	}
	start, end := 0, 0
	return func(pos int) int {
		for end <= pos {
			offset := strings.IndexByte(text[end:], '"')
			if offset < 0 {
				return len(text)
			}
			start = end + offset
			end, _ = quotedValueEnd(text, start)
		}
		if start < pos && pos < end-1 {
			return end - 1
		}
		return len(text)
	}
}

func (s *scrubber) exemptOutputValue(t redactTarget, raw, rawQuote, value string) bool {
	atBoundary := t.end == len(s.text) || strings.ContainsRune(" \t\r\n,;)}]`", rune(s.text[t.end]))
	if rawQuote == "" && atBoundary {
		if raw == "true" || raw == "false" || raw == "null" {
			return true
		}
		if !t.jsonValue && t.op == ":" {
			if strings.EqualFold(t.key, "id-token") && (raw == "read" || raw == "write" || raw == "none") {
				return true
			}
			// Standalone shell empty-default expansion such as "${TOKEN:-}".
			if raw == "-" && t.keyStart >= 2 && s.text[t.keyStart-2:t.keyStart] == "${" &&
				t.end < len(s.text) && s.text[t.end] == '}' {
				return true
			}
		}
	}
	if !t.jsonValue && rawQuote != "" && value == "" {
		return true
	}
	if pureTemplateRef.MatchString(value) {
		return true
	}
	if !t.jsonValue && !t.singleQuoted && (rawQuote == "" || rawQuote == `"`) && pureShellVarRef.MatchString(value) {
		return true
	}
	return false
}

func (s *scrubber) redact(t redactTarget) {
	if t.start < t.end && (s.text[t.start] == '[' || s.text[t.start] == '{') {
		tail := strings.TrimLeft(s.text[t.start+1:], " \t\r\n")
		empty := s.text[t.start] == '[' && strings.HasPrefix(tail, "]") || s.text[t.start] == '{' && strings.HasPrefix(tail, "}")
		// An empty prefix does not exempt a longer credential like "{}suffix".
		emptyEnd := len(s.text) - len(tail) + 1
		if empty && t.end <= emptyEnd && (emptyEnd == len(s.text) || strings.ContainsRune(" \t\r\n,;)}]`", rune(s.text[emptyEnd]))) {
			s.covered = max(s.covered, emptyEnd)
			return
		}
	}
	if t.jsonValue {
		switch s.text[t.start] {
		case '[', '{':
			t.end = jsonCompositeEnd(s.text, t.start)
		case '"':
			if t.end == t.start+1 {
				t.end, _ = quotedValueEnd(s.text, t.start)
			}
		}
	}
	raw := s.text[t.start:t.end]
	value := raw
	var rawQuote, outQuote string
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'' || raw[0] == '`') && raw[0] == raw[len(raw)-1] {
		rawQuote = raw[:1]
		outQuote = rawQuote
		value = raw[1 : len(raw)-1]
	} else if t.jsonValue {
		outQuote = `"`
	}
	if value == redacted || PureEnvRef(value) || (s.keepLiterals && s.exemptOutputValue(t, raw, rawQuote, value)) {
		s.covered = max(s.covered, t.end)
		return
	}
	s.out.WriteString(s.text[s.start:t.start])
	s.out.WriteString(outQuote)
	s.out.WriteString(redacted)
	s.out.WriteString(outQuote)
	if t.closingQuote != 0 {
		s.out.WriteByte(t.closingQuote)
	}
	s.start = t.end
	s.covered = max(s.covered, t.end)
}

func precedingBackslashes(text string, pos int) int {
	backslashes := 0
	for pos > 0 && text[pos-1] == '\\' {
		backslashes++
		pos--
	}
	return backslashes
}

func escapedAt(text string, pos int) bool {
	return precedingBackslashes(text, pos)%2 != 0
}

// Skip a quoted fragment even when it follows an unquoted prefix. Inside
// a JSON string, an embedded \\\" represents a literal quote, not a boundary.
func advanceValue(text string, start, pos int) int {
	if !strings.HasPrefix(text[pos:], `\"`) || precedingBackslashes(text, pos)%4 != 0 {
		return pos + 1
	}
	for i := pos + 2; i < len(text); i++ {
		if text[i] == '"' && precedingBackslashes(text, i)%4 == 1 {
			return i + 1
		}
	}
	// A lone quote inside an unquoted value is literal. Keep scanning for
	// subsequent query parameters or assignments.
	if pos != start {
		return pos + 2
	}
	return len(text)
}

func querySeparatorLen(text string, pos int) int {
	if pos >= len(text) {
		return 0
	}
	if text[pos] == '&' {
		return 1
	}
	if strings.HasPrefix(text[pos:], `\u0026`) && !escapedAt(text, pos) {
		return len(`\u0026`)
	}
	return 0
}

const (
	quoteDouble uint8 = 1 << iota
	quoteSingle
	quoteBacktick
)

func quoteBit(c byte) uint8 {
	switch c {
	case '"':
		return quoteDouble
	case '\'':
		return quoteSingle
	case '`':
		return quoteBacktick
	default:
		return 0
	}
}

func isClosingBoundary(c byte, allowPunct bool) bool {
	if c >= 0x80 || strings.ContainsRune(" \t\r\n,;)}]`\"'", rune(c)) {
		return true
	}
	return allowPunct && strings.ContainsRune(".:!?", rune(c))
}

func isOuterQuoteEnd(text string, pos int, openQuotes uint8, allowPunct bool) bool {
	if openQuotes&quoteBit(text[pos]) == 0 {
		return false
	}
	// Backslashes do not escape backticks inside a backtick span.
	if text[pos] != '`' && escapedAt(text, pos) {
		return false
	}
	return pos+1 >= len(text) || isClosingBoundary(text[pos+1], allowPunct)
}

func isClosedSpanStop(text string, pos int, openQuotes uint8) bool {
	c := text[pos]
	if c >= 0x80 || strings.ContainsRune(" \t\r\n,;)}]`", rune(c)) {
		return true
	}
	if isOuterQuoteEnd(text, pos, openQuotes, true) {
		return true
	}
	if strings.ContainsRune(".:!?", rune(c)) {
		return pos+1 >= len(text) || isClosingBoundary(text[pos+1], false)
	}
	return false
}

func queryTerminator(text string, pos int, openQuotes uint8) bool {
	c := text[pos]
	if isOuterQuoteEnd(text, pos, openQuotes, true) {
		return true
	}
	if (c == '"' || c == '`') && !escapedAt(text, pos) {
		return true
	}
	if c == '\'' && !escapedAt(text, pos) {
		return pos+1 == len(text) || isClosingBoundary(text[pos+1], false) || text[pos+1] == '<' || text[pos+1] == '>'
	}
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '<' || c == '>' || c == '#'
}

func quotedValueEnd(text string, start int) (int, bool) {
	return closingQuoteEnd(text, start+1, text[start])
}

func closingQuoteEnd(text string, start int, quote byte) (int, bool) {
	for i := start; i < len(text); i++ {
		if text[i] == '\\' && quote != '`' {
			i++
		} else if text[i] == quote {
			return i + 1, true
		}
	}
	return len(text), false
}

// lineClosingQuoteEnd returns the offset after the matching closing quote on
// the same line, stopping before an enclosing outer quote boundary or line end.
func lineClosingQuoteEnd(text string, start int, quote byte, outerQuotes uint8) (end int, closed bool, hitOuter bool) {
	outer := outerQuotes &^ quoteBit(quote)
	for i := start; i < len(text) && text[i] != '\r' && text[i] != '\n'; i++ {
		if text[i] == '\\' && quote != '`' {
			if i+1 < len(text) && (text[i+1] == '\r' || text[i+1] == '\n') {
				break
			}
			i++
			continue
		}
		if text[i] == quote {
			return i + 1, true, false
		}
		if outer != 0 && isOuterQuoteEnd(text, i, outer, true) {
			return i, false, true
		}
	}
	return lineEnd(text, start), false, false
}

func lineEnd(text string, start int) int {
	if n := strings.IndexAny(text[start:], "\r\n"); n >= 0 {
		return start + n
	}
	return len(text)
}

// Scanners visit offsets in ascending order. Track quotes and backticks opened
// earlier on the current line in a single linear pass.
func lineQuoteTracker(text string) func(int) uint8 {
	if !strings.ContainsAny(text, "\"'`") {
		return func(int) uint8 { return 0 }
	}
	var stack [3]byte
	top := 0
	cursor := 0
	lineHead := 0
	return func(pos int) uint8 {
		for ; cursor < pos; cursor++ {
			c := text[cursor]
			if c == '\r' || c == '\n' {
				top = 0
				lineHead = cursor + 1
				continue
			}
			if c == '\\' && (top == 0 || stack[top-1] != '`') {
				if cursor+1 < len(text) && text[cursor+1] != '\r' && text[cursor+1] != '\n' {
					cursor++
				}
				continue
			}
			if c != '"' && c != '\'' && c != '`' {
				continue
			}
			closed := false
			for j := top - 1; j >= 0; j-- {
				if stack[j] == c {
					top = j
					closed = true
					break
				}
			}
			if closed {
				continue
			}
			switch c {
			case '`':
				stack[top] = c
				top++
			case '\'':
				// Ignore apostrophes attached to ASCII words (e.g. don't, users').
				if cursor == lineHead || !isASCIIAlnum(text[cursor-1]) {
					stack[top] = c
					top++
				}
			case '"':
				// Ignore prime/inch marks like 5" followed by whitespace.
				if !(cursor > lineHead && isASCIIDigit(text[cursor-1]) &&
					(cursor+1 == len(text) || text[cursor+1] == ' ' || text[cursor+1] == '\t' || text[cursor+1] == '\r' || text[cursor+1] == '\n')) {
					stack[top] = c
					top++
				}
			}
		}
		var mask uint8
		for i := 0; i < top; i++ {
			mask |= quoteBit(stack[i])
		}
		return mask
	}
}

// dollarBraceEnd scans a single-line ${...} or ${{ ... }} expansion starting at
// '$', stopping before an enclosing outer quote or line break so unclosed
// expansions fail closed without swallowing later lines or delimiters.
func dollarBraceEnd(text string, start int, openQuotes uint8) int {
	if start+2 < len(text) && text[start+2] == '{' {
		for i := start + 3; i < len(text) && text[i] != '\r' && text[i] != '\n'; {
			if isOuterQuoteEnd(text, i, openQuotes, true) {
				return i
			}
			if text[i] == '\\' {
				if i+1 < len(text) && text[i+1] != '\r' && text[i+1] != '\n' {
					i += 2
					continue
				}
				return lineEnd(text, i)
			}
			if text[i] == '}' && i+1 < len(text) && text[i+1] == '}' {
				return i + 2
			}
			if text[i] == '\'' || text[i] == '"' {
				next, closed, hitOuter := lineClosingQuoteEnd(text, i+1, text[i], openQuotes)
				if closed {
					i = next
					continue
				}
				if hitOuter {
					return next
				}
				return lineEnd(text, i)
			}
			i++
		}
		return lineEnd(text, start)
	}
	depth := 1
	for i := start + 2; i < len(text) && text[i] != '\r' && text[i] != '\n'; {
		if isOuterQuoteEnd(text, i, openQuotes, true) {
			return i
		}
		if text[i] == '\\' {
			if i+1 < len(text) && text[i+1] != '\r' && text[i+1] != '\n' {
				i += 2
				continue
			}
			return lineEnd(text, i)
		}
		switch text[i] {
		case '{':
			depth++
			i++
		case '}':
			depth--
			i++
			if depth == 0 {
				return i
			}
		case '"', '\'':
			// Ignore apostrophes inside words like "can't".
			if text[i] == '\'' && i > start+2 && isASCIIAlnum(text[i-1]) {
				i++
				continue
			}
			next, closed, hitOuter := lineClosingQuoteEnd(text, i+1, text[i], openQuotes)
			if closed {
				i = next
				continue
			}
			if hitOuter {
				return next
			}
			return lineEnd(text, i)
		default:
			i++
		}
	}
	return lineEnd(text, start)
}

// assignmentValueEnd handles adjacent environment references, placeholders,
// and quoted fragments as part of the same unquoted assignment value.
func assignmentValueEnd(text string, keyStart, start int, openQuotes uint8) int {
	pos := start
	var squareDepth, braceDepth int
	for pos < len(text) {
		if text[pos] == '$' {
			if ref := envRefPrefixPattern.FindStringIndex(text[pos:]); ref != nil {
				pos += ref[1]
				continue
			}
			if pos+1 < len(text) && text[pos+1] == '{' {
				pos = dollarBraceEnd(text, pos, openQuotes)
				continue
			}
		}
		if strings.HasPrefix(text[pos:], redacted) {
			pos += len(redacted)
			continue
		}
		switch text[pos] {
		case ' ', '\t', '\r', '\n', ',', ';', ')':
			return pos
		case '[':
			squareDepth++
			pos++
		case '{':
			braceDepth++
			pos++
		case ']', '}':
			if text[pos] == ']' && squareDepth > 0 {
				squareDepth--
				pos++
				continue
			}
			if text[pos] == '}' && braceDepth > 0 {
				braceDepth--
				pos++
				continue
			}
			if keyStart > 0 && (text[keyStart-1] == '[' && text[pos] == ']' || text[keyStart-1] == '{' && text[pos] == '}') {
				return pos
			}
			closing := pos
			for pos < len(text) && (text[pos] == ']' || text[pos] == '}') {
				pos++
			}
			if pos < len(text) && !isClosedSpanStop(text, pos, openQuotes) {
				continue
			}
			return closing
		case '`':
			if openQuotes&quoteBacktick != 0 {
				if isOuterQuoteEnd(text, pos, quoteBacktick, pos > start) {
					return pos
				}
			} else if escapedAt(text, pos) {
				pos++
				continue
			}
			if pos > start {
				return pos
			}
			end, _, hitOuter := lineClosingQuoteEnd(text, pos+1, '`', openQuotes)
			if hitOuter {
				return end
			}
			pos = end
		case '"', '\'':
			if escapedAt(text, pos) {
				pos++
				continue
			}
			if isOuterQuoteEnd(text, pos, openQuotes, pos > start) {
				return pos
			}
			if pos == start {
				if openQuotes == 0 {
					if end, ok := quotedValueEnd(text, pos); ok {
						pos = end
						continue
					}
					return len(text)
				}
				end, closed, _ := lineClosingQuoteEnd(text, pos+1, text[pos], openQuotes)
				if closed {
					pos = end
					continue
				}
				return end
			}
			end, closed, hitOuter := lineClosingQuoteEnd(text, pos+1, text[pos], openQuotes)
			if closed {
				pos = end
				continue
			}
			if hitOuter {
				return end
			}
			if pos+1 < len(text) && !isClosingBoundary(text[pos+1], true) {
				return lineEnd(text, pos)
			}
			return pos
		default:
			pos = advanceValue(text, start, pos)
		}
	}
	return pos
}

// jsonCompositeEnd consumes the entire value, including nested arrays and
// objects. A malformed or truncated value is conservatively scrubbed to EOF.
func jsonCompositeEnd(text string, start int) int {
	decoder := json.NewDecoder(strings.NewReader(text[start:]))
	if err := decoder.Decode(new(json.RawMessage)); err != nil {
		return len(text)
	}
	return start + int(decoder.InputOffset())
}

func isOuterBracketEnd(text string, pos int, openQuotes uint8) bool {
	c := text[pos]
	if c != ')' && c != ']' && c != '}' {
		return false
	}
	return pos+1 >= len(text) || isClosedSpanStop(text, pos+1, openQuotes)
}

func isAuthDelimiter(text string, pos int, openQuotes uint8) bool {
	return isOuterQuoteEnd(text, pos, openQuotes, true) ||
		isOuterBracketEnd(text, pos, openQuotes) ||
		(text[pos] == '`' && !escapedAt(text, pos))
}

// authorizationValueEnd keeps a scheme together with its credential,
// including quoted or comma-separated authentication parameters.
func authorizationValueEnd(text string, start, end int, openQuotes uint8) int {
	pos := start
	for pos < len(text) && text[pos] != ' ' && text[pos] != '\t' && text[pos] != '\r' && text[pos] != '\n' {
		if isAuthDelimiter(text, pos, openQuotes) {
			return end
		}
		pos++
	}
	if pos == len(text) || text[pos] == '\r' || text[pos] == '\n' {
		return end
	}
	for pos < len(text) && (text[pos] == ' ' || text[pos] == '\t') {
		pos++
	}
	if pos == len(text) || text[pos] == '\r' || text[pos] == '\n' || isAuthDelimiter(text, pos, openQuotes) {
		return end
	}
	for pos < len(text) && text[pos] != '\r' && text[pos] != '\n' {
		if isAuthDelimiter(text, pos, openQuotes) {
			return max(pos, end)
		}
		if text[pos] == '"' || text[pos] == '\'' {
			next, closed, hitOuter := lineClosingQuoteEnd(text, pos+1, text[pos], openQuotes)
			if closed {
				pos = next
				continue
			}
			if hitOuter {
				return max(next, end)
			}
			return lineEnd(text, pos)
		}
		if text[pos] == ' ' || text[pos] == '\t' {
			boundary := pos
			for pos < len(text) && (text[pos] == ' ' || text[pos] == '\t') {
				pos++
			}
			if pos == len(text) || text[pos] == '\r' || text[pos] == '\n' || isAuthDelimiter(text, pos, openQuotes) {
				return boundary
			}
			if text[boundary-1] == ',' || text[boundary-1] == ';' || text[pos] == ',' || text[pos] == '=' {
				continue
			}
			if text[boundary-1] == '=' {
				next := pos
				for next < len(text) && !strings.ContainsRune(" \t\r\n,", rune(text[next])) && !isAuthDelimiter(text, next, openQuotes) {
					next++
				}
				if text[pos] == '"' || text[pos] == '\'' || !strings.Contains(text[pos:next], "=") {
					continue
				}
			}
			return boundary
		}
		pos++
	}
	return max(pos, end)
}

func (r *Redactor) assignmentRange(text string, keyStart, keyEnd int, op string, start int, openQuotes uint8) (int, int) {
	// Code can continue after the operator on the next line. Keep ordinary
	// configuration assignments bounded to their own line.
	whitespace := " \t"
	if op != "=" && op != ":" {
		if r.outputKeyMatch && (op == "::" || op == "=>") {
			return 0, 0
		}
		whitespace = " \t\r\n"
	}
	origStart := start
	start = len(text) - len(strings.TrimLeft(text[start:], whitespace))
	if start > origStart && strings.ContainsAny(text[origStart:start], "\r\n") {
		openQuotes = 0
	}
	if r.outputKeyMatch && op == ":" {
		// A bare YAML value can look exactly like a type. Require an explicit
		// function declaration nearby, and still protect a parameter default.
		if m := parameterType.FindStringIndex(text[start:]); m != nil && parameterList.MatchString(text[max(0, keyStart-1024):keyStart]) {
			start += m[1]
			if text[start-1] != '=' {
				return 0, 0
			}
			start = len(text) - len(strings.TrimLeft(text[start:], " \t"))
			op = "="
		}
	}
	if start == len(text) || strings.ContainsRune("\r\n,;)}]", rune(text[start])) || isOuterQuoteEnd(text, start, openQuotes, false) {
		return 0, 0
	}
	// In a declaration or comparison, only a literal carries the credential.
	// Ordinary '=' and ':' still redact short, unquoted configuration values.
	if r.outputKeyMatch && op != "=" && op != ":" {
		switch text[start] {
		case '`':
			end, closed, _ := lineClosingQuoteEnd(text, start+1, '`', openQuotes)
			if closed && end == start+2 {
				return 0, 0
			}
			return start, end
		case '"', '\'':
			if openQuotes == 0 {
				end, closed := quotedValueEnd(text, start)
				if closed && end == start+2 {
					return 0, 0
				}
				return start, end
			}
			end, closed, _ := lineClosingQuoteEnd(text, start+1, text[start], openQuotes)
			if closed && end == start+2 {
				return 0, 0
			}
			return start, end
		}
		if !isASCIIDigit(text[start]) && !strings.HasPrefix(text[start:], `\"`) {
			return 0, 0
		}
	}
	end := assignmentValueEnd(text, keyStart, start, openQuotes)
	key := strings.ToLower(text[keyStart:keyEnd])
	// A token assignment can include the Bearer scheme even outside an
	// Authorization header. Never leave its second word exposed.
	withScheme := key == "authorization" || strings.HasSuffix(key, "-authorization") || strings.EqualFold(text[start:end], "bearer")
	if withScheme && text[start] != '"' && text[start] != '\'' && !strings.HasPrefix(text[start:], redacted) && envRefPrefixPattern.FindStringIndex(text[start:]) == nil {
		end = authorizationValueEnd(text, start, end, openQuotes)
	}
	return start, end
}

func (r *Redactor) scrubAssignments(text string) (string, bool) {
	matches := r.assignments.FindAllStringSubmatchIndex(text, maxRedactionMatches+1)
	if len(matches) > maxRedactionMatches {
		return redacted, true
	}
	if len(matches) == 0 {
		return text, false
	}
	stringLimit := jsonStringLimit(text)
	quotesAt := lineQuoteTracker(text)
	s := scrubber{text: text, keepLiterals: r.outputKeyMatch}
	for _, match := range matches {
		// A file's first key may follow a UTF-8 BOM, including after a diff marker.
		pos := len(strings.TrimSuffix(text[:match[0]], "\ufeff"))
		diff := pos > 0 && (text[pos-1] == '+' || text[pos-1] == '-') && (pos == 1 || text[pos-2] == '\n')
		if pos > 0 && !diff && !strings.ContainsRune(" \t\r\n\v\f,;({[=:`\"'", rune(text[pos-1])) &&
			!strings.HasSuffix(text[:pos], "&&") && !strings.HasSuffix(text[:pos], "||") {
			continue
		}
		keyStart, keyEnd := match[2], match[3]
		jsonField := keyStart >= 0
		if !jsonField {
			keyStart, keyEnd = match[4], match[5]
		}
		if keyStart < s.covered || !r.SensitiveKey(text[keyStart:keyEnd]) {
			continue
		}
		op := ":"
		if !jsonField {
			op = text[match[6]:match[7]]
		}
		var valueStart, valueEnd int
		var wholeQuote byte
		switch {
		case jsonField:
			valueStart = len(text) - len(strings.TrimLeft(text[match[1]:], " \t\r\n"))
			value := jsonValuePrefix.FindStringIndex(text[valueStart:])
			if value == nil {
				continue
			}
			valueEnd = valueStart + value[1]
		case keyStart > match[0] && op == "=":
			valueStart = len(text) - len(strings.TrimLeft(text[match[1]:], " \t"))
			limit := stringLimit(match[6])
			outer := quotesAt(match[0])
			var closed bool
			valueEnd, closed, _ = lineClosingQuoteEnd(text[:limit], valueStart, text[match[0]], outer)
			if closed {
				valueEnd--
				if valueEnd+1 < limit && !isClosedSpanStop(text[:limit], valueEnd+1, outer) {
					wholeQuote = text[valueEnd]
					valueEnd = assignmentValueEnd(text[:limit], keyStart, valueEnd+1, outer)
				}
			}
			if valueStart == valueEnd {
				continue
			}
		default:
			scoped := text[:stringLimit(match[6])]
			openQuotes := quotesAt(keyStart)
			valueStart, valueEnd = r.assignmentRange(scoped, keyStart, keyEnd, op, match[1], openQuotes)
			if valueStart == valueEnd {
				continue
			}
		}
		s.redact(redactTarget{
			start:        valueStart,
			end:          valueEnd,
			key:          text[keyStart:keyEnd],
			op:           op,
			keyStart:     keyStart,
			jsonValue:    jsonField,
			singleQuoted: !jsonField && keyStart > match[0] && text[match[0]] == '\'',
			closingQuote: wholeQuote,
		})
	}
	return s.result()
}
