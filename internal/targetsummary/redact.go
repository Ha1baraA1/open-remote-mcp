package targetsummary

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

var cliFlagPattern = regexp.MustCompile(`(?:^|[\s;(&|])(--?[A-Za-z][A-Za-z0-9_.-]*)(=?)`)

func scrubCLIFlags(s string, reviewRedactor *config.Redactor) string {
	if !strings.Contains(s, "-") {
		return s
	}
	matches := cliFlagPattern.FindAllStringSubmatchIndex(s, 256)
	if len(matches) == 0 {
		return s
	}
	var out strings.Builder
	cursor := 0
	changed := false
	for _, m := range matches {
		flagStart, flagEnd := m[2], m[3]
		if flagStart < cursor {
			continue
		}
		flag := s[flagStart:flagEnd]
		key := strings.TrimLeft(flag, "-")
		if !reviewRedactor.SensitiveKey(key) {
			continue
		}
		hasEq := m[4] < m[5]
		valStart := m[5]
		if !hasEq {
			if !strings.HasPrefix(flag, "--") || valStart >= len(s) || (s[valStart] != ' ' && s[valStart] != '\t') {
				continue
			}
			for valStart < len(s) && (s[valStart] == ' ' || s[valStart] == '\t') {
				valStart++
			}
		}
		if valStart >= len(s) {
			continue
		}
		if !hasEq && (s[valStart] == '-' || strings.ContainsRune(";|&)><\r\n", rune(s[valStart]))) {
			continue
		}
		valEnd, quote := scanCLIFlagValue(s, valStart)
		if valEnd <= valStart {
			continue
		}
		inner := s[valStart:valEnd]
		if quote != 0 && len(inner) >= 2 && inner[0] == quote && inner[len(inner)-1] == quote {
			inner = inner[1 : len(inner)-1]
		}
		if inner == "" || inner == "[redacted]" || config.PureEnvRef(inner) {
			continue
		}
		if !changed {
			out.Grow(len(s))
			changed = true
		}
		out.WriteString(s[cursor:valStart])
		if quote != 0 {
			out.WriteByte(quote)
			out.WriteString("[redacted]")
			out.WriteByte(quote)
		} else {
			out.WriteString("[redacted]")
		}
		cursor = valEnd
	}
	if !changed {
		return s
	}
	out.WriteString(s[cursor:])
	return out.String()
}

func scanCLIFlagValue(s string, start int) (int, byte) {
	if s[start] == '\'' || s[start] == '"' {
		q := s[start]
		for i := start + 1; i < len(s); i++ {
			if s[i] == '\r' || s[i] == '\n' {
				return i, 0
			}
			if q == '"' && s[i] == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == q {
				return i + 1, q
			}
		}
		return len(s), 0
	}
	i := start
	for i < len(s) && !strings.ContainsRune(" \t\r\n;|&)><", rune(s[i])) {
		i++
	}
	return i, 0
}

func scrubRaw(s string, reviewRedactor *config.Redactor, outputRedactor *config.OutputRedactor) string {
	if s == "" {
		return ""
	}
	bounded := limits.TruncateValidUTF8(s, limits.TerminalInputBytes)
	bounded = stripNonLineControls(bounded)
	bounded = scrubCLIFlags(bounded, reviewRedactor)
	bounded = reviewRedactor.Scrub(bounded)
	if outputRedactor != nil {
		bounded = outputRedactor.Scrub(bounded)
	}
	return bounded
}

func scrubSingleLine(s string, reviewRedactor *config.Redactor, outputRedactor *config.OutputRedactor) string {
	return collapseSingleLine(scrubRaw(s, reviewRedactor, outputRedactor))
}

func scrubPreservingLines(s string, reviewRedactor *config.Redactor, outputRedactor *config.OutputRedactor) string {
	return normalizeMultilineText(scrubRaw(s, reviewRedactor, outputRedactor))
}

func finalizeSummary(summary string, reviewRedactor *config.Redactor, outputRedactor *config.OutputRedactor) string {
	if summary == "" {
		return ""
	}
	summary = scrubCLIFlags(summary, reviewRedactor)
	summary = reviewRedactor.Scrub(summary)
	if outputRedactor != nil {
		summary = outputRedactor.Scrub(summary)
	}
	return Clamp(summary)
}

func stripNonLineControls(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			out.WriteRune(r)
		case r == 0 || unicode.IsControl(r):
			out.WriteByte(' ')
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

func normalizeMultilineText(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = stripNonLineControls(s)
	return strings.TrimFunc(s, unicode.IsSpace)
}

func collapseSingleLine(s string) string {
	if s == "" {
		return ""
	}
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == 0
	})
	return strings.Join(fields, " ")
}
