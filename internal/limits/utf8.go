package limits

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// TrailingIncompleteUTF8 counts trailing bytes that could still form a rune
// once more data arrives.
func TrailingIncompleteUTF8(data []byte) int {
	for size := 1; size <= min(utf8.UTFMax-1, len(data)); size++ {
		tail := data[len(data)-size:]
		if utf8.RuneStart(tail[0]) {
			if !utf8.FullRune(tail) {
				return size
			}
			return 0
		}
	}
	return 0
}

// TruncateUTF8 limits a valid UTF-8 string without splitting a rune.
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// TruncateValidUTF8 replaces invalid UTF-8 before truncating to maxBytes.
func TruncateValidUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	return TruncateUTF8(strings.ToValidUTF8(s, "\uFFFD"), maxBytes)
}

// ValidTextBytes reports whether b is valid UTF-8 without control characters
// other than tab, carriage return, and line feed.
func ValidTextBytes(b []byte) bool {
	for len(b) != 0 {
		c := b[0]
		if c < utf8.RuneSelf {
			if (c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c == 0x7f {
				return false
			}
			b = b[1:]
			continue
		}
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 || unicode.IsControl(r) {
			return false
		}
		b = b[size:]
	}
	return true
}

// ValidText is the string equivalent of ValidTextBytes.
func ValidText(s string) bool {
	return ValidTextBytes([]byte(s))
}

// SanitizeLossyTextBytes replaces invalid UTF-8 bytes and control characters
// other than tab, carriage return, and line feed with U+FFFD. Callers must
// reject NUL bytes before calling this helper. It returns the sanitized text
// and the byte offset of the first replacement in the returned string, or -1
// when b is already valid text.
func SanitizeLossyTextBytes(b []byte) (string, int) {
	if ValidTextBytes(b) {
		return string(b), -1
	}
	var out strings.Builder
	out.Grow(len(b))
	first := -1
	for len(b) != 0 {
		c := b[0]
		if c < utf8.RuneSelf {
			if (c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c == 0x7f {
				if first < 0 {
					first = out.Len()
				}
				out.WriteString("\uFFFD")
			} else {
				out.WriteByte(c)
			}
			b = b[1:]
			continue
		}
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 || unicode.IsControl(r) {
			if first < 0 {
				first = out.Len()
			}
			out.WriteString("\uFFFD")
		} else {
			out.Write(b[:size])
		}
		b = b[size:]
	}
	return out.String(), first
}
