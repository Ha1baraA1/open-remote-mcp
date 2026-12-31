package i18n

import (
	"net/http"
	"strconv"
	"strings"
)

// Locale identifies a supported UI or server-rendered language.
type Locale string

const (
	ZhCN Locale = "zh-CN"
	En   Locale = "en"

	Default = ZhCN
)

var supported = []Locale{ZhCN, En}

var catalogs = map[Locale]map[string]string{
	ZhCN: messagesZhCN,
	En:   messagesEn,
}

// Parse resolves a BCP-47 language tag (exact or primary subtag) to a supported Locale.
func Parse(tag string) (Locale, bool) {
	normalized := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(tag, "_", "-")))
	if normalized == "" || normalized == "*" {
		return "", false
	}
	for _, loc := range supported {
		if strings.EqualFold(string(loc), normalized) {
			return loc, true
		}
	}
	primary, _, _ := strings.Cut(normalized, "-")
	for _, loc := range supported {
		locPrimary, _, _ := strings.Cut(strings.ToLower(string(loc)), "-")
		if primary == locPrimary {
			return loc, true
		}
	}
	return "", false
}

const maxAcceptLanguageEntries = 128

// Negotiate selects the highest-priority supported locale among the first 128
// comma-separated entries in an HTTP Accept-Language header.
func Negotiate(header string, fallback Locale) Locale {
	best, bestQ := fallback, 0.0
	for i := 0; i < maxAcceptLanguageEntries && header != ""; i++ {
		raw, rest, _ := strings.Cut(header, ",")
		header = rest
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		tag := part
		q := 1.0
		if idx := strings.IndexByte(part, ';'); idx >= 0 {
			tag = strings.TrimSpace(part[:idx])
			params := part[idx+1:]
			for params != "" {
				p, rest, _ := strings.Cut(params, ";")
				params = rest
				k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
					if err != nil || !(parsed > 0 && parsed <= 1) {
						q = 0
					} else {
						q = parsed
					}
					break
				}
			}
		}
		if q <= bestQ || tag == "" {
			continue
		}
		if loc, ok := Parse(tag); ok {
			best, bestQ = loc, q
		}
	}
	return best
}

// FromRequest resolves the preferred locale from an HTTP request using Default as fallback.
func FromRequest(r *http.Request) Locale {
	return FromRequestOr(r, Default)
}

// FromRequestOr resolves the preferred locale from an HTTP request using fallback when unmatched.
func FromRequestOr(r *http.Request, fallback Locale) Locale {
	if r == nil {
		return fallback
	}
	return Negotiate(r.Header.Get("Accept-Language"), fallback)
}

// T looks up a localized message by key for the given locale, falling back to Default and then the key.
func T(locale Locale, key string) string {
	if catalog, ok := catalogs[locale]; ok {
		if msg, exists := catalog[key]; exists {
			return msg
		}
	}
	if msg, exists := catalogs[Default][key]; exists {
		return msg
	}
	return key
}
