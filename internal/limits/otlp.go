package limits

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValidateOTLPEndpoint validates a configured HTTP(S) endpoint. Callers handle
// an empty value when telemetry is disabled.
func ValidateOTLPEndpoint(endpoint string) error {
	const invalidURL = "telemetry.otlp_endpoint must be an absolute HTTP(S) URL without credentials, query or fragment"
	if !utf8.ValidString(endpoint) || strings.ContainsFunc(endpoint, func(r rune) bool {
		return r == '#' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return errors.New(invalidURL)
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New(invalidURL)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return errors.New("telemetry.otlp_endpoint has an invalid port")
		}
	}
	return nil
}

// ValidateTelemetryServiceName validates a nonempty telemetry service name.
func ValidateTelemetryServiceName(name string) error {
	if len(name) == 0 || len(name) > 128 {
		return errors.New("telemetry.service_name must be between 1 and 128 bytes")
	}
	for i := range len(name) {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return errors.New("telemetry.service_name may contain only ASCII letters, digits, hyphens, underscores and dots")
		}
	}
	return nil
}
