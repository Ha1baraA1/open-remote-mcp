package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	maxCIMDClientIDBytes = 2048
	maxCIMDDocumentBytes = 5 << 10
	cimdDefaultCacheTTL  = 5 * time.Minute
	cimdMaxCacheTTL      = time.Hour
)

var (
	errCIMDInvalid     = errors.New("invalid CIMD client metadata")
	errCIMDIDMismatch  = errors.New("CIMD document does not match client_id")
	errCIMDUnavailable = errors.New("CIMD client metadata unavailable")
)

type cimdDocument struct {
	ID            string          `json:"client_id"`
	Name          string          `json:"client_name"`
	RedirectURIs  []string        `json:"redirect_uris"`
	GrantTypes    []string        `json:"grant_types"`
	ResponseTypes []string        `json:"response_types"`
	AuthMethod    *string         `json:"token_endpoint_auth_method"`
	AuthMethods   []string        `json:"token_endpoint_auth_methods_supported"`
	Secret        json.RawMessage `json:"client_secret"`
	SecretExpiry  json.RawMessage `json:"client_secret_expires_at"`
	JWKs          json.RawMessage `json:"jwks"`
	JWKsURI       *string         `json:"jwks_uri"`
}

func validCIMDClientID(id string) bool {
	if len(id) > maxCIMDClientIDBytes {
		return false
	}
	u, err := parseCIMDURI(id)
	if err != nil || u.Scheme != "https" || u.Path == "" || u.Path == "/" {
		return false
	}
	for component := range strings.SplitSeq(u.Path, "/") {
		if component == "." || component == ".." {
			return false
		}
	}
	return true
}

func parseCIMDURI(raw string) (*url.URL, error) {
	if strings.IndexFunc(raw, func(r rune) bool {
		return r <= ' ' || r >= '\x7f' || strings.ContainsRune("#\"<>\\^`{|}", r)
	}) >= 0 {
		return nil, errCIMDInvalid
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.User != nil {
		return nil, errCIMDInvalid
	}
	if (u.Scheme == "https" || u.Scheme == "http") && (u.Hostname() == "" || u.Opaque != "") {
		return nil, errCIMDInvalid
	}
	return u, nil
}

func fetchCIMDMetadata(ctx context.Context, httpClient *http.Client, id string) (store.Client, time.Time, error) {
	if !validCIMDClientID(id) {
		return store.Client{}, time.Time{}, errCIMDInvalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return store.Client{}, time.Time{}, errCIMDInvalid
	}
	req.Header.Set("Accept", "application/json")
	client := *httpClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		if oidc.IsUnsafeEndpoint(err) {
			return store.Client{}, time.Time{}, errCIMDInvalid
		}
		return store.Client{}, time.Time{}, errCIMDUnavailable
	}
	defer resp.Body.Close()
	receivedAt := time.Now()
	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
		return store.Client{}, time.Time{}, errCIMDUnavailable
	}
	if resp.StatusCode != http.StatusOK || !cimdJSONContentType(resp.Header) || resp.ContentLength > maxCIMDDocumentBytes {
		return store.Client{}, time.Time{}, errCIMDInvalid
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCIMDDocumentBytes+1))
	if err != nil {
		return store.Client{}, time.Time{}, errCIMDUnavailable
	}
	if len(body) > maxCIMDDocumentBytes {
		return store.Client{}, time.Time{}, errCIMDInvalid
	}
	metadata, err := parseCIMDMetadata(body, id)
	if err != nil {
		return store.Client{}, time.Time{}, err
	}
	return metadata, cimdCacheExpiry(resp.Header, receivedAt), nil
}

func cimdJSONContentType(header http.Header) bool {
	values := header.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	if err != nil {
		return false
	}
	return mediaType == "application/json" || strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json")
}

func parseCIMDMetadata(body []byte, id string) (store.Client, error) {
	var doc cimdDocument
	err := strictjson.DecodeBytes(body, &doc, strictjson.Options{
		AllowUnknownFields:     true,
		RequireExactFieldNames: true,
		RejectNullFields: []string{
			"client_id", "client_name", "redirect_uris", "grant_types", "response_types",
			"token_endpoint_auth_method", "token_endpoint_auth_methods_supported", "jwks", "jwks_uri",
		},
	})
	if err != nil || doc.ID == "" {
		return store.Client{}, errCIMDInvalid
	}
	if doc.ID != id {
		return store.Client{}, errCIMDIDMismatch
	}
	if strings.TrimSpace(doc.Name) == "" || !safeText(doc.Name, 256) || len(doc.RedirectURIs) == 0 || !doc.supportsPublicAuth() {
		return store.Client{}, errCIMDInvalid
	}
	for _, redirect := range doc.RedirectURIs {
		if _, err := parseCIMDURI(redirect); err != nil {
			return store.Client{}, errCIMDInvalid
		}
	}
	slices.Sort(doc.RedirectURIs)
	redirects := slices.Compact(doc.RedirectURIs)
	if doc.GrantTypes != nil && (!slices.Contains(doc.GrantTypes, "authorization_code") || slices.Contains(doc.GrantTypes, "")) ||
		doc.ResponseTypes != nil && (!slices.Contains(doc.ResponseTypes, "code") || slices.Contains(doc.ResponseTypes, "")) {
		return store.Client{}, errCIMDInvalid
	}
	grants := []string{"authorization_code"}
	if slices.Contains(doc.GrantTypes, "refresh_token") {
		grants = append(grants, "refresh_token")
	}
	return store.Client{ID: id, Name: doc.Name, RedirectURIs: redirects, GrantTypes: grants, AuthMethod: "none"}, nil
}

func (doc cimdDocument) supportsPublicAuth() bool {
	if doc.Secret != nil || doc.SecretExpiry != nil || !doc.validKeyMaterial() {
		return false
	}
	methods := doc.AuthMethods
	if doc.AuthMethod != nil {
		if methods == nil {
			methods = []string{*doc.AuthMethod}
		} else if !slices.Contains(methods, *doc.AuthMethod) {
			return false
		}
	}
	for _, method := range methods {
		if method == "" || strings.HasPrefix(method, "client_secret_") {
			return false
		}
	}
	return methods == nil || slices.Contains(methods, "none")
}

func (doc cimdDocument) validKeyMaterial() bool {
	if doc.JWKsURI != nil {
		u, err := parseCIMDURI(*doc.JWKsURI)
		return doc.JWKs == nil && err == nil && u.Scheme == "https"
	}
	if doc.JWKs == nil {
		return true
	}
	var jwks struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(doc.JWKs, &jwks) != nil || jwks.Keys == nil {
		return false
	}
	for _, jwk := range jwks.Keys {
		var keyType string
		if json.Unmarshal(jwk["kty"], &keyType) != nil || keyType == "" || keyType == "oct" {
			return false
		}
		for _, field := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
			if _, present := jwk[field]; present {
				return false
			}
		}
	}
	return true
}

func cimdCacheExpiry(header http.Header, receivedAt time.Time) time.Time {
	lifetime := uint64(cimdDefaultCacheTTL / time.Second)
	seenMaxAge := false
	for _, value := range header.Values("Cache-Control") {
		for directive := range cimdCacheDirectives(value) {
			name, arg, _ := strings.Cut(directive, "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache":
				return receivedAt
			case "max-age":
				if seenMaxAge {
					return receivedAt
				}
				arg = strings.TrimSpace(arg)
				if len(arg) >= 2 && arg[0] == '"' && arg[len(arg)-1] == '"' {
					arg = arg[1 : len(arg)-1]
				}
				seconds, err := strconv.ParseUint(arg, 10, 64)
				if err != nil {
					return receivedAt
				}
				lifetime, seenMaxAge = seconds, true
			}
		}
	}
	var age uint64
	if values := header.Values("Age"); len(values) != 0 {
		seconds, err := strconv.ParseUint(strings.TrimSpace(values[0]), 10, 64)
		if err != nil || len(values) != 1 {
			return receivedAt
		}
		age = seconds
	}
	if date, err := http.ParseTime(header.Get("Date")); err == nil && date.Before(receivedAt) {
		age = max(age, uint64(receivedAt.Sub(date)/time.Second))
	}
	if age >= lifetime {
		return receivedAt
	}
	return receivedAt.Add(time.Duration(min(lifetime-age, uint64(cimdMaxCacheTTL/time.Second))) * time.Second)
}

// Commas in quoted Cache-Control extension values are part of the directive.
func cimdCacheDirectives(value string) func(func(string) bool) {
	return func(yield func(string) bool) {
		quoted, escaped := false, false
		start := 0
		for i, c := range value {
			switch {
			case escaped:
				escaped = false
			case quoted && c == '\\':
				escaped = true
			case c == '"':
				quoted = !quoted
			case !quoted && c == ',':
				if !yield(value[start:i]) {
					return
				}
				start = i + 1
			}
		}
		yield(value[start:])
	}
}
