package oauth

import (
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const cimdMetadataTestID = "https://client.example:8443/oauth/metadata.json"

const cimdMetadataTestFields = `"client_id":"` + cimdMetadataTestID + `",` +
	`"client_name":"Example Client","redirect_uris":["https://callback.example/mcp"]`

func TestCIMDClientIdentifier(t *testing.T) {
	for _, tc := range []struct {
		id    string
		valid bool
	}{
		{cimdMetadataTestID, true},
		{"https://client.example/%6detadata.json?instance=1", true},
		{"https://client.example", false},
		{"https://client.example/", false},
		{"https:///metadata.json", false},
		{"http://client.example/metadata.json", false},
		{"https://user@client.example/metadata.json", false},
		{"https://client.example/metadata.json#", false},
		{"https://client.example/a/./metadata.json", false},
		{"https://client.example/a/%2e%2e/metadata.json", false},
		{"https://client.example/metadata config.json", false},
		{"https://client.example/" + strings.Repeat("a", maxCIMDClientIDBytes), false},
	} {
		if got := validCIMDClientID(tc.id); got != tc.valid {
			t.Errorf("validCIMDClientID(%q) = %t, want %t", tc.id, got, tc.valid)
		}
	}
}

func TestCIMDDocumentNegotiatesPublicClient(t *testing.T) {
	for _, tc := range []struct {
		name        string
		options     string
		wantRefresh bool
	}{
		{"RFC 7591 defaults", "", false},
		{"legacy public method", `,"token_endpoint_auth_method":"none"`, false},
		{"method and grant intersection", `,"token_endpoint_auth_methods_supported":["private_key_jwt","none"],` +
			`"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://client.example/keys.json",` +
			`"grant_types":["client_credentials","refresh_token","authorization_code"],"response_types":["token","code"],` +
			`"extension_field":{"foo":null}`, true},
		{"inline public keys", `,"token_endpoint_auth_methods_supported":["none","private_key_jwt"],` +
			`"jwks":{"keys":[{"kty":"OKP","crv":"Ed25519","x":"key"}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := parseCIMDMetadata([]byte("{"+cimdMetadataTestFields+tc.options+"}"), cimdMetadataTestID)
			wantGrants := []string{"authorization_code"}
			if tc.wantRefresh {
				wantGrants = append(wantGrants, "refresh_token")
			}
			if err != nil || client.ID != cimdMetadataTestID || client.Name != "Example Client" || client.AuthMethod != "none" ||
				!slices.Equal(client.RedirectURIs, []string{"https://callback.example/mcp"}) || !slices.Equal(client.GrantTypes, wantGrants) {
				t.Fatalf("metadata = %+v, err = %v", client, err)
			}
		})
	}
}

func TestCIMDDocumentRejectsInvalidMetadata(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want error
	}{
		{"exact ID match", strings.Replace(cimdMetadataTestFields, "client.example", "CLIENT.example", 1), errCIMDIDMismatch},
		{"missing ID", `"client_name":"Client","redirect_uris":["https://callback.example/mcp"]`, errCIMDInvalid},
		{"missing name", `"client_id":"` + cimdMetadataTestID + `","redirect_uris":["https://callback.example/mcp"]`, errCIMDInvalid},
		{"malformed callback", strings.Replace(cimdMetadataTestFields, "https://callback.example/mcp", "/callback", 1), errCIMDInvalid},
		{"duplicate ID", cimdMetadataTestFields + `,"CLIENT_ID":"` + cimdMetadataTestID + `"`, errCIMDInvalid},
		{"null auth methods", cimdMetadataTestFields + `,"token_endpoint_auth_methods_supported":null`, errCIMDInvalid},
		{"token auth conflict", cimdMetadataTestFields + `,"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none"]`, errCIMDInvalid},
		{"no supported token auth method", cimdMetadataTestFields + `,"token_endpoint_auth_methods_supported":["private_key_jwt"]`, errCIMDInvalid},
		{"symmetric token auth method", cimdMetadataTestFields + `,"token_endpoint_auth_methods_supported":["none","client_secret_jwt"]`, errCIMDInvalid},
		{"published secret", cimdMetadataTestFields + `,"client_secret":null`, errCIMDInvalid},
		{"published JWK private key", cimdMetadataTestFields + `,"jwks":{"keys":[{"kty":"OKP","d":"private"}]}`, errCIMDInvalid},
		{"grant types exclude code", cimdMetadataTestFields + `,"grant_types":["client_credentials"]`, errCIMDInvalid},
		{"response types exclude code", cimdMetadataTestFields + `,"response_types":["token"]`, errCIMDInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseCIMDMetadata([]byte("{"+tc.body+"}"), cimdMetadataTestID)
			if !errors.Is(err, tc.want) {
				t.Fatalf("metadata error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFetchCIMDMetadata(t *testing.T) {
	validBody := "{" + cimdMetadataTestFields + "}"
	for _, tc := range []struct {
		name        string
		status      int
		contentType string
		body        string
		transport   error
		want        error
	}{
		{"JSON type", 200, "application/json", validBody, nil, nil},
		{"JSON suffix", 200, "application/cimd+json; charset=utf-8", validBody, nil, nil},
		{"redirect", 302, "application/json", validBody, nil, errCIMDInvalid},
		{"gone", 404, "application/json", validBody, nil, errCIMDInvalid},
		{"rate limited", 429, "application/json", validBody, nil, errCIMDUnavailable},
		{"temporary outage", 503, "application/json", validBody, nil, errCIMDUnavailable},
		{"network error", 0, "", "", errors.New("network error"), errCIMDUnavailable},
		{"HTML body", 200, "text/html", validBody, nil, errCIMDInvalid},
		{"body at limit", 200, "application/json", validBody + strings.Repeat(" ", maxCIMDDocumentBytes-len(validBody)), nil, nil},
		{"oversized body", 200, "application/json", validBody + strings.Repeat(" ", maxCIMDDocumentBytes), nil, errCIMDInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			jar, err := cookiejar.New(nil)
			testutil.NoError(t, err)
			origin, err := url.Parse(cimdMetadataTestID)
			testutil.NoError(t, err)
			jar.SetCookies(origin, []*http.Cookie{{Name: "user", Value: "user-specific"}})
			httpClient := &http.Client{Jar: jar, Transport: cimdMetadataTrip(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodGet || req.URL.String() != cimdMetadataTestID || req.Header.Get("Accept") != "application/json" || req.Header.Get("Cookie") != "" {
					t.Fatalf("unexpected metadata request: %s %v %v", req.Method, req.URL, req.Header)
				}
				if tc.transport != nil {
					return nil, tc.transport
				}
				return &http.Response{
					StatusCode: tc.status, Header: http.Header{
						"Content-Type":  {tc.contentType},
						"Location":      {"https://elsewhere.example/metadata.json"},
						"Cache-Control": {"max-age=10"},
					},
					Body: io.NopCloser(strings.NewReader(tc.body)), ContentLength: -1,
				}, nil
			})}
			start := time.Now()
			client, expiresAt, err := fetchCIMDMetadata(t.Context(), httpClient, cimdMetadataTestID)
			if calls != 1 || !errors.Is(err, tc.want) {
				t.Fatalf("metadata calls = %d, error = %v, want one call and %v", calls, err, tc.want)
			}
			if err == nil && (client.ID != cimdMetadataTestID || expiresAt.Before(start.Add(10*time.Second)) || expiresAt.After(time.Now().Add(10*time.Second))) {
				t.Fatalf("metadata ID = %q, expiry = %v", client.ID, expiresAt)
			}
		})
	}
}

type cimdMetadataTrip func(*http.Request) (*http.Response, error)

func (trip cimdMetadataTrip) RoundTrip(req *http.Request) (*http.Response, error) { return trip(req) }

func TestCIMDCacheExpiry(t *testing.T) {
	now := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		header http.Header
		ttl    time.Duration
	}{
		{"default", nil, cimdDefaultCacheTTL},
		{"bounded lifetime", http.Header{"Cache-Control": {"max-age=100000"}}, cimdMaxCacheTTL},
		{"no store", http.Header{"Cache-Control": {"public, max-age=3600", "no-store"}}, 0},
		{"no cache", http.Header{"Cache-Control": {`no-cache="Date, ETag"`}}, 0},
		{"quoted extension", http.Header{"Cache-Control": {`ext="ignored, no-store", max-age="30"`}}, 30 * time.Second},
		{"ambiguous lifetime", http.Header{"Cache-Control": {"max-age=60", "max-age=30"}}, 0},
		{"remaining freshness", http.Header{"Cache-Control": {"max-age=60"}, "Age": {"45"}}, 15 * time.Second},
		{"exhausted freshness", http.Header{"Cache-Control": {"max-age=60"}, "Age": {"70"}}, 0},
		{"origin age", http.Header{
			"Cache-Control": {"max-age=60"}, "Age": {"10"}, "Date": {now.Add(-20 * time.Second).Format(http.TimeFormat)},
		}, 40 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cimdCacheExpiry(tc.header, now).Sub(now); got != tc.ttl {
				t.Fatalf("cache lifetime = %v, want %v", got, tc.ttl)
			}
		})
	}
}
