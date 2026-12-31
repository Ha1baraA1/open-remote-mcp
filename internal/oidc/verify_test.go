package oidc

import (
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

func TestCallbacksRejectMalformedExchangeParameters(t *testing.T) {
	var service Service
	const code, nonce, redirect = "code", "nonce", "https://client.example/callback"
	verifier := strings.Repeat("v", 43)
	tests := []struct {
		name                            string
		code, nonce, verifier, redirect string
		version                         int64
	}{
		{"zero version", code, nonce, verifier, redirect, 0},
		{"empty code", "", nonce, verifier, redirect, 1},
		{"empty nonce", code, "", verifier, redirect, 1},
		{"short verifier", code, nonce, "short", redirect, 1},
		{"relative redirect", code, nonce, verifier, "/callback", 1},
		{"oversized code", strings.Repeat("c", 8193), nonce, verifier, redirect, 1},
		{"oversized nonce", code, strings.Repeat("n", 1025), verifier, redirect, 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			if _, err := service.CompleteOAuth(ctx, "test", test.code, test.nonce, test.verifier, test.redirect, test.version); err != store.ErrInvalid {
				t.Errorf("OAuth callback error = %v, want %v", err, store.ErrInvalid)
			}
			resolve := store.OIDCResolve{Purpose: "login"}
			if _, err := service.CompleteConsole(ctx, "test", test.code, test.nonce, test.verifier, test.redirect, test.version, resolve); err != store.ErrInvalid {
				t.Errorf("Console callback error = %v, want %v", err, store.ErrInvalid)
			}
		})
	}
}

func TestCallbackValidatesIDTokenClaims(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	authTime := strconv.FormatInt(now.Unix(), 10)
	multiAudience := []string{"client", "other"}
	tests := map[string]struct {
		claims map[string]any
		omit   string
		reauth bool
		want   error
	}{
		"single audience without azp":          {},
		"single audience with matching azp":    {claims: map[string]any{"azp": "client"}},
		"one audience in an array":             {claims: map[string]any{"aud": []string{"client"}}},
		"empty azp":                            {claims: map[string]any{"azp": ""}, want: ErrUnavailable},
		"numeric azp":                          {claims: map[string]any{"azp": 123}, want: ErrUnavailable},
		"null azp":                             {claims: map[string]any{"azp": nil}, want: ErrUnavailable},
		"different azp":                        {claims: map[string]any{"azp": "other"}, want: ErrUnavailable},
		"multiple audiences with matching azp": {claims: map[string]any{"aud": multiAudience, "azp": "client"}, want: ErrUnavailable},
		"multiple audiences without azp":       {claims: map[string]any{"aud": multiAudience}, want: ErrUnavailable},
		"missing iat":                          {omit: "iat", want: ErrUnavailable},
		"string iat":                           {claims: map[string]any{"iat": authTime}, want: ErrUnavailable},
		"zero iat":                             {claims: map[string]any{"iat": 0}, want: ErrUnavailable},
		"fractional iat":                       {claims: map[string]any{"iat": json.Number(authTime + ".5")}},
		"iat within clock skew":                {claims: map[string]any{"iat": now.Add(4 * time.Minute).Unix()}},
		"iat exceeds clock skew":               {claims: map[string]any{"iat": now.Add(6 * time.Minute).Unix()}, want: ErrUnavailable},
		"iat exceeds Unix integer range":       {claims: map[string]any{"iat": json.Number("1e30")}, want: ErrUnavailable},
		"integer auth_time":                    {claims: map[string]any{"auth_time": now.Unix()}, reauth: true},
		"string auth_time":                     {claims: map[string]any{"auth_time": authTime}, reauth: true, want: store.ErrInvalid},
		"fractional auth_time":                 {claims: map[string]any{"auth_time": json.Number(authTime + ".5")}, reauth: true, want: store.ErrInvalid},
	}
	m := newMockIDP(t)
	m.tokenClaims = func(claims map[string]any) {
		// The mock derives the subject from the authorization code. Use the
		// code to choose claims while returning the linked identity each time.
		test := tests[claims["sub"].(string)]
		claims["sub"] = "linked"
		claims["exp"] = now.Add(10 * time.Minute).Unix()
		maps.Copy(claims, test.claims)
		delete(claims, test.omit)
	}
	s, _, p, user := providerFixture(t, m)
	verifier := strings.Repeat("v", 43)
	reauth := store.OIDCResolve{
		Purpose: "reauth", UserID: user.ID, ProxyUsername: user.ProxyUsername,
		SessionEpoch: user.SessionEpoch, AuthStartedAt: now,
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var err error
			if test.reauth {
				_, err = s.CompleteConsole(t.Context(), p.ID, name, "test-nonce", verifier, "http://localhost:8081/auth/oidc/test/callback", p.ConfigVersion, reauth)
			} else {
				_, err = s.CompleteOAuth(t.Context(), p.ID, name, "test-nonce", verifier, "http://localhost:8080/oidc/test/callback", p.ConfigVersion)
			}
			if err != test.want {
				t.Fatalf("callback error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestCallbackReturnsStoreNotFoundAfterExchange(t *testing.T) {
	for _, purpose := range []string{"oauth", "login"} {
		t.Run(purpose, func(t *testing.T) {
			m := newMockIDP(t)
			s, db, p, user := providerFixture(t, m)
			ctx := t.Context()
			actor := store.Actor{
				UserID: user.ID, ProxyUsername: user.ProxyUsername,
				SessionEpoch: user.SessionEpoch, ProxyReauthConfirmed: true,
			}
			if err := db.UnlinkOIDCIdentity(ctx, p.Issuer, "linked", actor); err != nil {
				t.Fatal(err)
			}
			m.beforeToken = func() {
				if err := db.DeleteOIDCProvider(ctx, p.ID, func(current store.OIDCProvider) bool { return current.ConfigVersion == p.ConfigVersion }, nil); err != nil {
					t.Errorf("delete provider during exchange: %v", err)
				}
			}
			verifier := strings.Repeat("v", 43)
			var err error
			if purpose == "oauth" {
				_, err = s.CompleteOAuth(ctx, p.ID, "linked", "test-nonce", verifier, "http://localhost:8080/oidc/test/callback", p.ConfigVersion)
			} else {
				_, err = s.CompleteConsole(ctx, p.ID, "linked", "test-nonce", verifier, "http://localhost:8081/auth/oidc/test/callback", p.ConfigVersion, store.OIDCResolve{Purpose: purpose})
			}
			if err != store.ErrNotFound {
				t.Fatalf("callback error = %v, want %v", err, store.ErrNotFound)
			}
		})
	}
}
