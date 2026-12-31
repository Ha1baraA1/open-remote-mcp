package oidc

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OAuthResult contains the verified identity used by the OAuth store to fence
// the final flow authentication against unlink, disable, or config changes.
type OAuthResult struct {
	Issuer, Subject, UserID, Email string
	UserEpoch                      int64
}

type idTokenClaims map[string]any

func (claims *idTokenClaims) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode((*map[string]any)(claims))
}

func (s *Service) CompleteOAuth(ctx context.Context, providerID, code, nonce, verifier, redirectURI string, configVersion int64) (OAuthResult, error) {
	resolve := store.OIDCResolve{Purpose: "oauth", ProviderID: providerID, ProviderVersion: configVersion}
	result, err := s.complete(ctx, code, nonce, verifier, redirectURI, &resolve)
	if err != nil {
		return OAuthResult{}, err
	}
	return OAuthResult{Issuer: resolve.Issuer, Subject: resolve.Subject, UserID: result.UserID, Email: resolve.Email, UserEpoch: result.TokenEpoch}, nil
}

func (s *Service) CompleteConsole(ctx context.Context, providerID, code, nonce, verifier, redirectURI string, configVersion int64, resolve store.OIDCResolve) (store.OIDCResult, error) {
	if !consolePurpose(resolve.Purpose) || resolve.Purpose == "reauth" && resolve.AuthStartedAt.IsZero() {
		return store.OIDCResult{}, store.ErrInvalid
	}
	resolve.ProviderID, resolve.ProviderVersion = providerID, configVersion
	return s.complete(ctx, code, nonce, verifier, redirectURI, &resolve)
}

func (s *Service) complete(ctx context.Context, code, nonce, verifier, redirect string, resolve *store.OIDCResolve) (store.OIDCResult, error) {
	if err := s.exchange(ctx, code, nonce, verifier, redirect, resolve); err != nil {
		return store.OIDCResult{}, err
	}
	result, err := s.db.ResolveOIDC(ctx, *resolve)
	return result, safeStoreError(err)
}

// exchange populates identity fields only from verified upstream claims.
func (s *Service) exchange(ctx context.Context, code, nonce, verifier, redirect string, resolve *store.OIDCResolve) error {
	if resolve.ProviderVersion <= 0 || code == "" || !safeText(code, 8192) || !validFlowParams(nonce, verifier, redirect) {
		return store.ErrInvalid
	}
	p, provider, cfg, err := s.provider(ctx, resolve.ProviderID, resolve.ProviderVersion, resolve.Purpose, resolve.AllowOAuthBind, redirect)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ctx = coreoidc.ClientContext(ctx, s.guard.client)
	token, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return ErrUnavailable
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" || len(raw) > maxProviderResponse {
		return ErrUnavailable
	}
	idToken, err := provider.Verifier(&coreoidc.Config{ClientID: p.ClientID}).Verify(ctx, raw)
	if err != nil || idToken.Issuer != p.Issuer || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonce)) != 1 ||
		idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil ||
		idToken.Subject == "" || !safeText(idToken.Subject, 1024) {
		return ErrUnavailable
	}
	// The verifier checks that our client ID is present. Every other audience
	// is untrusted, since the provider configuration supplies no additional IDs.
	if len(idToken.Audience) != 1 {
		return ErrUnavailable
	}
	var claims idTokenClaims
	if idToken.Claims(&claims) != nil {
		return ErrUnavailable
	}
	now := time.Now()
	iat, _ := claims["iat"].(json.Number)
	issuedAt, err := iat.Float64()
	latestIssuedAt := float64(now.Add(5*time.Minute).UnixMicro()) / 1_000_000
	if err != nil || issuedAt == 0 || issuedAt > latestIssuedAt {
		return ErrUnavailable
	}
	if rawAZP, present := claims["azp"]; present {
		azp, ok := rawAZP.(string)
		if !ok || azp != p.ClientID {
			return ErrUnavailable
		}
	}
	// SSO login can succeed without proof of recent authentication. Never
	// extend the privileged window by the allowed provider clock skew.
	var authenticatedAt time.Time
	authTime, _ := claims["auth_time"].(json.Number)
	if seconds, err := authTime.Int64(); err == nil && seconds > 0 && seconds <= now.Add(time.Minute).Unix() {
		authenticatedAt = time.Unix(min(seconds, now.Unix()), 0).UTC()
	}
	if resolve.Purpose == "reauth" && (authenticatedAt.IsZero() || authenticatedAt.Before(resolve.AuthStartedAt.Add(-time.Minute))) {
		return store.ErrInvalid
	}
	email := stringClaim(claims, "email")
	if !safeText(email, 1024) {
		return ErrUnavailable
	}
	username := stringClaim(claims, p.UsernameClaim)
	groupValue := claim(claims, p.GroupsClaim)
	groups := claimStrings(groupValue)
	verifiedEmail := ""
	if boolClaim(claims, "email_verified") {
		verifiedEmail = email
	}
	needEmail := len(p.AllowedEmails) != 0 && verifiedEmail == ""
	needGroups := len(p.AllowedGroups) != 0 && groupValue == nil
	// Admission requires both configured filters to match. Missing claims may
	// be filled from UserInfo, but a present mismatch cannot be overridden.
	if !needEmail && !p.AllowsVerifiedEmail(verifiedEmail) ||
		!needGroups && !allowedGroups(p.AllowedGroups, groups) {
		return store.ErrInvalid
	}
	if (needEmail || needGroups) && provider.UserInfoEndpoint() != "" {
		info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil || info.Subject != idToken.Subject || !safeText(info.Email, 1024) {
			return ErrUnavailable
		}
		more := map[string]any{}
		if info.Claims(&more) != nil {
			return ErrUnavailable
		}
		if groupValue == nil {
			groups = claimStrings(claim(more, p.GroupsClaim))
		}
		if verifiedEmail == "" && info.EmailVerified {
			verifiedEmail = info.Email
		}
		if username == "" {
			username = stringClaim(more, p.UsernameClaim)
		}
	}
	if !allowedIdentity(p, verifiedEmail, groups) {
		// Provider admission filters (allowed_emails / allowed_groups) reject
		// the verified identity rather than indicating an upstream IdP outage.
		// Return store.ErrInvalid so Console callbacks map to 403 with the same
		// opaque identity-rejection response as unbound or disabled accounts.
		return store.ErrInvalid
	}
	resolve.Issuer, resolve.Subject, resolve.Email = p.Issuer, idToken.Subject, verifiedEmail
	resolve.DisplayName = displayName(username, verifiedEmail, idToken.Subject)
	if resolve.Purpose != "oauth" {
		resolve.AuthenticatedAt = authenticatedAt
	}
	return nil
}

func allowedIdentity(p store.OIDCProvider, verifiedEmail string, groups []string) bool {
	return p.AllowsVerifiedEmail(verifiedEmail) && allowedGroups(p.AllowedGroups, groups)
}

func allowedGroups(allowedGroups, groups []string) bool {
	if len(allowedGroups) == 0 {
		return true
	}
	return slices.ContainsFunc(groups, func(group string) bool { return slices.Contains(allowedGroups, group) })
}

func claim(claims map[string]any, path string) any {
	var current any = claims
	for part := range strings.SplitSeq(path, ".") {
		m, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = m[part]
	}
	return current
}

func stringClaim(claims map[string]any, path string) string {
	v, _ := claim(claims, path).(string)
	return v
}

func boolClaim(claims map[string]any, path string) bool {
	v, _ := claim(claims, path).(bool)
	return v
}

func claimStrings(value any) []string {
	switch v := value.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func displayName(username, email, subject string) string {
	for _, candidate := range []string{username, email, subject} {
		if candidate != "" && strings.TrimSpace(candidate) == candidate && safeText(candidate, 256) {
			return candidate
		}
	}
	return limits.TruncateUTF8(subject, 256)
}
