// Package oidc manages dynamically configured upstream identity providers.
package oidc

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

var (
	ErrUnavailable    = errors.New("oidc: provider unavailable")
	ErrRateLimited    = errors.New("oidc: rate limited")
	providerIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	pkcePattern       = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	envPattern        = regexp.MustCompile(`^REMOTE_MCP_OIDC_SECRET_[A-Z0-9_]+$`)
)

const (
	providerCacheTTL     = 5 * time.Minute
	providerCacheSize    = 128
	secretDomain         = "oidc-provider"
	secretIdentityPrefix = "oidc_providers:"
	secretField          = "client_secret"
)

// RateLimitError reports when another connection test can be attempted.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string { return ErrRateLimited.Error() }

func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

func (e *RateLimitError) RetryAfterSeconds() int {
	seconds := e.RetryAfter / time.Second
	if e.RetryAfter%time.Second > 0 {
		seconds++
	}
	return max(1, int(seconds))
}

// Service owns no startup network dependency. Providers are discovered lazily
// and isolated by their database configuration version.
type Service struct {
	db          *store.Store
	ring        *secretbox.Keyring
	guard       *guardedClient
	testLimiter *authlimit.Limiter

	mu      sync.Mutex
	cache   map[string]cachedProvider
	loading map[string]*providerLoads
}

type cachedProvider struct {
	provider *coreoidc.Provider
	version  int64
	expires  time.Time
}

type providerLoads struct {
	readers  int
	inFlight map[int64]*discovery
}

type discovery struct {
	done     chan struct{}
	provider *coreoidc.Provider
}

// ProtectedEndpoints distinguishes local listeners from externally routed origins.
type ProtectedEndpoints struct {
	Listeners []string
	Origins   []string
}

func NewService(db *store.Store, ring *secretbox.Keyring, allowPrivate bool, protected ProtectedEndpoints) *Service {
	return NewServiceWithLimiter(db, ring, allowPrivate, protected, NewTestLimiter(nil))
}

// NewTestLimiter creates the independent provider-test budget.
func NewTestLimiter(onReject func(dimension string)) *authlimit.Limiter {
	limiter := authlimit.New(
		authlimit.Dimension{Limit: 30, Window: time.Minute},
		authlimit.Dimension{Name: "provider", Limit: 5, Window: time.Minute, MaxBuckets: 512},
	)
	limiter.SetOnReject(onReject)
	return limiter
}

// NewServiceWithLimiter uses a provider-test budget supplied by the Hub.
func NewServiceWithLimiter(db *store.Store, ring *secretbox.Keyring, allowPrivate bool, protected ProtectedEndpoints, testLimiter *authlimit.Limiter) *Service {
	return &Service{
		db:          db,
		ring:        ring,
		guard:       newGuardedClient(allowPrivate, protected.Listeners, protected.Origins),
		testLimiter: testLimiter,
		cache:       make(map[string]cachedProvider),
		loading:     make(map[string]*providerLoads),
	}
}

func (s *Service) CanEncryptSecrets() bool { return s != nil && s.ring.PrimaryKID() != "" }

// SetProtectedListeners updates the self-call guard with bound listener addresses.
func (s *Service) SetProtectedListeners(listeners []string) {
	s.guard.setProtectedListeners(listeners)
}

// ListProviders returns all configurations. Callers exposing them must select
// only the fields appropriate for their audience.
func (s *Service) ListProviders(ctx context.Context) ([]store.OIDCProvider, error) {
	if s == nil || s.db == nil {
		return nil, ErrUnavailable
	}
	providers, err := s.db.ListOIDCProviders(ctx)
	return providers, safeStoreError(err)
}

func (s *Service) GetProvider(ctx context.Context, id string) (store.OIDCProvider, error) {
	if s == nil || s.db == nil {
		return store.OIDCProvider{}, ErrUnavailable
	}
	provider, err := s.db.OIDCProvider(ctx, id)
	return provider, safeStoreError(err)
}

func safeStoreError(err error) error {
	if err == nil {
		return nil
	}
	for _, safe := range []error{
		store.ErrOIDCAdminFallbackRequired, store.ErrInvalid, store.ErrConflict,
		store.ErrOIDCProviderChanged, store.ErrOIDCProviderInUse, store.ErrNotFound,
		store.ErrForbidden, store.ErrReauthRequired, store.ErrLimit,
	} {
		if errors.Is(err, safe) {
			return safe
		}
	}
	return ErrUnavailable
}

func (s *Service) ListForConsole(ctx context.Context) ([]store.OIDCProvider, error) {
	return s.listEnabled(ctx, "login")
}

func (s *Service) ListForOAuth(ctx context.Context) ([]store.OIDCProvider, error) {
	return s.listEnabled(ctx, "oauth")
}

func (s *Service) listEnabled(ctx context.Context, purpose string) ([]store.OIDCProvider, error) {
	providers, err := s.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]store.OIDCProvider, 0, len(providers))
	for _, p := range providers {
		if !p.AllowsPurpose(purpose, false) {
			continue
		}
		p.ClientSecretEncrypted, p.ClientSecretEnv = "", ""
		result = append(result, p)
	}
	return result, nil
}

// SaveProviderRequest describes a draft for saving or testing a connection.
type SaveProviderRequest struct {
	Provider              store.OIDCProvider
	ClientSecret          string
	ExpectedVersion       int64        // Zero creates a provider.
	ConfirmSecretEnvReuse bool         // Confirms explicitly supplied env reuse across issuer origins.
	Actor                 *store.Actor // Required for Console administration.
}

// SaveProvider checks an actor in the configuration write transaction.
func (s *Service) SaveProvider(ctx context.Context, req SaveProviderRequest) (store.OIDCProvider, error) {
	prepared, err := s.prepareProvider(ctx, req, false)
	if err != nil {
		return store.OIDCProvider{}, err
	}
	options := store.SaveOIDCProviderOptions{ConfirmSecretEnvReuse: req.ConfirmSecretEnvReuse}
	saved, err := s.db.SaveOIDCProvider(ctx, prepared, req.ExpectedVersion, req.Actor, options)
	if err != nil {
		return store.OIDCProvider{}, safeStoreError(err)
	}
	s.invalidateCache(saved.ID)
	return saved, nil
}

func (s *Service) DeleteProvider(ctx context.Context, id string, matches func(store.OIDCProvider) bool, actor *store.Actor) error {
	if s == nil || s.db == nil {
		return ErrUnavailable
	}
	if err := s.db.DeleteOIDCProvider(ctx, id, matches, actor); err != nil {
		return safeStoreError(err)
	}
	s.invalidateCache(id)
	return nil
}

// TestProvider checks the draft without writing it or warming the login cache.
func (s *Service) TestProvider(ctx context.Context, req SaveProviderRequest) error {
	prepared, err := s.prepareProvider(ctx, req, true)
	if err != nil {
		return err
	}
	if _, err = s.clientSecret(prepared); err != nil {
		return err
	}
	_, err = s.discover(ctx, prepared)
	return err
}

func (s *Service) prepareProvider(ctx context.Context, req SaveProviderRequest, testOnly bool) (store.OIDCProvider, error) {
	if s == nil || s.db == nil {
		return store.OIDCProvider{}, ErrUnavailable
	}
	// Saves check the actor in the write transaction. Tests have no such write.
	if testOnly && req.Actor != nil {
		admin := *req.Actor
		admin.Admin, admin.RequireReauth = true, true
		if err := s.db.CheckActor(ctx, admin); err != nil {
			return store.OIDCProvider{}, safeStoreError(err)
		}
	}
	p := req.Provider
	if req.ExpectedVersion < 0 || !safeText(req.ClientSecret, 8192) ||
		req.ClientSecret != "" && p.ClientSecretEnv != "" ||
		req.ExpectedVersion == 0 && req.ClientSecret == "" && p.ClientSecretEnv == "" ||
		!safeText(p.Issuer, 4096) || validateProvider(&p) != nil {
		return store.OIDCProvider{}, store.ErrInvalid
	}
	origin, err := store.OIDCIssuerOrigin(p.Issuer)
	if err != nil || !s.guard.allowPrivate && !strings.HasPrefix(origin, "https://") || s.guard.rejectLiteralURL(p.Issuer) {
		return store.OIDCProvider{}, store.ErrInvalid
	}
	if testOnly {
		if decision := s.testLimiter.Allow(time.Now, p.ID); !decision.Allowed {
			return store.OIDCProvider{}, &RateLimitError{RetryAfter: decision.RetryAfter}
		}
	}

	// Never trust a ciphertext supplied by the caller.
	p.ClientSecretEncrypted = ""
	var previous store.OIDCProvider
	if req.ExpectedVersion > 0 {
		previous, err = s.GetProvider(ctx, p.ID)
		if err != nil {
			return store.OIDCProvider{}, err
		}
		if previous.ConfigVersion != req.ExpectedVersion {
			return store.OIDCProvider{}, store.ErrConflict
		}
		oldOrigin, err := store.OIDCIssuerOrigin(previous.Issuer)
		if err != nil {
			return store.OIDCProvider{}, safeStoreError(err)
		}
		if oldOrigin != origin && req.ClientSecret == "" &&
			(p.ClientSecretEnv == "" || p.ClientSecretEnv == previous.ClientSecretEnv && !req.ConfirmSecretEnvReuse) {
			return store.OIDCProvider{}, store.ErrInvalid
		}
	}
	switch {
	case req.ClientSecret != "":
		encoded, err := s.ring.Seal(secretDomain, secretIdentityPrefix+p.ID, secretField, []byte(req.ClientSecret))
		if err != nil {
			return store.OIDCProvider{}, ErrUnavailable
		}
		p.ClientSecretEncrypted = encoded
	case p.ClientSecretEnv == "":
		p.ClientSecretEncrypted = previous.ClientSecretEncrypted
		p.ClientSecretEnv = previous.ClientSecretEnv
	}
	if (p.ClientSecretEncrypted == "") == (p.ClientSecretEnv == "") {
		return store.OIDCProvider{}, store.ErrInvalid
	}
	return p, nil
}

// ValidProviderID checks provider identifiers in saved settings and login routes.
func ValidProviderID(id string) bool { return providerIDPattern.MatchString(id) }

// ValidPKCEVerifier implements RFC 7636 §4.1 for both sides of a code exchange.
func ValidPKCEVerifier(s string) bool { return pkcePattern.MatchString(s) }

func validateProvider(p *store.OIDCProvider) error {
	if !ValidProviderID(p.ID) || p.DisplayName == "" || strings.TrimSpace(p.DisplayName) != p.DisplayName ||
		!safeText(p.DisplayName, 256) || p.ClientID == "" || strings.TrimSpace(p.ClientID) != p.ClientID || !safeText(p.ClientID, 1024) ||
		len(p.ClientSecretEnv) > 128 || p.ClientSecretEnv != "" && !envPattern.MatchString(p.ClientSecretEnv) {
		return store.ErrInvalid
	}
	if len(p.Scopes) == 0 {
		p.Scopes = []string{"openid"}
	}
	if config.ValidateOIDCScopes(p.Scopes) != nil {
		return store.ErrInvalid
	}
	p.GroupsClaim = cmp.Or(p.GroupsClaim, config.DefaultOIDCGroupsClaim)
	p.UsernameClaim = cmp.Or(p.UsernameClaim, config.DefaultOIDCUsernameClaim)
	if !config.ValidClaimPath(p.GroupsClaim) || !config.ValidClaimPath(p.UsernameClaim) {
		return store.ErrInvalid
	}
	for _, list := range [][]string{p.AllowedGroups, p.AllowedEmails} {
		if len(list) > 256 {
			return store.ErrInvalid
		}
		for _, v := range list {
			if v == "" || strings.TrimSpace(v) != v || !safeText(v, 1024) {
				return store.ErrInvalid
			}
		}
	}
	return nil
}

func safeText(value string, max int) bool {
	return len(value) <= max && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func (s *Service) clientSecret(p store.OIDCProvider) (string, error) {
	if p.ClientSecretEnv != "" && p.ClientSecretEncrypted == "" && envPattern.MatchString(p.ClientSecretEnv) {
		v := os.Getenv(p.ClientSecretEnv)
		if v != "" && safeText(v, 8192) {
			return v, nil
		}
	}
	if p.ClientSecretEncrypted != "" && p.ClientSecretEnv == "" {
		v, _, err := s.ring.Open(secretDomain, secretIdentityPrefix+p.ID, secretField, p.ClientSecretEncrypted)
		if err == nil && len(v) > 0 && safeText(string(v), 8192) {
			return string(v), nil
		}
	}
	return "", ErrUnavailable
}

func (s *Service) discover(ctx context.Context, p store.OIDCProvider) (*coreoidc.Provider, error) {
	ctx, cancel := context.WithTimeout(ctx, providerTimeout)
	defer cancel()
	if s.guard.validateURL(ctx, p.Issuer) != nil {
		return nil, ErrUnavailable
	}
	ctx = coreoidc.ClientContext(ctx, s.guard.client)
	provider, err := coreoidc.NewProvider(ctx, p.Issuer)
	if err != nil {
		return nil, ErrUnavailable
	}
	var metadata struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if provider.Claims(&metadata) != nil {
		return nil, ErrUnavailable
	}
	endpoint := provider.Endpoint()
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.JWKSURI} {
		if s.guard.validateURL(ctx, raw) != nil {
			return nil, ErrUnavailable
		}
	}
	if raw := provider.UserInfoEndpoint(); raw != "" && s.guard.validateURL(ctx, raw) != nil {
		return nil, ErrUnavailable
	}
	return provider, nil
}

func (s *Service) beginProviderLoad(id string) *providerLoads {
	s.mu.Lock()
	defer s.mu.Unlock()
	loads := s.loading[id]
	if loads == nil {
		loads = &providerLoads{}
		s.loading[id] = loads
	}
	loads.readers++
	return loads
}

func (s *Service) endProviderLoad(id string, loads *providerLoads) {
	s.mu.Lock()
	defer s.mu.Unlock()
	loads.readers--
	s.releaseProviderLoads(id, loads)
}

// releaseProviderLoads requires s.mu.
func (s *Service) releaseProviderLoads(id string, loads *providerLoads) {
	if loads.readers == 0 && len(loads.inFlight) == 0 && s.loading[id] == loads {
		delete(s.loading, id)
	}
}

func (s *Service) invalidateCache(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.cache, id)
	delete(s.loading, id)
}

// cacheDiscovery requires s.mu.
func (s *Service) cacheDiscovery(p store.OIDCProvider, provider *coreoidc.Provider, now time.Time) {
	current, exists := s.cache[p.ID]
	if exists && p.ConfigVersion < current.version {
		return
	}
	if !exists && len(s.cache) >= providerCacheSize {
		var oldestID string
		var oldestExpiry time.Time
		for id, entry := range s.cache {
			if !now.Before(entry.expires) {
				delete(s.cache, id)
			} else if oldestID == "" || entry.expires.Before(oldestExpiry) {
				oldestID, oldestExpiry = id, entry.expires
			}
		}
		if len(s.cache) >= providerCacheSize {
			delete(s.cache, oldestID)
		}
	}
	s.cache[p.ID] = cachedProvider{provider: provider, version: p.ConfigVersion, expires: now.Add(providerCacheTTL)}
}

func (s *Service) discovered(ctx context.Context, p store.OIDCProvider, loads *providerLoads) (*coreoidc.Provider, error) {
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	s.mu.Lock()
	// A save or delete may have completed since the configuration was read.
	if s.loading[p.ID] != loads {
		s.mu.Unlock()
		return nil, ErrUnavailable
	}
	entry, ok := s.cache[p.ID]
	if ok && entry.version == p.ConfigVersion && time.Now().Before(entry.expires) {
		s.mu.Unlock()
		return entry.provider, nil
	}
	pending := loads.inFlight[p.ConfigVersion]
	if pending == nil {
		if loads.inFlight == nil {
			loads.inFlight = make(map[int64]*discovery)
		}
		pending = &discovery{done: make(chan struct{})}
		loads.inFlight[p.ConfigVersion] = pending
		// Each waiter can cancel independently. Only this generation may publish.
		go func() {
			provider, err := s.discover(context.WithoutCancel(ctx), p)
			s.mu.Lock()
			defer s.mu.Unlock()
			if err == nil && s.loading[p.ID] == loads {
				s.cacheDiscovery(p, provider, time.Now())
				pending.provider = provider
			}
			delete(loads.inFlight, p.ConfigVersion)
			s.releaseProviderLoads(p.ID, loads)
			close(pending.done)
		}()
	}
	s.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ErrUnavailable
	case <-pending.done:
		if pending.provider == nil {
			return nil, ErrUnavailable
		}
		return pending.provider, nil
	}
}

func (s *Service) provider(ctx context.Context, id string, version int64, purpose string, allowOAuthBind bool, redirect string) (store.OIDCProvider, *coreoidc.Provider, *oauth2.Config, error) {
	if s == nil || s.db == nil {
		return store.OIDCProvider{}, nil, nil, ErrUnavailable
	}
	if !ValidProviderID(id) {
		return store.OIDCProvider{}, nil, nil, store.ErrInvalid
	}
	loads := s.beginProviderLoad(id)
	defer s.endProviderLoad(id, loads)
	p, err := s.GetProvider(ctx, id)
	if err != nil {
		return store.OIDCProvider{}, nil, nil, err
	}
	if !p.AllowsPurpose(purpose, allowOAuthBind) || version > 0 && p.ConfigVersion != version {
		return store.OIDCProvider{}, nil, nil, store.ErrInvalid
	}
	secret, err := s.clientSecret(p)
	if err != nil {
		return store.OIDCProvider{}, nil, nil, ErrUnavailable
	}
	provider, err := s.discovered(ctx, p, loads)
	if err != nil {
		return store.OIDCProvider{}, nil, nil, ErrUnavailable
	}
	cfg := &oauth2.Config{ClientID: p.ClientID, ClientSecret: secret, Endpoint: provider.Endpoint(), RedirectURL: redirect, Scopes: p.Scopes}
	return p, provider, cfg, nil
}

func validFlowParams(nonce, verifier, redirect string) bool {
	if nonce == "" || !safeText(nonce, 1024) || !ValidPKCEVerifier(verifier) || !safeText(redirect, 4096) {
		return false
	}
	u, err := url.Parse(redirect)
	return err == nil && u.Hostname() != "" && u.User == nil && u.Opaque == "" &&
		(u.Scheme == "https" || u.Scheme == "http") && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.Contains(redirect, "#")
}

func (s *Service) start(ctx context.Context, id, state, nonce, verifier, redirect, purpose string, allowOAuthBind bool) (string, int64, error) {
	if state == "" || !safeText(state, 1024) || !validFlowParams(nonce, verifier, redirect) {
		return "", 0, store.ErrInvalid
	}
	p, _, cfg, err := s.provider(ctx, id, 0, purpose, allowOAuthBind, redirect)
	if err != nil {
		return "", 0, err
	}
	if s.guard.validateURL(ctx, cfg.Endpoint.AuthURL) != nil {
		return "", 0, ErrUnavailable
	}
	opts := []oauth2.AuthCodeOption{coreoidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if purpose == "reauth" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	return cfg.AuthCodeURL(state, opts...), p.ConfigVersion, nil
}

func (s *Service) StartOAuth(ctx context.Context, providerID, state, nonce, verifier, redirectURI string) (string, int64, error) {
	return s.start(ctx, providerID, state, nonce, verifier, redirectURI, "oauth", false)
}

func consolePurpose(purpose string) bool {
	return purpose == "login" || purpose == "bind" || purpose == "reauth"
}

func (s *Service) StartConsole(ctx context.Context, providerID, state, nonce, verifier, redirectURI, purpose string, allowOAuthBind bool) (string, int64, error) {
	if !consolePurpose(purpose) {
		return "", 0, store.ErrInvalid
	}
	return s.start(ctx, providerID, state, nonce, verifier, redirectURI, purpose, allowOAuthBind)
}
