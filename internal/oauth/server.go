// Package oauth implements the Hub's OAuth authorization server.
package oauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	provider "github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

// Config contains the Hub's OAuth configuration and shared password limiter.
type Config struct {
	BaseURL                                   string
	AllowedRedirectHosts                      []string
	AllowLoopbackRedirects, AllowInsecureHTTP bool
	CIMDProtectedOrigins                      []string
	Keyring                                   *Keyring
	AccessTokenTTL                            time.Duration
	MaxDCRClients, DCRRateLimitPerMinute      int
	TrustedProxyCIDRs                         []string
	PasswordLimiter                           *authlimit.Limiter
	Limiters                                  *Limiters
}

// Limiters holds the independent route budgets for one OAuth server.
type Limiters struct {
	dcr, flow, oidcLogin, oidcCallback, token, revoke *authlimit.Limiter
}

const defaultDCRRateLimitPerMinute = 20

func NewLimiters(dcrPerIP int, onReject func(limiter, dimension string)) *Limiters {
	if dcrPerIP == 0 {
		dcrPerIP = defaultDCRRateLimitPerMinute
	}
	route := func(name string, budget *authlimit.Limiter) *authlimit.Limiter {
		if onReject != nil {
			budget.SetOnReject(func(dimension string) { onReject(name, dimension) })
		}
		return budget
	}
	return &Limiters{
		dcr:          route("oauth_dcr", newDCRLimiter(dcrPerIP)),
		flow:         route("oauth_flow", newIPLimiter(2048, 60, 2048)),
		oidcLogin:    route("oauth_oidc_login", newIPLimiter(2048, 30, 2048)),
		oidcCallback: route("oauth_oidc_callback", newIPLimiter(2048, 30, 2048)),
		token:        route("oauth_token", newIPLimiter(1024, 120, 4096)),
		revoke:       route("oauth_revoke", newIPLimiter(512, 60, 4096)),
	}
}

// Identity is the verified principal and client behind an access token.
type Identity struct {
	UserID       string
	ClientID     string
	GrantID      string
	Version      int64
	UserEpoch    int64
	AuthType     string
	TokenID      string
	DeviceScope  device.DeviceScope
	AllowedTools []string
	jwtExpires   int64
}

type Server struct {
	cfg           Config
	db            *store.Store
	log           *slog.Logger
	cimdHTTP      *http.Client
	oidcService   OIDCService
	proxies       authlimit.TrustedProxyResolver
	limits        Limiters
	onGrantRevoke func(context.Context, GrantRevokeEvent)
}

// OIDCService resolves dynamically configured OAuth login providers. The
// implementation verifies OIDC identities and permits only existing bindings.
type OIDCService interface {
	ListForOAuth(context.Context) ([]store.OIDCProvider, error)
	StartOAuth(context.Context, string, string, string, string, string) (string, int64, error)
	CompleteOAuth(context.Context, string, string, string, string, string, int64) (provider.OAuthResult, error)
}

// SetOIDCService configures optional dynamic providers before serving traffic.
func (s *Server) SetOIDCService(service OIDCService) { s.oidcService = service }

// GrantRevokeEvent identifies the grant actually revoked by a request.
type GrantRevokeEvent struct {
	UserID   string
	GrantID  string
	ClientID string
	Reason   string // revoke_endpoint or refresh_replay
}

// SetGrantRevokeHandler installs the callback before serving traffic.
func (s *Server) SetGrantRevokeHandler(fn func(context.Context, GrantRevokeEvent)) {
	s.onGrantRevoke = fn
}

// New validates the security configuration without contacting any OIDC provider.
func New(_ context.Context, cfg Config, db *store.Store, log *slog.Logger) (*Server, error) {
	if db == nil {
		return nil, errors.New("oauth: store is required")
	}
	if log == nil {
		log = slog.Default()
	}
	base, err := validateBaseURL(cfg.BaseURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, fmt.Errorf("oauth: invalid base URL: %w", err)
	}
	if cfg.Keyring == nil || cfg.Keyring.primaryKID == "" {
		return nil, errors.New("oauth: keyring is required")
	}
	if cfg.PasswordLimiter == nil {
		return nil, errors.New("oauth: shared password limiter is required")
	}
	if cfg.AccessTokenTTL == 0 {
		cfg.AccessTokenTTL = 30 * time.Minute
	}
	if cfg.AccessTokenTTL < 15*time.Minute || cfg.AccessTokenTTL > time.Hour {
		return nil, errors.New("oauth: access token TTL must be between 15 and 60 minutes")
	}
	if cfg.MaxDCRClients == 0 {
		cfg.MaxDCRClients = 50
	}
	if cfg.DCRRateLimitPerMinute == 0 {
		cfg.DCRRateLimitPerMinute = defaultDCRRateLimitPerMinute
	}
	if cfg.MaxDCRClients < 0 || cfg.DCRRateLimitPerMinute < 0 {
		return nil, errors.New("oauth: limits must be positive")
	}
	cfg.BaseURL = base
	cfg.AllowedRedirectHosts = append([]string(nil), cfg.AllowedRedirectHosts...)
	proxies, err := authlimit.NewTrustedProxyResolver(cfg.TrustedProxyCIDRs)
	if err != nil {
		return nil, fmt.Errorf("oauth: %w", err)
	}
	for _, host := range cfg.AllowedRedirectHosts {
		if !validHost(host) {
			return nil, errors.New("oauth: invalid redirect host")
		}
	}
	limits := cfg.Limiters
	if limits == nil {
		limits = NewLimiters(cfg.DCRRateLimitPerMinute, nil)
	}
	return &Server{
		cfg: cfg, db: db, log: log, proxies: proxies, limits: *limits,
		cimdHTTP: provider.NewPublicMetadataClient(append([]string{base}, cfg.CIMDProtectedOrigins...)),
	}, nil
}

// Routes registers only OAuth and discovery endpoints on the supplied mux.
func (s *Server) Routes(mux *http.ServeMux) {
	registerDiscovery(mux, s.cfg.BaseURL)
	mux.HandleFunc("/oauth/register", s.register)
	mux.HandleFunc("/oauth/authorize", s.authorize)
	mux.HandleFunc("/oauth/login", s.login)
	mux.HandleFunc("/oauth/login/oidc/{provider_id}", s.loginOIDC)
	mux.HandleFunc("/oidc/{provider_id}/callback", s.callback)
	mux.HandleFunc("/oauth/consent", s.consent)
	mux.HandleFunc("/oauth/token", s.token)
	mux.HandleFunc("/oauth/revoke", s.revoke)
}

func validateBaseURL(raw string, allowHTTP bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") || u.Opaque != "" {
		return "", errors.New("expected an absolute URL without credentials, query, or fragment")
	}
	if u.Scheme != "https" {
		if !allowHTTP || u.Scheme != "http" || !isLoopback(u.Hostname()) {
			return "", errors.New("HTTPS is required")
		}
	}
	if u.EscapedPath() != "" && u.EscapedPath() != "/" {
		return "", errors.New("base URL must not include a path")
	}
	if u.Hostname() == "" {
		return "", errors.New("host is required")
	}
	return u.Scheme + "://" + u.Host, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}
