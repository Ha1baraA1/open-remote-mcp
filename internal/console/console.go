// Package console serves the Hub control plane with pluggable operator authentication.
package console

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/secrets"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	"github.com/Ha1baraA1/open-remote-mcp/web"
)

type Config struct {
	Origin             string
	PublicURL          string
	AgentURL           string
	Assets             fs.FS
	DebugLogs          *slog.LevelVar
	AgentReleases      *agentrelease.Source
	Metrics            MetricGatherer
	StartedAt          time.Time
	Events             *eventstream.Broker
	PasswordLimiter    *authlimit.Limiter
	OIDCLimiters       *OIDCLimiters
	AuthMode           string
	ProxyHeader        string
	ProxySSEMaxAge     time.Duration
	SessionKey         []byte
	SessionTTL         time.Duration
	SessionIdleTimeout time.Duration
	OIDC               *oidc.Service
	OAuthEnabled       bool
	TrustedProxyCIDRs  []string
	Redaction          config.RedactionConfig
	Now                func() time.Time
}

// Services holds the device, approval and job capabilities used by Console.
type Services struct {
	Devices        DeviceAdmin
	Configs        ConfigService
	Runtime        RuntimeService
	Updates        UpdateService
	Approvals      *toolpolicy.ApprovalHub
	ApprovalClient *http.Client
	ReviewRedactor *config.Redactor
	HumanApprovals *toolpolicy.HumanQueue
	Jobs           JobService
	RevokeUser     func(store.TokenRevocation) (sent, missed bool)
}

// Server is the authenticated Console HTTP handler.
type Server struct {
	handler           http.Handler
	cfg               Config
	instanceHost      string
	authMode          string
	proxyHeader       string
	sessionKey        []byte
	authScopeKey      []byte
	sessionTTL        time.Duration
	sessionIdle       time.Duration
	oidc              *oidc.Service
	hasUsers          atomic.Bool
	passwordLimit     *authlimit.Limiter
	oidcLoginLimit    *authlimit.Limiter
	oidcCallbackLimit *authlimit.Limiter
	oidcAccountLimit  *authlimit.Limiter
	proxies           authlimit.TrustedProxyResolver
	db                *store.Store
	devices           DeviceAdmin
	configs           ConfigService
	runtime           RuntimeService
	updates           UpdateService
	queue             *toolpolicy.HumanQueue
	approvals         *toolpolicy.ApprovalHub
	approvalClient    *http.Client
	reviewRedactor    *config.Redactor
	approvalTestLimit *authlimit.Limiter
	jobs              JobService
	events            *eventstream.Broker
	revokeUser        func(store.TokenRevocation) (sent, missed bool)
	userStatusMu      sync.Mutex
	redactor          *config.Redactor
	log               *slog.Logger
	temporaryDebug    temporaryDebugLog
	deviceSecrets     secrets.Store[deviceSecret]
	patSecrets        secrets.Store[patSecret]
}

// ClearPATSecrets discards one-time PAT reveals affected by a committed revocation.
func (s *Server) ClearPATSecrets(impact store.TokenRevocation) {
	s.patSecrets.ClearRevoked(impact)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

type requestInfo struct {
	user, userID, username, role, status, authMethod string
	nonce, sessionHash, proxyUsername                string
	hasPassword                                      bool
	userTokenEpoch                                   int64
	userSessionEpoch                                 int64
	reauthenticatedAt                                time.Time
}
type requestKey struct{}

// New builds the Console HTTP handler with builtin or proxy_header authentication.
func New(cfg Config, db *store.Store, services Services, log *slog.Logger) (*Server, error) {
	instanceHost, err := config.ConsoleOriginHost(cfg.Origin, true)
	if err != nil || db == nil || cfg.Assets == nil || cfg.Events == nil ||
		services.Devices == nil || services.Configs == nil || services.Runtime == nil || services.Updates == nil ||
		services.Approvals == nil || services.ApprovalClient == nil || services.ReviewRedactor == nil ||
		services.HumanApprovals == nil || services.RevokeUser == nil {
		return nil, errors.New("console requires an exact origin, store, assets, event broker and device and approval services")
	}
	if cfg.AgentURL == "" {
		cfg.AgentURL = "wss://CHANGE_ME/agent/connect"
	}
	if cfg.PublicURL == "" {
		cfg.PublicURL = "https://HUB_HOST"
	} else if _, err := config.ConsoleOriginHost(cfg.PublicURL, true); err != nil {
		return nil, errors.New("console public URL must be an exact origin")
	}
	u, err := url.Parse(cfg.AgentURL)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Hostname() == "" || u.User != nil || u.Path != "/agent/connect" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("console agent URL must end in /agent/connect")
	}
	authMode := cfg.AuthMode
	if authMode == "" {
		authMode = "builtin"
	}
	if cfg.PasswordLimiter == nil {
		return nil, errors.New("console requires a shared password limiter")
	}
	proxyHeader := cfg.ProxyHeader
	var sessionKey []byte
	var sessionTTL, sessionIdle time.Duration
	switch authMode {
	case config.ConsoleAuthModeProxyHeader:
		if proxyHeader == "" {
			proxyHeader = config.DefaultConsoleHeader
		}
		if !config.ValidHTTPHeaderToken(proxyHeader) {
			return nil, errors.New("console proxy header must be a valid HTTP header token")
		}
		if cfg.ProxySSEMaxAge == 0 {
			cfg.ProxySSEMaxAge = config.DefaultProxySSEMaxAgeMinutes * time.Minute
		}
		if cfg.ProxySSEMaxAge < 0 || cfg.ProxySSEMaxAge > config.MaxConsoleSessionTTL*time.Minute {
			return nil, errors.New("console proxy SSE maximum age must be positive and within the maximum session lifetime")
		}
	case "builtin":
		if len(cfg.SessionKey) != 32 {
			return nil, errors.New("console session key must contain 32 bytes")
		}
		sessionKey = append([]byte(nil), cfg.SessionKey...)
		sessionTTL = cfg.SessionTTL
		if sessionTTL == 0 {
			sessionTTL = config.DefaultConsoleSessionTTL * time.Minute
		}
		sessionIdle = cfg.SessionIdleTimeout
		if sessionIdle == 0 {
			sessionIdle = min(config.DefaultConsoleIdleTTL*time.Minute, sessionTTL)
		}
		if sessionTTL < time.Second || sessionIdle < time.Second || sessionIdle > sessionTTL {
			return nil, errors.New("console session TTL and idle timeout must be valid")
		}
	default:
		return nil, errors.New("console auth mode must be builtin or proxy_header")
	}
	proxies, err := authlimit.NewTrustedProxyResolver(cfg.TrustedProxyCIDRs)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	redactor, err := config.NewRedactor(cfg.Redaction)
	if err != nil {
		return nil, err
	}
	oidcLimits := cfg.OIDCLimiters
	if oidcLimits == nil {
		oidcLimits = NewOIDCLimiters(nil)
	}
	s := &Server{
		redactor:          redactor,
		cfg:               cfg,
		instanceHost:      instanceHost,
		authMode:          authMode,
		proxyHeader:       proxyHeader,
		sessionKey:        sessionKey,
		authScopeKey:      randomBytes32(),
		sessionTTL:        sessionTTL,
		sessionIdle:       sessionIdle,
		oidc:              cfg.OIDC,
		passwordLimit:     cfg.PasswordLimiter,
		oidcLoginLimit:    oidcLimits.login,
		oidcCallbackLimit: oidcLimits.callback,
		oidcAccountLimit:  oidcLimits.account,
		proxies:           proxies,
		db:                db,
		devices:           services.Devices,
		configs:           services.Configs,
		runtime:           services.Runtime,
		updates:           services.Updates,
		queue:             services.HumanApprovals,
		approvals:         services.Approvals,
		approvalClient:    services.ApprovalClient,
		reviewRedactor:    services.ReviewRedactor,
		approvalTestLimit: authlimit.New(authlimit.Dimension{Limit: 60}, authlimit.Dimension{Name: "user", Limit: 10}),
		jobs:              services.Jobs,
		events:            cfg.Events,
		revokeUser:        services.RevokeUser,
		log:               log,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/devices", http.StatusSeeOther) })
	mux.Handle("GET /assets/{file...}", web.AssetHandler(cfg.Assets))
	for _, path := range []string{"/devices", "/versions", "/policies", "/approvals", "/jobs", "/grants", "/tokens", "/account", "/admin/users", "/admin/oidc-providers", "/admin/policies", "/admin/settings", "/admin/dashboard", "/admin/maintenance", "/admin/audit"} {
		mux.HandleFunc("GET "+path, s.appPage)
	}
	mux.HandleFunc("GET /devices/config/{id}", s.appPage)
	for _, pattern := range []string{"GET /devices/token/{key}", "GET /tokens/secret/{key}"} {
		mux.HandleFunc(pattern, s.secretPage)
	}
	mux.Handle("GET /admin/audit/devices/{id}/config", s.requireAdmin(s.adminConfig(s.appPage)))
	for _, route := range s.routes() {
		s.mount(mux, route)
	}
	if err := db.SetConsoleAuthMode(authMode); err != nil {
		return nil, err
	}
	if err := db.SetConsoleSessionIdleTimeout(sessionIdle); err != nil {
		return nil, err
	}
	s.handler = s.protect(problemMux{mux})
	return s, nil
}

func (s *Server) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api := isAPI(r)
		if r.Method != http.MethodGet || r.URL.Path != eventStreamPath {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(45 * time.Second))
		}
		w.Header().Set("Cache-Control", "no-store")
		// Preserve the origin for same-origin form requests without exposing
		// private paths in referrer metadata.
		w.Header().Set("Referrer-Policy", "strict-origin")
		if strings.HasPrefix(r.URL.Path, "/api/device-secrets/") || strings.HasPrefix(r.URL.Path, "/api/token-secrets/") ||
			strings.HasPrefix(r.URL.Path, "/devices/token/") || strings.HasPrefix(r.URL.Path, "/tokens/secret/") {
			w.Header().Set("Referrer-Policy", "no-referrer")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if api || strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		}

		if s.authMode == "builtin" {
			if !s.hasUsers.Load() {
				has, err := s.db.HasUsers(r.Context())
				if err != nil {
					writeSessionUnavailable(w, r)
					return
				}
				if has {
					s.hasUsers.Store(true)
				} else if r.URL.Path != "/auth/setup" {
					if api {
						writeError(w, r, http.StatusUnauthorized, "unauthenticated")
					} else if r.Method == http.MethodGet || r.Method == http.MethodHead {
						http.Redirect(w, r, "/auth/setup", http.StatusSeeOther)
					} else {
						http.Error(w, "setup required", http.StatusForbidden)
					}
					return
				}
			}
			if strings.HasPrefix(r.URL.Path, "/auth/") {
				s.handleAuthRoute(w, r)
				return
			}
		}

		var info requestInfo
		if s.authMode == config.ConsoleAuthModeProxyHeader {
			peer := authlimit.PeerIP(r.RemoteAddr)
			trusted := s.proxies.IsTrusted(peer) || (len(s.cfg.TrustedProxyCIDRs) == 0 && peer.IsLoopback())
			if !trusted {
				writeConsoleForbidden(w, r)
				return
			}
			users := r.Header.Values(s.proxyHeader)
			if len(users) != 1 || !validIdentityName(users[0]) {
				writeConsoleForbidden(w, r)
				return
			}
			user, err := s.db.UserByProxyUsername(r.Context(), users[0])
			if err != nil {
				if errors.Is(err, store.ErrInvalid) {
					writeConsoleForbidden(w, r)
				} else {
					writeSessionUnavailable(w, r)
				}
				return
			}
			if user.Status != "active" {
				writeConsoleForbidden(w, r)
				return
			}
			info = requestInfoForUser(user)
			info.authMethod, info.proxyUsername = "proxy_header", users[0]
		} else {
			var err error
			info, err = s.authenticateSession(r)
			if err != nil && !errors.Is(err, store.ErrInvalid) {
				writeSessionUnavailable(w, r)
				return
			}
			if errors.Is(err, store.ErrInvalid) {
				if api {
					writeError(w, r, http.StatusUnauthorized, "unauthenticated")
					return
				}
				if strings.HasPrefix(r.URL.Path, "/assets/") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
					w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
					http.Error(w, "authentication required", http.StatusUnauthorized)
					return
				}
				http.Redirect(w, r, s.loginRedirectURL(r), http.StatusFound)
				return
			}
		}

		if api && !s.verifyAuthScope(w, r, info) {
			return
		}
		if !api && !strings.HasPrefix(r.URL.Path, "/assets/") {
			info.nonce = rand.Text()
			w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self'; style-src 'self'; script-src 'nonce-"+info.nonce+"' 'strict-dynamic'; connect-src 'self'")
		}
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, info))
		adminPage := strings.HasPrefix(r.URL.Path, "/admin/")
		if info.role != "admin" && (adminPage || strings.HasPrefix(r.URL.Path, "/api/admin/")) {
			if adminPage && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				s.writeAppPage(w, r, http.StatusForbidden)
			} else {
				writeError(w, r, http.StatusForbidden, codeForbidden)
			}
			return
		}
		if s.authMode == config.ConsoleAuthModeProxyHeader && strings.HasPrefix(r.URL.Path, "/auth/oidc/") {
			s.handleAuthRoute(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) audit(r *http.Request, action, outcome string, attrs ...any) {
	info, _ := r.Context().Value(requestKey{}).(requestInfo)
	fields := []any{"event", "audit", "audit_type", "console." + action, "auth_type", s.authMode, "outcome", outcome}
	if info.userID != "" {
		fields = append(fields, "user_id", info.userID)
	}
	s.log.InfoContext(r.Context(), "console action", append(fields, attrs...)...)
}

func (s *Server) auditError(w http.ResponseWriter, r *http.Request, action, outcome string, status int, code string, attrs ...any) {
	s.audit(r, action, outcome, append(attrs, "error_code", code)...)
	writeError(w, r, status, code)
}

func writeConsoleForbidden(w http.ResponseWriter, r *http.Request) {
	if isAPI(r) {
		writeError(w, r, http.StatusForbidden, codeForbidden)
		return
	}
	http.Error(w, "access denied", http.StatusForbidden)
}

func (s *Server) appPage(w http.ResponseWriter, r *http.Request) {
	s.writeAppPage(w, r, http.StatusOK)
}

func (s *Server) secretPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.appPage(w, r)
}

func (s *Server) writeAppPage(w http.ResponseWriter, r *http.Request, status int) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(web.Shell(info.nonce)))
	}
}

type sessionDevice struct {
	ID     string `json:"id"`
	Online bool   `json:"online"`
}

type sessionSummary struct {
	PendingApprovalCount int             `json:"pendingApprovalCount"`
	Devices              []sessionDevice `json:"devices"`
	SudoUntil            *time.Time      `json:"sudoUntil"`
}

func (s *Server) mcpURL() string {
	return strings.TrimRight(s.cfg.PublicURL, "/") + "/mcp"
}

func (s *Server) sessionSummary(ctx context.Context, info requestInfo) (sessionSummary, error) {
	configured, err := s.db.DevicesOwned(ctx, info.userID)
	if err != nil {
		return sessionSummary{}, err
	}
	devices := make([]sessionDevice, 0, len(configured))
	live := s.devices.LiveSnapshot()
	for _, device := range configured {
		if device.Enabled {
			rt := live[device.ID]
			devices = append(devices, sessionDevice{ID: device.ID, Online: rt.Online && rt.TokenHash == device.TokenHash && rt.OwnerUserID == device.OwnerUserID})
		}
	}
	slices.SortFunc(devices, func(a, b sessionDevice) int { return strings.Compare(a.ID, b.ID) })
	count, err := s.approvals.CountForUser(ctx, info.userID)
	if err != nil {
		return sessionSummary{}, err
	}
	return sessionSummary{PendingApprovalCount: count, Devices: devices, SudoUntil: s.currentSudoUntil(info)}, nil
}

func (s *Server) sessionData(w http.ResponseWriter, r *http.Request) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	summary, err := s.sessionSummary(ctx, info)
	if err != nil {
		s.log.ErrorContext(ctx, "console session summary unavailable")
		writeSessionUnavailable(w, r)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		MCPURL      string `json:"mcpUrl"`
		UserID      string `json:"userId"`
		AuthScope   string `json:"authScope"`
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
		Role        string `json:"role"`
		AuthMode    string `json:"authMode"`
		AuthMethod  string `json:"authMethod"`
		CanLogout   bool   `json:"canLogout"`
		HasPassword bool   `json:"hasPassword"`
		sessionSummary
	}{
		MCPURL: s.mcpURL(),
		UserID: info.userID, AuthScope: s.authScope(info), Username: info.username, DisplayName: info.user, Role: info.role,
		AuthMode: s.authMode, AuthMethod: info.authMethod, CanLogout: s.authMode == "builtin",
		HasPassword: info.hasPassword, sessionSummary: summary,
	})
}
