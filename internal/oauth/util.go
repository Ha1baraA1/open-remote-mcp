package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/i18n"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const scopeTools = "mcp:tools"

func randomValue() (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func randomPair() (string, string, error) {
	first, err := randomValue()
	if err != nil {
		return "", "", err
	}
	second, err := randomValue()
	return first, second, err
}

func hashValue(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func equalHash(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func upstreamVerifier(binding, state string) string {
	sum := sha256.Sum256([]byte("ha1bara-remote-mcp upstream PKCE v1\x00" + binding + "\x00" + state))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func loginCSRF(flowID, binding string) string {
	sum := sha256.Sum256([]byte("ha1bara-remote-mcp oauth flow login csrf v1\x00" + flowID + "\x00" + binding))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Server) sameOrigin(r *http.Request) bool {
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 0 {
		if len(sites) != 1 || (!strings.EqualFold(sites[0], "same-origin") && !strings.EqualFold(sites[0], "none")) {
			return false
		}
	}
	origins := r.Header.Values("Origin")
	return len(origins) == 1 && config.BrowserOriginsEqual(origins[0], s.cfg.BaseURL)
}

func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	secureHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func oauthError(w http.ResponseWriter, status int, code string) {
	jsonResponse(w, status, map[string]string{"error": code})
}

func method(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method == want {
		return true
	}
	w.Header().Set("Allow", want)
	oauthError(w, http.StatusMethodNotAllowed, "invalid_request")
	return false
}

func parseForm(w http.ResponseWriter, r *http.Request) url.Values {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if r.ParseForm() != nil || r.URL.RawQuery != "" || !singleValues(r.PostForm) {
		return nil
	}
	return r.PostForm
}

func singleValues(values url.Values) bool {
	for _, v := range values {
		if len(v) != 1 {
			return false
		}
	}
	return true
}

func safeText(value string, max int) bool {
	return len(value) <= max && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func validRandom(raw string) bool {
	if len(raw) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == raw
}

func (s *Server) resource(raw string) (string, bool) {
	resource := s.cfg.BaseURL + "/mcp"
	return resource, raw == resource || raw == resource+"/"
}

// ValidRedirectURI applies the same redirect policy to static and DCR clients.
func (s *Server) ValidRedirectURI(raw string) bool {
	if raw == "" || !safeText(raw, 2048) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || strings.Contains(raw, "#") || !config.ValidMCPOrigin(u.Scheme+"://"+u.Host) {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || query.Has("code") || query.Has("state") || query.Has("iss") || query.Has("error") || query.Has("error_description") || query.Has("error_uri") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "http" && s.cfg.AllowLoopbackRedirects && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return true
	}
	if u.Scheme != "https" || !validHost(host) {
		return false
	}
	for _, allowed := range s.cfg.AllowedRedirectHosts {
		if strings.EqualFold(host, allowed) {
			return true
		}
	}
	return false
}

func (s *Server) redirectWith(w http.ResponseWriter, r *http.Request, target, key, value, state string) {
	u, err := url.Parse(target)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	// RFC 6749 §3.1.2 requires retaining the existing query. Redirect
	// validation already excludes the response parameter names.
	q := url.Values{key: {value}, "iss": {s.cfg.BaseURL}}
	if state != "" {
		q.Set("state", state)
	}
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += q.Encode()
	secureHeaders(w)
	if r.Method == http.MethodPost {
		// Commit the consent response before navigating. Chromium applies the
		// form-action policy to redirects from a submitted form.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = pages.ExecuteTemplate(w, "consent_return.html", consentReturnPageData{
			Lang: i18n.FromRequestOr(r, i18n.En), Target: u.String(),
		})
		return
	}
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func newIPLimiter(global, perIP, maxBuckets int) *authlimit.Limiter {
	return authlimit.New(
		authlimit.Dimension{Name: "global", Limit: global, Window: time.Minute},
		authlimit.Dimension{Name: "ip", Limit: perIP, Window: time.Minute, MaxBuckets: maxBuckets},
	)
}

func newDCRLimiter(perIP int) *authlimit.Limiter {
	// Clamp before multiplication to handle the full configuration range.
	const maxGlobal = 4096
	global := max(60, 4*min(perIP, maxGlobal/4))
	return newIPLimiter(global, perIP, 2048)
}

func (s *Server) allowRequest(w http.ResponseWriter, r *http.Request, limiter *authlimit.Limiter, keys ...string) bool {
	decision := limiter.Allow(time.Now, append([]string{s.proxies.ClientIP(r)}, keys...)...)
	if decision.Allowed {
		return true
	}
	w.Header().Set("Retry-After", strconv.FormatInt(int64(decision.RetryAfter/time.Second), 10))
	oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
	return false
}

func (s *Server) authenticateClient(r *http.Request, form url.Values, refreshMetadata bool) (store.Client, error) {
	id, secret, basic := r.BasicAuth()
	if basic {
		if form.Get("client_secret") != "" || form.Get("client_id") != "" {
			return store.Client{}, store.ErrInvalid
		}
		var err error
		id, err = url.QueryUnescape(id)
		if err != nil {
			return store.Client{}, store.ErrInvalid
		}
		secret, err = url.QueryUnescape(secret)
		if err != nil {
			return store.Client{}, store.ErrInvalid
		}
	} else {
		if r.Header.Get("Authorization") != "" {
			return store.Client{}, store.ErrInvalid
		}
		id, secret = form.Get("client_id"), form.Get("client_secret")
	}
	if id == "" || len(id) > 256 && !validCIMDClientID(id) {
		return store.Client{}, store.ErrInvalid
	}
	var client store.Client
	var err error
	if refreshMetadata {
		var resolved clientResolution
		resolved, err = s.resolveClient(r.Context(), id, "")
		client = resolved.client
	} else {
		client, err = s.db.Client(r.Context(), id)
	}
	if err != nil {
		return store.Client{}, err
	}
	switch client.AuthMethod {
	case "none":
		if basic || form.Has("client_secret") || form.Has("client_assertion") || form.Has("client_assertion_type") || client.SecretHash != "" {
			return store.Client{}, store.ErrInvalid
		}
	case "client_secret_basic", "client_secret_post":
		if basic != (client.AuthMethod == "client_secret_basic") || secret == "" || !equalHash(hashValue(secret), client.SecretHash) {
			return store.Client{}, store.ErrInvalid
		}
	default:
		return store.Client{}, store.ErrInvalid
	}
	return client, nil
}
