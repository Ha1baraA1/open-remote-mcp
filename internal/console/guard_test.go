package console

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestConsoleWriteRoutesDeclareGuardTiers(t *testing.T) {
	tiers := map[GuardTier][]string{
		TierRead: {
			"POST /api/devices/{id}/output-redaction/preview",
			"POST /api/devices/{id}/config/check", "POST /api/devices/{id}/config/strip-unsupported",
			"POST /api/updates/compatible-versions", "POST /api/admin/settings/preview-redaction",
		},
		TierL3: {
			"POST /api/auth/logout", "PATCH /api/account/profile", "PUT /api/context",
			"PATCH /api/devices/{id}", "PUT /api/devices/{id}/context",
			"POST /api/device-secrets/{key}/claim", "POST /api/token-secrets/{key}/claim",
		},
		TierL2: {
			"POST /api/account/reauth/password", "POST /api/account/reauth/oidc/{provider}",
			"POST /api/devices", "PUT /api/devices/{id}/enabled", "PUT /api/devices/{id}/runtime",
			"POST /api/approvals/{id}/resolve", "POST /api/jobs/{id}/cancel",
			"DELETE /api/grants/{id}", "DELETE /api/tokens/{id}",
			"PUT /api/admin/maintenance/paused", "PUT /api/admin/maintenance/log-level",
		},
		TierL1: {
			"PATCH /api/account/approval-upstreams", "POST /api/account/approval-upstreams/test",
			"PUT /api/devices/{id}/review-rules", "PUT /api/devices/{id}/output-redaction",
			"PUT /api/account/password", "DELETE /api/account/password",
			"POST /api/account/sessions/revoke-all", "POST /api/account/tokens/revoke-all",
			"POST /api/account/oidc/{provider}/bind", "POST /api/account/oidc/{provider}/unbind",
			"POST /api/devices/{id}/rotate-token", "DELETE /api/devices/{id}",
			"PUT /api/devices/{id}/update-target", "PUT /api/updates/targets",
			"PUT /api/devices/{id}/config", "POST /api/devices/{id}/config/rollback", "POST /api/devices/{id}/config/adopt",
			"POST /api/tokens", "POST /api/tokens/{id}/rotate",
			"POST /api/admin/maintenance/revoke-all", "PATCH /api/admin/settings", "POST /api/admin/users",
			"PUT /api/admin/users/{id}/role", "PUT /api/admin/users/{id}/status", "PUT /api/admin/users/{id}/proxy-username",
			"POST /api/admin/users/{id}/reset-link", "POST /api/admin/oidc-providers", "PUT /api/admin/oidc-providers/{id}",
			"DELETE /api/admin/oidc-providers/{id}", "POST /api/admin/oidc-providers/{id}/test",
		},
		TierPolicy: {
			"PUT /api/policies/{deviceId}", "PATCH /api/policies/{deviceId}", "PUT /api/admin/policies",
			"PUT /api/grants/{id}/device-scope", "PUT /api/tokens/{id}/device-scope",
		},
	}
	expected := make(map[string]GuardTier)
	for tier, patterns := range tiers {
		for _, pattern := range patterns {
			expected[pattern] = tier
		}
	}
	s := new(Server)
	for _, route := range s.routes() {
		method, path, ok := strings.Cut(route.pattern, " ")
		if !ok || !strings.HasPrefix(path, "/api/") {
			t.Errorf("route requires an explicit API method and path: %q", route.pattern)
			continue
		}
		if route.admin != strings.HasPrefix(path, "/api/admin/") {
			t.Errorf("%s: incorrect admin guard %t", route.pattern, route.admin)
		}
		want, exists := expected[route.pattern]
		if method == http.MethodGet || method == http.MethodHead {
			want, exists = TierRead, true
		}
		if !exists || route.tier != want {
			t.Errorf("%s: guard %d, want %d", route.pattern, route.tier, want)
		}
		delete(expected, route.pattern)
	}
	for pattern := range expected {
		t.Errorf("missing write route %s", pattern)
	}
}

// The declarative table cannot account for routes registered directly on a mux.
func TestConsoleAPIRoutesCannotBypassMount(t *testing.T) {
	fset := token.NewFileSet()
	var guardedRegistrations int
	for _, name := range testutil.GoFiles(t) {
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		testutil.NoError(t, err)
		ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc" {
				return true
			}
			call, ok := stack[len(stack)-1].(*ast.CallExpr)
			if !ok || call.Fun != sel || len(call.Args) == 0 {
				t.Errorf("%s: route must be registered explicitly", fset.Position(sel.Pos()))
				return true
			}
			if fn, ok := stack[1].(*ast.FuncDecl); ok && name == "guard.go" && fn.Name.Name == "mount" {
				if pattern, ok := call.Args[0].(*ast.SelectorExpr); ok && pattern.Sel.Name == "pattern" {
					guardedRegistrations++
					return true
				}
			}
			patterns, ok := directMuxPatterns(call.Args[0], stack)
			if !ok {
				t.Errorf("%s: unable to verify direct route registration", fset.Position(call.Pos()))
			}
			for _, pattern := range patterns {
				_, path, _ := strings.Cut(pattern, "/")
				segment, _, _ := strings.Cut(path, "/")
				decoded, _ := url.PathUnescape(segment)
				if segment == "" || decoded == "api" || strings.HasPrefix(segment, "{") && segment != "{$}" {
					t.Errorf("%s: potentially covers /api, use the guarded route table: %s", fset.Position(call.Pos()), pattern)
				}
			}
			return true
		})
	}
	if guardedRegistrations != 1 {
		t.Errorf("guarded direct registrations = %d, want 1 registration in mount", guardedRegistrations)
	}
}

func directMuxPatterns(expr ast.Expr, stack []ast.Node) ([]string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		s, err := strconv.Unquote(e.Value)
		return []string{s}, err == nil
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			prefix, ok := directMuxPatterns(e.X, stack)
			suffix, known := directMuxPatterns(e.Y, stack)
			if !ok || !known {
				return nil, false
			}
			var result []string
			for _, head := range prefix {
				for _, tail := range suffix {
					result = append(result, head+tail)
				}
			}
			return result, true
		}
	case *ast.Ident:
		for i := len(stack) - 1; i >= 0; i-- {
			loop, ok := stack[i].(*ast.RangeStmt)
			if !ok {
				continue
			}
			binding, ok := loop.Value.(*ast.Ident)
			values, known := loop.X.(*ast.CompositeLit)
			if !ok || !known || binding.Name != e.Name {
				continue
			}
			var result []string
			for _, item := range values.Elts {
				values, ok := directMuxPatterns(item, stack[:i])
				if !ok {
					return nil, false
				}
				result = append(result, values...)
			}
			return result, true
		}
	}
	return nil, false
}

func TestEveryL1RouteRequiresReauth(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, mode string
		at         time.Time
		headers    []string
	}{
		{name: "builtin without reauthentication", mode: "builtin", headers: []string{"1"}},
		{name: "builtin expired", mode: "builtin", at: now.Add(-10*time.Minute - time.Second), headers: []string{"1"}},
		{name: "proxy without confirmation", mode: config.ConsoleAuthModeProxyHeader},
		{name: "proxy with duplicate confirmation", mode: config.ConsoleAuthModeProxyHeader, headers: []string{"1", "1"}},
		{name: "proxy with noncanonical confirmation", mode: config.ConsoleAuthModeProxyHeader, headers: []string{"true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, mux := consoleGuardTestMux(tc.mode, now)
			for _, route := range s.routes() {
				if route.tier != TierL1 {
					continue
				}
				t.Run(route.pattern, func(t *testing.T) {
					req := guardHTTPRequest(route.pattern, requestInfo{
						userID: "usr_admin", role: "admin", hasPassword: true, reauthenticatedAt: tc.at,
					})
					for _, value := range tc.headers {
						req.Header.Add(reauthConfirmHeader, value)
					}
					w := httptest.NewRecorder()
					mux.ServeHTTP(w, req)
					p := requireGuardProblem(t, w, http.StatusForbidden, "reauth_required")
					if p.Reauth == nil || p.Reauth.Mode != tc.mode ||
						p.Reauth.HasPassword != (tc.mode == "builtin") || len(p.Reauth.Providers) != 0 {
						t.Fatalf("reauth challenge: %+v", p.Reauth)
					}
				})
			}
		})
	}
}

func TestAdminRoutesIndependentlyRequireAdmin(t *testing.T) {
	s, mux := consoleGuardTestMux(config.ConsoleAuthModeProxyHeader, time.Now())
	for _, route := range s.routes() {
		if !route.admin {
			continue
		}
		t.Run(route.pattern, func(t *testing.T) {
			req := guardHTTPRequest(route.pattern, requestInfo{role: "user"})
			req.Header.Set(reauthConfirmHeader, "1")
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			requireGuardProblem(t, w, http.StatusForbidden, "forbidden")
		})
	}
}

func TestConsoleWritesRejectCrossOriginAndWrongBodyType(t *testing.T) {
	s, mux := consoleGuardTestMux(config.ConsoleAuthModeProxyHeader, time.Now())
	for _, route := range s.routes() {
		if strings.HasPrefix(route.pattern, "GET ") || strings.HasPrefix(route.pattern, "HEAD ") {
			continue
		}
		t.Run(route.pattern, func(t *testing.T) {
			tests := []struct {
				name    string
				edit    func(*http.Request)
				methods []string
				status  int
				code    string
			}{
				{"cross site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, nil, http.StatusForbidden, "forbidden_origin"},
				{"same site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }, nil, http.StatusForbidden, "forbidden_origin"},
				{"multiple sites", func(r *http.Request) { r.Header.Add("Sec-Fetch-Site", "same-origin") }, nil, http.StatusForbidden, "forbidden_origin"},
				{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, nil, http.StatusForbidden, "forbidden_origin"},
				{"different origin", func(r *http.Request) { r.Header.Set("Origin", s.cfg.Origin+"/") }, nil, http.StatusForbidden, "forbidden_origin"},
				{"origin suffix", func(r *http.Request) { r.Header.Set("Origin", s.cfg.Origin+".invalid") }, nil, http.StatusForbidden, "forbidden_origin"},
				{"multiple origins", func(r *http.Request) { r.Header.Add("Origin", s.cfg.Origin) }, nil, http.StatusForbidden, "forbidden_origin"},
				{"form body", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
					[]string{http.MethodPost, http.MethodPut, http.MethodPatch}, http.StatusUnsupportedMediaType, "unsupported_media_type"},
				{"multiple content types", func(r *http.Request) { r.Header.Add("Content-Type", "application/json") },
					[]string{http.MethodPost, http.MethodPut, http.MethodPatch}, http.StatusUnsupportedMediaType, "unsupported_media_type"},
				{"delete with body", func(r *http.Request) {
					r.Body, r.ContentLength = io.NopCloser(strings.NewReader("{}")), 2
				}, []string{http.MethodDelete}, http.StatusBadRequest, "invalid_request"},
			}
			for _, tc := range tests {
				req := guardHTTPRequest(route.pattern, requestInfo{role: "admin"})
				if tc.methods != nil && !slices.Contains(tc.methods, req.Method) {
					continue
				}
				t.Run(tc.name, func(t *testing.T) {
					req.Header.Set("Origin", s.cfg.Origin)
					req.Header.Set("Sec-Fetch-Site", "same-origin")
					req.Header.Set(reauthConfirmHeader, "1")
					tc.edit(req)
					w := httptest.NewRecorder()
					mux.ServeHTTP(w, req)
					requireGuardProblem(t, w, tc.status, tc.code)
				})
			}
		})
	}
}

func consoleGuardTestMux(mode string, now time.Time) (*Server, *http.ServeMux) {
	s := &Server{
		authMode: mode,
		cfg:      Config{Origin: "https://console.example.test", Now: func() time.Time { return now }},
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	mux := http.NewServeMux()
	for _, route := range s.routes() {
		// Use the real guard and route matcher while isolating business logic.
		route.handler = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }
		s.mount(mux, route)
	}
	return s, mux
}

var routeParameter = regexp.MustCompile(`\{[^{}]+\}`)

func guardHTTPRequest(pattern string, info requestInfo) *http.Request {
	method, path, _ := strings.Cut(pattern, " ")
	var body io.Reader
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
		body = strings.NewReader("{}")
	}
	req := httptest.NewRequest(method, routeParameter.ReplaceAllString(path, "example"), body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", "https://console.example.test")
	return req.WithContext(context.WithValue(req.Context(), requestKey{}, info))
}

func requireGuardProblem(t *testing.T, w *httptest.ResponseRecorder, status int, code string) Problem {
	t.Helper()
	if w.Code != status || w.Header().Get("Content-Type") != ProblemContentType {
		t.Fatalf("status = %d, want %d with Problem Details: %v %s", w.Code, status, w.Header(), w.Body.String())
	}
	var p Problem
	testutil.NoError(t, json.Unmarshal(w.Body.Bytes(), &p))
	if p.Status != status || p.Code != code || p.Type != "urn:rmcp:problem:"+code || p.Title == "" {
		t.Fatalf("problem = %+v, want %d %s", p, status, code)
	}
	return p
}
