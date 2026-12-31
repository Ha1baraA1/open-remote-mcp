package console

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/i18n"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const ProblemContentType = "application/problem+json; charset=utf-8"

const (
	codeInvalidRequest             = "invalid_request"
	codeActionUnconfirmed          = "action_unconfirmed"
	codeNotFound                   = "not_found"
	codeForbidden                  = "forbidden"
	codeConflict                   = "conflict"
	codeReauthRequired             = "reauth_required"
	codeDeviceChanged              = "device_changed"
	codeConfigStale                = "config_stale"
	codePolicyConflict             = "policy_conflict"
	codeMethodNotAllowed           = "method_not_allowed"
	warningJobInvalidationDeferred = "job_invalidation_deferred"
)

type Problem struct {
	Type        string              `json:"type"`
	Title       string              `json:"title"`
	Status      int                 `json:"status"`
	Detail      string              `json:"detail,omitempty"`
	Code        string              `json:"code"`
	RetryAfter  int                 `json:"retryAfter,omitempty"`
	Errors      []FieldProblem      `json:"errors,omitempty"`
	Escalations []config.Escalation `json:"escalations,omitempty"`
	Fields      []string            `json:"fields,omitempty"`
	Names       []string            `json:"names,omitempty"`
	Reauth      *ReauthChallenge    `json:"reauth,omitempty"`
}

type FieldProblem struct {
	Field  string `json:"field"`
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

type ReauthChallenge struct {
	Mode        string         `json:"mode"`
	HasPassword bool           `json:"hasPassword,omitempty"`
	Providers   []ReauthOption `json:"providers,omitempty"`
}

type ReauthOption struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type ActionResult struct {
	OK         bool     `json:"ok"`
	NoticeCode string   `json:"noticeCode,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

// Console list fields use JSON arrays even when they are empty.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func uniqueStrings(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

// mapRows projects data into a response array, including [] for a nil input.
func mapRows[T, R any](items []T, project func(T) R) []R {
	rows := make([]R, len(items))
	for i, item := range items {
		rows[i] = project(item)
	}
	return rows
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// Match wrapped errors in priority order without exposing their messages.
type problemRules []struct {
	cause  error
	status int
	code   string
}

func (rules problemRules) resolve(err error, fallbackStatus int, fallbackCode string) (int, string) {
	for _, rule := range rules {
		if errors.Is(err, rule.cause) {
			return rule.status, rule.code
		}
	}
	return fallbackStatus, fallbackCode
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code string) {
	writeProblem(w, r, Problem{Status: status, Code: code})
}

func writeProblem(w http.ResponseWriter, r *http.Request, p Problem) {
	p.Type = "urn:rmcp:problem:" + p.Code
	if p.Title == "" {
		key := "error." + p.Code
		p.Title = i18n.T(i18n.FromRequest(r), key)
		if p.Title == key {
			p.Title = i18n.T(i18n.FromRequest(r), "error.http_"+strconv.Itoa(p.Status))
			if strings.HasPrefix(p.Title, "error.http_") {
				p.Title = http.StatusText(p.Status)
			}
		}
	}
	w.Header().Set("Content-Type", ProblemContentType)
	w.Header().Set("Cache-Control", "no-store")
	if p.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(p.RetryAfter))
	}
	w.WriteHeader(p.Status)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(p)
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any, rejectNullFields ...string) bool {
	return readJSONWithOptions(w, r, dst, strictjson.Options{RejectNullFields: rejectNullFields})
}

// readField requires a single non-null scalar. Match field names the same
// way as encoding/json does for the other request structs.
func readField[T string | bool](w http.ResponseWriter, r *http.Request, name string) (T, bool) {
	var fields map[string]*T
	var zero T
	if !readJSON(w, r, &fields) {
		return zero, false
	}
	for key, value := range fields {
		if len(fields) == 1 && strings.EqualFold(key, name) && value != nil {
			return *value, true
		}
	}
	writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
	return zero, false
}

func readJSONWithOptions(w http.ResponseWriter, r *http.Request, dst any, opts strictjson.Options) bool {
	err := strictjson.DecodeHTTP(w, r, dst, opts)
	if err == nil {
		return true
	}
	var problem *strictjson.Error
	if errors.As(err, &problem) {
		writeError(w, r, problem.Status, problem.Code)
	} else {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
	}
	return false
}

func isAPI(r *http.Request) bool {
	return r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")
}

// Only ServeMux's unmatched routes use this response adapter. Matched routes
// receive the original writer, including the server's streaming capabilities.
type problemMux struct{ mux *http.ServeMux }

func (m problemMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isAPI(r) {
		fallback, pattern := m.mux.Handler(r)
		if pattern == "" {
			fallback.ServeHTTP(&problemFallback{ResponseWriter: w, request: r}, r)
			return
		}
	}
	m.mux.ServeHTTP(w, r)
}

type problemFallback struct {
	http.ResponseWriter
	request *http.Request
}

func (w *problemFallback) WriteHeader(status int) {
	code := codeNotFound
	if status == http.StatusMethodNotAllowed {
		code = codeMethodNotAllowed
	}
	writeError(w.ResponseWriter, w.request, status, code)
}

func (w *problemFallback) Write(p []byte) (int, error) { return len(p), nil }
