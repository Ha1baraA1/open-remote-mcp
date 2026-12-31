//go:build linux && !android

package hub

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
)

type jobInvalidator interface {
	Invalidate(context.Context, string, string) error
}

const readinessDBTimeout = 2 * time.Second

type adminDeps struct {
	Ready         *atomic.Bool
	ObserveDBPing func(error)
	DB            interface {
		Ping(context.Context) error
		SetPausedWithJobs(context.Context, bool, func()) ([]store.Job, error)
		RevokeAllWithImpact(context.Context) (store.TokenRevocation, error)
	}
	Approvals interface {
		CancelAll()
		CancelRevoked(store.TokenRevocation)
	}
	Jobs interface {
		InvalidateSnapshots(context.Context, []store.Job) error
		Wake()
	}
	PATClearer interface{ ClearPATSecrets(store.TokenRevocation) }
	Events     interface{ PublishAll(eventstream.Event) }
	Metrics    http.Handler
	Token      string
	Log        *slog.Logger
}

func invalidateJobs(ctx context.Context, service jobInvalidator, grantID string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return service.Invalidate(ctx, grantID, "")
}

func adminHandler(d adminDeps) http.Handler {
	probes := http.NewServeMux()
	probes.Handle("/healthz", probe(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})))
	probes.Handle("/readyz", probe(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !d.Ready.Load() {
			http.Error(w, "draining", http.StatusServiceUnavailable)
			return
		}
		// A probe client's cancellation does not establish database health.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), readinessDBTimeout)
		defer cancel()
		err := d.DB.Ping(ctx)
		if d.ObserveDBPing != nil {
			d.ObserveDBPing(err)
		}
		if !d.Ready.Load() {
			http.Error(w, "draining", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			http.Error(w, "db_unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})))
	probes.Handle("/metrics", probe(d.Metrics))

	want := sha256.Sum256([]byte(d.Token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path != "/admin" && !strings.HasPrefix(path, "/admin/") {
			probes.ServeHTTP(w, r)
			return
		}

		if browserAdminRequest(r) {
			writeAdminProblem(w, http.StatusForbidden, "forbidden_browser_request")
			return
		}
		action := "admin.pause"
		switch path {
		case "/admin/pause", "/admin/resume":
		case "/admin/revoke-all":
			action = "admin.revoke_all"
		default:
			writeAdminProblem(w, http.StatusNotFound, "not_found")
			return
		}
		if !validAdminToken(r, want) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeAdminProblem(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		ctx, span := telemetry.Start(r.Context(), action)
		defer span.End()
		if r.Method != http.MethodPost {
			d.audit(ctx, action, "error", "method_not_allowed")
			w.Header().Set("Allow", http.MethodPost)
			writeAdminProblem(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if !emptyAdminBody(r) {
			d.audit(ctx, action, "error", "invalid_request")
			writeAdminProblem(w, http.StatusBadRequest, "invalid_request")
			return
		}

		result := adminResult{OK: true}
		var err error
		var snapshots []store.Job
		var impact store.TokenRevocation
		paused := path == "/admin/pause"
		revoked := path == "/admin/revoke-all"
		if revoked {
			impact, err = d.DB.RevokeAllWithImpact(ctx)
			snapshots = impact.Jobs
			result.Status = "revoked"
		} else {
			snapshots, err = d.DB.SetPausedWithJobs(ctx, paused, d.Approvals.CancelAll)
			result.Paused = &paused
		}
		if err != nil {
			d.audit(ctx, action, "error", "store_unavailable")
			writeAdminProblem(w, http.StatusServiceUnavailable, "store_unavailable")
			return
		}
		if revoked {
			d.PATClearer.ClearPATSecrets(impact)
			d.Approvals.CancelRevoked(impact)
		}
		if paused || revoked {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			err := d.Jobs.InvalidateSnapshots(cleanupCtx, snapshots)
			cancel()
			if err != nil {
				const warning = "job_invalidation_deferred"
				d.audit(ctx, action, "error", warning)
				d.Jobs.Wake()
				result.Warnings = []string{warning}
			}
		}
		d.Events.PublishAll(eventstream.Event{Name: "resync", Data: json.RawMessage(`{}`)})
		if result.Paused != nil {
			d.audit(ctx, action, "ok", "", "paused", paused)
		} else {
			d.audit(ctx, action, "ok", "")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(result)
	})
}

func probe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type adminResult struct {
	OK       bool     `json:"ok"`
	Paused   *bool    `json:"paused,omitempty"`
	Status   string   `json:"status,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

func browserAdminRequest(r *http.Request) bool {
	if len(r.Header.Values("Origin")) != 0 {
		return true
	}
	for _, value := range r.Header.Values("Sec-Fetch-Site") {
		if value != "" {
			return true
		}
	}
	return false
}

func validAdminToken(r *http.Request, want [sha256.Size]byte) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	token = strings.TrimLeft(token, " ")
	got := sha256.Sum256([]byte(token))
	return token != "" && subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func emptyAdminBody(r *http.Request) bool {
	if r.ContentLength > 0 {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	var oneByte [1]byte
	_, err := io.ReadFull(r.Body, oneByte[:])
	return err == io.EOF
}

func writeAdminProblem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", console.ProblemContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(console.Problem{
		Type: "urn:rmcp:problem:" + code, Title: http.StatusText(status), Status: status, Code: code,
	})
}

func (d adminDeps) audit(ctx context.Context, action, outcome, code string, fields ...any) {
	attrs := []any{"event", "audit", "audit_type", action, "outcome", outcome, "user_id", "admin_token", "auth_type", "admin_token"}
	if code != "" {
		attrs = append(attrs, "error_code", code)
	}
	attrs = append(attrs, fields...)
	if outcome == "error" {
		d.Log.ErrorContext(ctx, "admin action failed", attrs...)
		return
	}
	d.Log.InfoContext(ctx, "admin action completed", attrs...)
}
