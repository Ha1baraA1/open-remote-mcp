package console

import (
	"context"
	"errors"
	"net/http"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

type GuardTier uint8

const (
	TierRead GuardTier = iota + 1
	TierL3
	TierL2
	TierL1
	TierPolicy
)

const reauthConfirmHeader = "X-Console-Reauth-Confirm"

type actorKey struct{}

func (s *Server) mount(mux *http.ServeMux, route routeSpec) {
	if route.tier < TierRead || route.tier > TierPolicy {
		panic("missing Console guard for " + route.pattern)
	}
	handler := http.Handler(route.handler)
	if route.tier != TierRead {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info := r.Context().Value(requestKey{}).(requestInfo)
			confirmations := r.Header.Values(reauthConfirmHeader)
			actor := store.Actor{
				UserID: info.userID, SessionHash: info.sessionHash, ProxyUsername: info.proxyUsername,
				SessionEpoch: info.userSessionEpoch, Admin: route.admin, RequireReauth: route.tier == TierL1,
				ProxyReauthConfirmed: s.authMode == config.ConsoleAuthModeProxyHeader && len(confirmations) == 1 && confirmations[0] == "1",
			}
			if actor.RequireReauth {
				recent := actor.ProxyReauthConfirmed
				if s.authMode == "builtin" {
					recent = s.currentSudoUntil(info) != nil
				}
				if !recent {
					s.writeReauthRequired(w, r)
					return
				}
			}
			route.handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, actor)))
		})
	}
	if route.admin {
		handler = s.requireAdmin(handler)
	}
	mux.HandleFunc(route.pattern, func(w http.ResponseWriter, r *http.Request) {
		if s.protectAPIWrite(w, r) {
			handler.ServeHTTP(w, r)
		}
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := r.Context().Value(requestKey{}).(requestInfo)
		if !ok || info.role != "admin" {
			writeConsoleForbidden(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) actor(r *http.Request) store.Actor {
	return r.Context().Value(actorKey{}).(store.Actor)
}

func (s *Server) writeActorError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, store.ErrReauthRequired):
		s.writeReauthRequired(w, r)
	case errors.Is(err, store.ErrForbidden):
		writeError(w, r, http.StatusForbidden, codeForbidden)
	default:
		return false
	}
	return true
}

func (s *Server) writeReauthRequired(w http.ResponseWriter, r *http.Request) {
	challenge := &ReauthChallenge{Mode: s.authMode}
	if s.authMode == "builtin" {
		info := r.Context().Value(requestKey{}).(requestInfo)
		challenge.HasPassword = info.hasPassword
		if s.oidc != nil {
			providers, err := s.reauthProviders(r.Context(), info.userID)
			if err != nil {
				s.log.ErrorContext(r.Context(), "console reauthentication options unavailable")
			} else {
				challenge.Providers = providers
			}
		}
	}
	writeProblem(w, r, Problem{Status: http.StatusForbidden, Code: codeReauthRequired, Reauth: challenge})
}

func (s *Server) reauthProviders(ctx context.Context, userID string) ([]ReauthOption, error) {
	providers, err := s.oidc.ListForConsole(ctx)
	if err != nil {
		return nil, err
	}
	if len(providers) == 0 {
		return nil, nil
	}
	identities, err := s.db.ListOIDCIdentities(ctx, userID)
	if err != nil {
		return nil, err
	}
	var options []ReauthOption
	for _, p := range providers {
		for _, identity := range identities {
			if identity.ProviderID == p.ID && identity.Issuer == p.Issuer {
				options = append(options, ReauthOption{ID: p.ID, DisplayName: p.DisplayName})
				break
			}
		}
	}
	return options, nil
}

func (s *Server) checkOrigin(r *http.Request) bool {
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) > 0 && (len(sites) != 1 || sites[0] != "same-origin" && sites[0] != "none") {
		return false
	}
	origins := r.Header.Values("Origin")
	return len(origins) == 1 && config.BrowserOriginsEqual(origins[0], s.cfg.Origin)
}

func (s *Server) protectAPIWrite(w http.ResponseWriter, r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if !s.checkOrigin(r) {
		s.auditError(w, r, "request.validate", "denied", http.StatusForbidden, "forbidden_origin")
		return false
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		if err := strictjson.CheckContentType(r); err != nil {
			writeError(w, r, err.Status, err.Code)
			return false
		}
	case http.MethodDelete:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return false
		}
	}
	return true
}
