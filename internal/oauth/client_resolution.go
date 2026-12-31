package oauth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

type clientResolution struct {
	client             store.Client
	initialCacheExpiry time.Time // Nonzero when a new client still needs to be saved.
}

func clientError(w http.ResponseWriter, err error, challenge bool) {
	badMetadata := errors.Is(err, errCIMDInvalid) || errors.Is(err, errCIMDIDMismatch)
	badRequest := errors.Is(err, store.ErrInvalid) || errors.Is(err, store.ErrNotFound)
	switch {
	case errors.Is(err, errCIMDUnavailable):
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
	case challenge && (badMetadata || badRequest):
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
		oauthError(w, http.StatusUnauthorized, "invalid_client")
	case badMetadata:
		oauthError(w, http.StatusBadRequest, "invalid_client")
	case badRequest:
		oauthError(w, http.StatusBadRequest, "invalid_request")
	default:
		oauthError(w, http.StatusInternalServerError, "server_error")
	}
}

// Authorization can discover a new client. Token requests resolve existing clients.
func (s *Server) resolveClient(ctx context.Context, id, authorizationRedirect string) (clientResolution, error) {
	if !validCIMDClientID(id) {
		client, err := s.db.Client(ctx, id)
		return clientResolution{client: client}, err
	}
	for range 2 {
		client, cached, err := s.db.ClientForResolution(ctx, id)
		if err == nil && (cached.Revision == 0 || time.Now().Before(cached.ExpiresAt)) {
			return clientResolution{client: client}, nil
		}
		missing := errors.Is(err, store.ErrNotFound)
		if err != nil && !missing {
			return clientResolution{}, err
		}
		if missing && !s.ValidRedirectURI(authorizationRedirect) {
			return clientResolution{}, store.ErrInvalid
		}

		client, expiresAt, err := fetchCIMDMetadata(ctx, s.cimdHTTP, id)
		if err != nil {
			if errors.Is(err, errCIMDIDMismatch) && cached.Revision != 0 {
				invalidateErr := s.db.InvalidateCIMDClient(ctx, id, cached.Revision)
				if errors.Is(invalidateErr, store.ErrCIMDChanged) {
					continue
				}
				if invalidateErr != nil {
					return clientResolution{}, invalidateErr
				}
			}
			return clientResolution{}, err
		}
		if missing {
			return clientResolution{client: client, initialCacheExpiry: expiresAt}, nil
		}
		if err := s.db.SaveCIMDClient(ctx, client, expiresAt, cached.Revision); err != nil {
			if errors.Is(err, store.ErrCIMDChanged) {
				continue
			}
			return clientResolution{}, err
		}
		return clientResolution{client: client}, nil
	}
	return clientResolution{}, errCIMDUnavailable
}
