package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
)

// ErrCIMDChanged indicates that another request changed the client during discovery.
var ErrCIMDChanged = errors.New("CIMD client changed during metadata discovery")

// CIMDCache describes the freshness of a saved client metadata document.
// Statically configured and DCR clients have a zero revision.
type CIMDCache struct {
	ExpiresAt time.Time
	Revision  int64
}

// ClientForResolution distinguishes an unknown ID from a revoked client, whose
// existing registration still owns the ID.
func (s *Store) ClientForResolution(ctx context.Context, id string) (Client, CIMDCache, error) {
	return clientForResolution(ctx, s.db, id)
}

func clientForResolution(ctx context.Context, db rowQueryer, id string) (Client, CIMDCache, error) {
	var revokedAt, expiresAt, revision sql.NullInt64
	row := db.QueryRowContext(ctx, `SELECT `+clientColumns+`, revoked_at, expires_at, revision
		FROM oauth_clients LEFT JOIN oauth_cimd_metadata USING (client_id) WHERE client_id = $1`, id)
	client, err := scanClientWithMetadata(row, &revokedAt, &expiresAt, &revision)
	if err != nil {
		return Client{}, CIMDCache{}, onNoRows(err, ErrNotFound)
	}
	if revokedAt.Valid {
		return Client{}, CIMDCache{}, ErrInvalid
	}
	cache := CIMDCache{Revision: revision.Int64}
	if expiresAt.Valid {
		cache.ExpiresAt = time.Unix(0, expiresAt.Int64).UTC()
	}
	return client, cache, nil
}

// SaveCIMDClient records a validated metadata document under its URL. A zero
// revision claims an unused ID, and refreshes require the previously read revision.
func (s *Store) SaveCIMDClient(ctx context.Context, client Client, expiresAt time.Time, revision int64) error {
	scheme, _, hasAuthority := strings.Cut(client.ID, "://")
	if !hasAuthority || !strings.EqualFold(scheme, "https") || len(client.ID) > 2048 || client.Name == "" ||
		client.Static || client.SecretHash != "" || client.AuthMethod != "none" || len(client.RedirectURIs) == 0 ||
		!slices.Contains(client.GrantTypes, "authorization_code") || revision < 0 || revision == math.MaxInt64 {
		return ErrInvalid
	}
	redirects, grants := stringListJSON(client.RedirectURIs), stringListJSON(client.GrantTypes)
	var expires int64
	if !expiresAt.IsZero() {
		expires = max(0, expiresAt.UnixNano())
	}
	return s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		nextRevision := max(now.UnixNano(), revision+1)
		if revision == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO oauth_clients (`+clientColumns+`)
				VALUES ($1,'',$2,$3,$4,$5,FALSE,$6,NULL,NULL) ON CONFLICT (client_id) DO NOTHING`,
				client.ID, client.Name, redirects, client.AuthMethod, grants, now.UnixNano())
			if err := changedCIMDRow(res, err); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO oauth_cimd_metadata (client_id, expires_at, revision) VALUES ($1,$2,$3)`,
				client.ID, expires, nextRevision)
			return err
		}

		if err := lockCIMDClient(ctx, s, tx, client.ID); err != nil {
			return err
		}
		old, cache, err := clientForResolution(ctx, tx, client.ID)
		if err != nil {
			return err
		}
		if cache.Revision != revision {
			return ErrCIMDChanged
		}
		authorizationChanged := !equalClientValues(old.RedirectURIs, client.RedirectURIs) || !equalClientValues(old.GrantTypes, client.GrantTypes)
		if authorizationChanged {
			if err := invalidateClientAuthorizations(ctx, tx, client.ID, now); err != nil {
				return err
			}
		}
		if authorizationChanged || old.Name != client.Name {
			if _, err := tx.ExecContext(ctx, `UPDATE oauth_clients SET client_name = $1, redirect_uris = $2, grant_types = $3
				WHERE client_id = $4`, client.Name, redirects, grants, client.ID); err != nil {
				return err
			}
		}
		return changedCIMDRow(tx.ExecContext(ctx, `UPDATE oauth_cimd_metadata SET expires_at = $1, revision = $2
			WHERE client_id = $3 AND revision = $4`, expires, nextRevision, client.ID, revision))
	})
}

// InvalidateCIMDClient expires a mismatched document and invalidates the client's
// outstanding authorizations if they still refer to the observed revision.
func (s *Store) InvalidateCIMDClient(ctx context.Context, id string, revision int64) error {
	if id == "" || revision <= 0 || revision == math.MaxInt64 {
		return ErrInvalid
	}
	return s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		if err := lockCIMDClient(ctx, s, tx, id); err != nil {
			return err
		}
		nextRevision := max(now.UnixNano(), revision+1)
		if err := changedCIMDRow(tx.ExecContext(ctx, `UPDATE oauth_cimd_metadata SET expires_at = 0, revision = $1
			WHERE client_id = $2 AND revision = $3`, nextRevision, id, revision)); err != nil {
			return err
		}
		// A request that already resolved the previous snapshot must not be able to save a flow.
		if _, err := tx.ExecContext(ctx, `UPDATE oauth_clients SET redirect_uris = '[]', grant_types = '[]' WHERE client_id = $1`, id); err != nil {
			return err
		}
		return invalidateClientAuthorizations(ctx, tx, id, now)
	})
}

func lockCIMDClient(ctx context.Context, s *Store, tx *sql.Tx, id string) error {
	err := s.lockOAuthClient(ctx, tx, id)
	if errors.Is(err, ErrInvalid) {
		return ErrCIMDChanged
	}
	return err
}

func changedCIMDRow(res sql.Result, err error) error {
	err = changedOne(res, err)
	if errors.Is(err, ErrInvalid) {
		return ErrCIMDChanged
	}
	return err
}
