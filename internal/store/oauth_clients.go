package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"
)

const clientColumns = `client_id, client_secret_hash, client_name, redirect_uris,
	token_endpoint_auth_method, grant_types, is_static, created_at, first_authorized_at, last_used_at`

func scanClient(row scanner) (Client, error) {
	return scanClientWithMetadata(row)
}

func scanClientWithMetadata(row scanner, extra ...any) (Client, error) {
	var c Client
	var redirects, grants []byte
	var created int64
	var first, last sql.NullInt64
	fields := []any{&c.ID, &c.SecretHash, &c.Name, &redirects, &c.AuthMethod, &grants, &c.Static, &created, &first, &last}
	if err := row.Scan(append(fields, extra...)...); err != nil {
		return c, err
	}
	if err := json.Unmarshal(redirects, &c.RedirectURIs); err != nil {
		return c, err
	}
	if err := json.Unmarshal(grants, &c.GrantTypes); err != nil {
		return c, err
	}
	c.CreatedAt = time.Unix(0, created).UTC()
	c.FirstAuthorizedAt, c.LastUsedAt = optionalTime(first), optionalTime(last)
	return c, nil
}

func (s *Store) Client(ctx context.Context, id string) (Client, error) {
	c, err := scanClient(s.db.QueryRowContext(ctx, `SELECT `+clientColumns+` FROM oauth_clients WHERE client_id = $1 AND revoked_at IS NULL`, id))
	return c, onNoRows(err, ErrInvalid)
}

// Lock the parent before changing rows that cascade on client deletion.
func (s *Store) lockOAuthClient(ctx context.Context, tx *sql.Tx, id string) error {
	query := `SELECT 1 FROM oauth_clients WHERE client_id = $1 AND revoked_at IS NULL FOR KEY SHARE`
	var exists int
	err := tx.QueryRowContext(ctx, query, id).Scan(&exists)
	return onNoRows(err, ErrInvalid)
}

func (s *Store) Clients(ctx context.Context) ([]Client, error) {
	return appendRows(ctx, s.db, []Client{}, scanClient, `SELECT `+clientColumns+` FROM oauth_clients WHERE revoked_at IS NULL ORDER BY client_id`)
}

// ClientNamesByIDs resolves readable names for OAuth clients, including revoked clients referenced by historical jobs.
func (s *Store) ClientNamesByIDs(ctx context.Context, ids []string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `SELECT client_id, client_name FROM oauth_clients WHERE client_id IN `+placeholderTuple(1, len(ids)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		if name != "" {
			out[id] = name
		}
	}
	return out, rows.Err()
}

const activeDCRClient = `c.is_static = FALSE AND c.revoked_at IS NULL
	AND NOT EXISTS (SELECT 1 FROM oauth_cimd_metadata m WHERE m.client_id = c.client_id)`

const noPendingAuthorization = `NOT EXISTS (
		SELECT 1 FROM oauth_auth_flows f WHERE f.client_id = c.client_id AND f.expires_at > $1)
	AND NOT EXISTS (
		SELECT 1 FROM oauth_auth_codes a WHERE a.client_id = c.client_id AND a.used_at IS NULL AND a.expires_at > $1)`

// Register enforces the dynamic-client limit within the insertion transaction.
func (s *Store) Register(ctx context.Context, c Client, max int) error {
	if c.ID == "" || c.Static {
		return ErrInvalid
	}
	if max <= 0 {
		return ErrLimit
	}
	redirects, grants := stringListJSON(c.RedirectURIs), stringListJSON(c.GrantTypes)
	// Fence new flows, code exchanges and refreshes while reclaiming slots.
	plan := txPlan{Locks: []lockReq{{lockAuthzGate, modeExclusive}, {lockClientCap, modeExclusive}}}
	return s.update(ctx, plan, func(tx *sql.Tx, now time.Time) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_clients c WHERE `+activeDCRClient).Scan(&count); err != nil {
			return err
		}
		if count >= max {
			if err := reclaimDCRClientsTx(ctx, tx, now, count-max+1); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO oauth_clients (`+clientColumns+`) VALUES ($1,$2,$3,$4,$5,$6,FALSE,$7,NULL,NULL)`,
			c.ID, c.SecretHash, c.Name, redirects, c.AuthMethod, grants, now.UnixNano())
		return err
	})
}

func reclaimDCRClientsTx(ctx context.Context, tx *sql.Tx, now time.Time, needed int) error {
	// A job accepted before token expiry still needs its client at result commit.
	n, err := rowsAffected(tx.ExecContext(ctx, `UPDATE oauth_clients SET revoked_at = $1 WHERE client_id IN (
		SELECT c.client_id FROM oauth_clients c WHERE `+activeDCRClient+`
			AND COALESCE(c.last_used_at, c.first_authorized_at, c.created_at) <= $2
			AND `+noPendingAuthorization+`
			AND NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = c.client_id
				AND g.revoked_at IS NULL AND (g.refresh_expires_at > $1 OR g.access_valid_until > $1))
			AND NOT EXISTS (SELECT 1 FROM tool_jobs j WHERE j.auth_type = 'oauth' AND j.client_id = c.client_id
				AND j.status IN (`+activeJobStatuses+`))
		ORDER BY COALESCE(c.last_used_at, c.first_authorized_at, c.created_at), c.client_id LIMIT $3)`,
		now.UnixNano(), now.Add(-unusedClientTTL).UnixNano(), needed))
	if err == nil && n < int64(needed) {
		return ErrLimit
	}
	return err
}

func cleanupUnusedClientsTx(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM oauth_clients AS c
		WHERE c.is_static = FALSE AND c.first_authorized_at IS NULL AND c.created_at <= $2
		AND `+noPendingAuthorization, now.UnixNano(), now.Add(-unusedClientTTL).UnixNano())
	return err
}

func invalidateClientAuthorizations(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	for _, query := range []string{
		`DELETE FROM oauth_auth_flows WHERE client_id = $1`,
		`DELETE FROM oauth_auth_codes WHERE client_id = $1`,
	} {
		if _, err := tx.ExecContext(ctx, query, id); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE oauth_grants SET revoked_at = $1 WHERE client_id = $2 AND revoked_at IS NULL`, now.UnixNano(), id)
	return err
}

func equalClientValues(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// SyncStatic makes the configured static clients authoritative, without ever
// replacing a dynamically registered client with the same ID.
func (s *Store) SyncStatic(ctx context.Context, clients []Client) error {
	desired := make(map[string]Client, len(clients))
	for _, c := range clients {
		if c.ID == "" {
			return ErrInvalid
		}
		if _, exists := desired[c.ID]; exists {
			return ErrInvalid
		}
		desired[c.ID] = c
	}
	return s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		existing, err := appendRows(ctx, tx, nil, scanClient, `SELECT `+clientColumns+` FROM oauth_clients WHERE is_static = TRUE AND revoked_at IS NULL`)
		if err != nil {
			return err
		}
		for _, old := range existing {
			c, keep := desired[old.ID]
			if keep && old.SecretHash == c.SecretHash && old.AuthMethod == c.AuthMethod &&
				equalClientValues(old.RedirectURIs, c.RedirectURIs) && equalClientValues(old.GrantTypes, c.GrantTypes) {
				continue
			}
			if err := invalidateClientAuthorizations(ctx, tx, old.ID, now); err != nil {
				return err
			}
			if !keep {
				if _, err := tx.ExecContext(ctx, `UPDATE oauth_clients SET revoked_at = $1 WHERE client_id = $2 AND is_static = TRUE`, now.UnixNano(), old.ID); err != nil {
					return err
				}
			}
		}
		for _, c := range clients {
			redirects, grants := stringListJSON(c.RedirectURIs), stringListJSON(c.GrantTypes)
			res, err := tx.ExecContext(ctx, `INSERT INTO oauth_clients (`+clientColumns+`) VALUES ($1,$2,$3,$4,$5,$6,TRUE,$7,NULL,NULL)
				ON CONFLICT (client_id) DO UPDATE SET client_secret_hash = excluded.client_secret_hash,
				client_name = excluded.client_name, redirect_uris = excluded.redirect_uris,
				token_endpoint_auth_method = excluded.token_endpoint_auth_method, grant_types = excluded.grant_types,
				revoked_at = NULL WHERE oauth_clients.is_static = TRUE`,
				c.ID, c.SecretHash, c.Name, redirects, c.AuthMethod, grants, now.UnixNano())
			if err := changedOne(res, err); err != nil {
				return err
			}
		}
		return nil
	})
}
