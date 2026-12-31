package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
)

// RecoverAdminPassword is for the local operator CLI. It restores credentials
// only for an existing active administrator in builtin Console mode.
func (s *Store) RecoverAdminPassword(ctx context.Context, userID, username, passwordHash string) error {
	if s.proxyLoginEnabled() || userID == "" {
		return ErrInvalid
	}
	if _, err := config.ParsePasswordHash(passwordHash); err != nil {
		return ErrInvalid
	}
	_, err := s.updateSessionEpoch(ctx, nil, func(tx *sql.Tx, now time.Time) (int64, error) {
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE user_id=$1 AND role='admin' AND status='active'`, userID))
		if err != nil {
			return 0, err
		}
		name := username
		if name == "" {
			name = u.Username
		}
		normalized, err := config.NormalizeUsername(name)
		if err != nil {
			return 0, ErrInvalid
		}
		if u.Username != "" {
			name = u.Username
		}
		epoch, err := setLocalCredentialsTx(ctx, tx, now, u, name, normalized, passwordHash)
		if err == ErrConflict {
			// The local recovery CLI treats missing and occupied names alike.
			return 0, ErrInvalid
		}
		return epoch, err
	})
	return err
}
