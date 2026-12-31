package store

import (
	"context"
	"database/sql"
	"time"
)

type PasswordResetToken struct {
	TokenHash, UserID, Username, Purpose, CreatedBy string
	CreatedAt, ExpiresAt                            time.Time
}

func validateResetInput(tokenHash, userID, purpose, createdBy string, ttl time.Duration) error {
	if tokenHash == "" || userID == "" || createdBy == "" || (purpose != "activate" && purpose != "reset") || ttl < 15*time.Minute || ttl > 30*time.Minute {
		return ErrInvalid
	}
	return nil
}

func (s *Store) verifyResetCreatorTx(ctx context.Context, tx *sql.Tx, createdBy string, actor *Actor, now time.Time) error {
	if actor != nil {
		return s.verifyActorTx(ctx, tx, *actor, now, true)
	}
	var actorIsAdmin bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE user_id = $1 AND role = 'admin' AND status = 'active')`, createdBy).Scan(&actorIsAdmin); err != nil {
		return err
	}
	if !actorIsAdmin {
		return ErrInvalid
	}
	return nil
}

func insertResetTokenTx(ctx context.Context, tx *sql.Tx, tokenHash, userID, purpose, createdBy string, ttl time.Duration, now time.Time) error {
	if err := validateResetInput(tokenHash, userID, purpose, createdBy, ttl); err != nil {
		return err
	}
	var canReset bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE user_id = $1 AND status = 'active' AND username <> '')`, userID).Scan(&canReset); err != nil {
		return err
	}
	if !canReset {
		return ErrInvalid
	}
	if _, err := tx.ExecContext(ctx, `UPDATE password_reset_tokens SET used_at = $1 WHERE user_id = $2 AND used_at IS NULL`, now.UnixNano(), userID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO password_reset_tokens (token_hash, user_id, purpose, created_by, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		tokenHash, userID, purpose, createdBy, now.UnixNano(), now.Add(ttl).UnixNano())
	return err
}

// CreateUserWithActivation cannot leave a partially created user if token issuance fails.
func (s *Store) CreateUserWithActivation(ctx context.Context, user User, tokenHash, createdBy string, ttl time.Duration) (User, error) {
	return s.createUserWithActivation(ctx, user, tokenHash, createdBy, ttl, nil)
}

func (s *Store) CreateUserWithActivationForActor(ctx context.Context, user User, tokenHash string, ttl time.Duration, actor Actor) (User, error) {
	actor.Admin, actor.RequireReauth = true, true
	return s.createUserWithActivation(ctx, user, tokenHash, actor.UserID, ttl, &actor)
}

func (s *Store) createUserWithActivation(ctx context.Context, user User, tokenHash, createdBy string, ttl time.Duration, actor *Actor) (User, error) {
	if user.Username == "" || user.PasswordHash != "" || tokenHash == "" || createdBy == "" || ttl < 15*time.Minute || ttl > 30*time.Minute {
		return User{}, ErrInvalid
	}
	if user.Role == "" {
		user.Role = "user"
	}
	user.Status = "active"
	var result User
	err := s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		if err := s.verifyResetCreatorTx(ctx, tx, createdBy, actor, now); err != nil {
			return err
		}
		var err error
		result, err = insertUserTx(ctx, tx, user, now)
		if err != nil {
			return err
		}
		return insertResetTokenTx(ctx, tx, tokenHash, result.ID, "activate", createdBy, ttl, now)
	})
	if err != nil {
		return User{}, err
	}
	return result, nil
}

// IssuePasswordResetToken stores only the caller-provided SHA-256 hash and
// invalidates every previous unconsumed token for this user.
func (s *Store) IssuePasswordResetToken(ctx context.Context, tokenHash, userID, purpose, createdBy string, ttl time.Duration) error {
	return s.issuePasswordResetToken(ctx, tokenHash, userID, purpose, createdBy, ttl, nil)
}

func (s *Store) IssuePasswordResetTokenForActor(ctx context.Context, tokenHash, userID, purpose string, ttl time.Duration, actor Actor) error {
	actor.Admin, actor.RequireReauth = true, true
	return s.issuePasswordResetToken(ctx, tokenHash, userID, purpose, actor.UserID, ttl, &actor)
}

func (s *Store) issuePasswordResetToken(ctx context.Context, tokenHash, userID, purpose, createdBy string, ttl time.Duration, actor *Actor) error {
	// Issuing a new token invalidates the user's previously issued reset tokens.
	return s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		if err := s.verifyResetCreatorTx(ctx, tx, createdBy, actor, now); err != nil {
			return err
		}
		return insertResetTokenTx(ctx, tx, tokenHash, userID, purpose, createdBy, ttl, now)
	})
}

func (s *Store) ValidatePasswordResetToken(ctx context.Context, tokenHash string) (PasswordResetToken, error) {
	var token PasswordResetToken
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT t.token_hash, t.user_id, u.username, t.purpose, t.created_by, t.created_at, t.expires_at
		FROM password_reset_tokens t JOIN users u ON u.user_id = t.user_id
		WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > $2 AND u.status = 'active' AND u.username <> ''`,
		tokenHash, time.Now().UTC().UnixNano()).Scan(&token.TokenHash, &token.UserID, &token.Username, &token.Purpose, &token.CreatedBy, &created, &expires)
	if err != nil {
		return PasswordResetToken{}, onNoRows(err, ErrInvalid)
	}
	token.CreatedAt, token.ExpiresAt = time.Unix(0, created).UTC(), time.Unix(0, expires).UTC()
	return token, nil
}

// ConsumePasswordResetToken atomically consumes the token and changes only
// the Console session epoch, leaving MCP tokens untouched.
func (s *Store) ConsumePasswordResetToken(ctx context.Context, tokenHash, passwordHash string) error {
	_, err := s.ConsumePasswordResetTokenWithEpoch(ctx, tokenHash, passwordHash)
	return err
}

func (s *Store) ConsumePasswordResetTokenWithEpoch(ctx context.Context, tokenHash, passwordHash string) (int64, error) {
	if tokenHash == "" || passwordHash == "" {
		return 0, ErrInvalid
	}
	return s.updateSessionEpoch(ctx, nil, func(tx *sql.Tx, now time.Time) (int64, error) {
		var userID string
		err := tx.QueryRowContext(ctx, `UPDATE password_reset_tokens SET used_at = $1
			WHERE token_hash = $2 AND used_at IS NULL AND expires_at > $1
			AND EXISTS (SELECT 1 FROM users u WHERE u.user_id = password_reset_tokens.user_id AND u.status = 'active' AND u.username <> '')
			RETURNING user_id`, now.UnixNano(), tokenHash).Scan(&userID)
		if err != nil {
			return 0, onNoRows(err, ErrInvalid)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $1 WHERE user_id = $2`, passwordHash, userID); err != nil {
			return 0, err
		}
		return revokeUserSessionsTx(ctx, tx, userID, now)
	})
}
