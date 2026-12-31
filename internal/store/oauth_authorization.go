package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

const flowColumns = `id, client_id, redirect_uri, state, code_challenge, scope, resource,
	binding_hash, COALESCE(oidc_nonce,''), COALESCE(user_id,''), user_email,
	COALESCE(consent_csrf_hash,''), COALESCE(oidc_provider_id,''), oidc_provider_version,
	password_attempts, COALESCE(user_epoch,0), phase, revision`

const activeFlowClient = `EXISTS (SELECT 1 FROM oauth_clients
	WHERE client_id = oauth_auth_flows.client_id AND revoked_at IS NULL)`

const flowCAS = `id = $1 AND binding_hash = $2 AND phase = $3 AND revision = $4 AND expires_at > $5`

const oidcCallbackCAS = flowCAS + ` AND oidc_provider_id = $6 AND oidc_state_hash = $7
	AND EXISTS (SELECT 1 FROM oidc_providers p WHERE p.provider_id = $6 AND p.enabled = TRUE
		AND p.enabled_for_oauth = TRUE AND p.config_version = oauth_auth_flows.oidc_provider_version)`

func flowCASArgs(f Flow, bindingHash string, now time.Time) []any {
	return []any{f.ID, bindingHash, f.Phase, f.Revision, now.UnixNano()}
}

func scanFlow(row scanner) (Flow, error) {
	var f Flow
	err := row.Scan(&f.ID, &f.ClientID, &f.RedirectURI, &f.State, &f.Challenge, &f.Scope, &f.Resource,
		&f.BindingHash, &f.Nonce, &f.UserID, &f.Email, &f.ConsentHash,
		&f.OIDCProviderID, &f.OIDCProviderVersion, &f.PasswordAttempts, &f.UserEpoch, &f.Phase, &f.Revision)
	return f, onNoRows(err, ErrInvalid)
}

// MatchesRedirectURI checks the registered URI. RFC 8252 HTTP loopback IP
// redirects may vary the port while keeping all other URI bytes the same.
func (c Client) MatchesRedirectURI(raw string) bool {
	if slices.Contains(c.RedirectURIs, raw) {
		return true
	}
	withoutPort := loopbackRedirectWithoutPort(raw)
	if withoutPort == "" {
		return false
	}
	for _, registered := range c.RedirectURIs {
		if loopbackRedirectWithoutPort(registered) == withoutPort {
			return true
		}
	}
	return false
}

func loopbackRedirectWithoutPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || strings.Contains(raw, "#") {
		return ""
	}
	var host string
	switch u.Hostname() {
	case "127.0.0.1":
		host = "127.0.0.1"
	case "::1":
		host = "[::1]"
	default:
		return ""
	}
	if u.Host == host {
		return raw
	}
	port := u.Port()
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || u.Host != host+":"+port {
		return ""
	}
	// Strip only the raw authority port, preserving the scheme spelling and
	// the exact path and query encoding, including a trailing question mark.
	const authorityStart = len("http://")
	if len(raw) <= authorityStart || !strings.HasPrefix(raw[authorityStart:], u.Host) {
		return ""
	}
	return raw[:authorityStart+len(host)] + raw[authorityStart+len(u.Host):]
}

func (s *Store) SaveFlow(ctx context.Context, f Flow) error {
	if f.ID == "" || f.ClientID == "" || f.RedirectURI == "" || f.Challenge == "" ||
		f.Resource == "" || f.BindingHash == "" {
		return ErrInvalid
	}
	return s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		query := `SELECT ` + clientColumns + ` FROM oauth_clients WHERE client_id = $1 AND revoked_at IS NULL FOR KEY SHARE`
		c, err := scanClient(tx.QueryRowContext(ctx, query, f.ClientID))
		if err != nil {
			return onNoRows(err, ErrInvalid)
		}
		if !c.MatchesRedirectURI(f.RedirectURI) {
			return ErrInvalid
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO oauth_auth_flows
			(id, client_id, redirect_uri, state, code_challenge, scope, resource,
			binding_hash, phase, created_at, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'login',$9,$10)`,
			f.ID, f.ClientID, f.RedirectURI, f.State, f.Challenge, f.Scope, f.Resource,
			f.BindingHash, now.UnixNano(), now.Add(flowTTL).UnixNano())
		return err
	})
}

func (s *Store) FlowByState(ctx context.Context, state string) (Flow, error) {
	if state == "" {
		return Flow{}, ErrInvalid
	}
	var flow Flow
	err := s.view(ctx, func(q readTx) error {
		var err error
		flow, err = scanFlow(q.QueryRowContext(ctx, `SELECT `+flowColumns+` FROM oauth_auth_flows
			WHERE oidc_state_hash = $1 AND phase = 'oidc_redirected' AND expires_at > $2
			AND `+activeFlowClient, oidcStateHash(state), time.Now().UTC().UnixNano()))
		return err
	})
	return flow, err
}

// FlowByID requires the browser binding and the current user and client state.
func (s *Store) FlowByID(ctx context.Context, id, bindingHash string) (Flow, error) {
	if id == "" || bindingHash == "" {
		return Flow{}, ErrInvalid
	}
	var flow Flow
	err := s.view(ctx, func(q readTx) error {
		var err error
		flow, err = findOAuthFlow(ctx, q, id, bindingHash, time.Now().UTC())
		return err
	})
	return flow, err
}

func findOAuthFlow(ctx context.Context, q readTx, id, bindingHash string, now time.Time) (Flow, error) {
	return scanFlow(q.QueryRowContext(ctx, `SELECT `+flowColumns+` FROM oauth_auth_flows
		WHERE id = $1 AND binding_hash = $2 AND expires_at > $3 AND `+activeFlowClient+`
		AND (user_id IS NULL OR EXISTS (SELECT 1 FROM users
			WHERE user_id = oauth_auth_flows.user_id AND status = 'active' AND token_epoch = oauth_auth_flows.user_epoch))`,
		id, bindingHash, now.UnixNano()))
}

func (s *Store) updateOAuthFlow(ctx context.Context, id, bindingHash string, phase FlowPhase, apply func(*sql.Tx, Flow, time.Time) error) error {
	if id == "" || bindingHash == "" {
		return ErrInvalid
	}
	return s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		f, err := findOAuthFlow(ctx, tx, id, bindingHash, now)
		if err != nil {
			return err
		}
		if f.Phase != phase {
			return ErrInvalid
		}
		return apply(tx, f, now)
	})
}

func loginPhase(phase FlowPhase) bool {
	return phase == FlowLogin || phase == FlowOIDCReserved || phase == FlowOIDCRedirected || phase == FlowOIDCCallback
}

// BeginPasswordAttempt reserves one of the flow's five attempts. Switching
// methods clears the previous OIDC attempt in the same revision change.
func (s *Store) BeginPasswordAttempt(ctx context.Context, observed Flow, bindingHash string) (int, error) {
	if observed.ID == "" || bindingHash == "" || !loginPhase(observed.Phase) {
		return 0, ErrInvalid
	}
	var attempt int
	err := s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		err := tx.QueryRowContext(ctx, `UPDATE oauth_auth_flows SET phase = 'login', revision = revision + 1,
			password_attempts = password_attempts + 1, oidc_state_hash = NULL, oidc_nonce = NULL,
			oidc_provider_id = NULL, oidc_provider_version = 0, callback_claim_hash = NULL
			WHERE `+flowCAS+` AND password_attempts < 5 AND `+activeFlowClient+`
			RETURNING password_attempts`, flowCASArgs(observed, bindingHash, now)...).Scan(&attempt)
		return onNoRows(err, ErrInvalid)
	})
	return attempt, err
}

// FailPasswordAttempt invalidates a flow after its fifth failure.
func (s *Store) FailPasswordAttempt(ctx context.Context, id, bindingHash string, attempt int) error {
	if id == "" || bindingHash == "" || attempt < 1 || attempt > 5 {
		return ErrInvalid
	}
	if attempt != 5 {
		return nil
	}
	return s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		f, err := findOAuthFlow(ctx, tx, id, bindingHash, now)
		if errors.Is(err, ErrInvalid) {
			return nil
		}
		if err != nil || f.Phase != FlowLogin || f.PasswordAttempts != attempt {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM oauth_auth_flows WHERE `+flowCAS+`
			AND password_attempts = $6`, append(flowCASArgs(f, bindingHash, now), attempt)...)
		return err
	})
}

// ReserveOAuthOIDCFlow records an attempt before discovery. It can replace
// an unfinished login method only if the observed revision remains current.
func (s *Store) ReserveOAuthOIDCFlow(ctx context.Context, observed Flow, bindingHash, providerID, state, nonce string) error {
	if observed.ID == "" || bindingHash == "" || providerID == "" || state == "" || nonce == "" || !loginPhase(observed.Phase) {
		return ErrInvalid
	}
	return s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		return changedOne(tx.ExecContext(ctx, `UPDATE oauth_auth_flows SET phase = 'oidc_reserved', revision = revision + 1,
			oidc_provider_id = $6, oidc_state_hash = $7, oidc_nonce = $8, oidc_provider_version = 0, callback_claim_hash = NULL
			WHERE `+flowCAS+` AND password_attempts < 5 AND `+activeFlowClient+`
			AND EXISTS (SELECT 1 FROM oidc_providers WHERE provider_id = $6 AND enabled = TRUE AND enabled_for_oauth = TRUE)`,
			append(flowCASArgs(observed, bindingHash, now), providerID, oidcStateHash(state), nonce)...))
	})
}

// StartOIDCFlow finalizes the reservation with the provider version used by discovery.
func (s *Store) StartOIDCFlow(ctx context.Context, id, bindingHash, providerID, state, nonce string, configVersion int64) (Flow, error) {
	if providerID == "" || state == "" || nonce == "" || configVersion <= 0 {
		return Flow{}, ErrInvalid
	}
	var flow Flow
	err := s.updateOAuthFlow(ctx, id, bindingHash, FlowOIDCReserved, func(tx *sql.Tx, f Flow, now time.Time) error {
		var err error
		flow, err = scanFlow(tx.QueryRowContext(ctx, `UPDATE oauth_auth_flows SET phase = 'oidc_redirected',
			revision = revision + 1, oidc_provider_version = $9 WHERE `+flowCAS+`
			AND oidc_provider_id = $6 AND oidc_state_hash = $7 AND oidc_nonce = $8
			AND EXISTS (SELECT 1 FROM oidc_providers WHERE provider_id = $6 AND enabled = TRUE
				AND enabled_for_oauth = TRUE AND config_version = $9)
			RETURNING `+flowColumns,
			append(flowCASArgs(f, bindingHash, now), providerID, oidcStateHash(state), nonce, configVersion)...))
		return err
	})
	return flow, err
}

func oidcStateHash(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

func oidcCallbackClaimHash(claim, providerID string, version int64) string {
	sum := sha256.Sum256([]byte("oauth oidc callback\x00" + claim + "\x00" + providerID + "\x00" + strconv.FormatInt(version, 10)))
	return hex.EncodeToString(sum[:])
}

// ConsumeOAuthOIDCFlow clears the hashed state before upstream code exchange
// and records a completion claim separate from the consent CSRF token.
func (s *Store) ConsumeOAuthOIDCFlow(ctx context.Context, id, state, providerID, bindingHash, claim string) (Flow, error) {
	if state == "" || providerID == "" || claim == "" {
		return Flow{}, ErrInvalid
	}
	var flow Flow
	err := s.updateOAuthFlow(ctx, id, bindingHash, FlowOIDCRedirected, func(tx *sql.Tx, f Flow, now time.Time) error {
		var err error
		flow, err = scanFlow(tx.QueryRowContext(ctx, `UPDATE oauth_auth_flows SET phase = 'oidc_callback',
			revision = revision + 1, oidc_state_hash = NULL, callback_claim_hash = $8
			WHERE `+oidcCallbackCAS+` RETURNING `+flowColumns,
			append(flowCASArgs(f, bindingHash, now), providerID, oidcStateHash(state),
				oidcCallbackClaimHash(claim, providerID, f.OIDCProviderVersion))...))
		return err
	})
	return flow, err
}

// DenyOAuthOIDCFlow consumes the bound authorization when the provider reports
// user denial. The same callback fence serializes it with code exchange.
func (s *Store) DenyOAuthOIDCFlow(ctx context.Context, observed Flow, bindingHash, providerID, state string) error {
	if observed.ID == "" || observed.Phase != FlowOIDCRedirected || bindingHash == "" || providerID == "" || state == "" {
		return ErrInvalid
	}
	return s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		return changedOne(tx.ExecContext(ctx, `DELETE FROM oauth_auth_flows WHERE `+oidcCallbackCAS+` AND `+activeFlowClient,
			append(flowCASArgs(observed, bindingHash, now), providerID, oidcStateHash(state))...))
	})
}

// AuthenticatePasswordFlow fences concurrent login attempts and credentials
// that changed during password verification.
func (s *Store) AuthenticatePasswordFlow(ctx context.Context, id, bindingHash, userID, expectedPasswordHash, consentHash string, expectedUserEpoch int64, attempt int) error {
	if userID == "" || expectedPasswordHash == "" || consentHash == "" || expectedUserEpoch <= 0 || attempt < 1 || attempt > 5 {
		return ErrInvalid
	}
	return s.updateOAuthFlow(ctx, id, bindingHash, FlowLogin, func(tx *sql.Tx, f Flow, now time.Time) error {
		if f.PasswordAttempts != attempt {
			return ErrInvalid
		}
		return changedOne(tx.ExecContext(ctx, `UPDATE oauth_auth_flows SET phase = 'consent', revision = revision + 1,
			user_id = $6, user_email = '', user_epoch = $7, authenticated_at = $5, consent_csrf_hash = $8
			WHERE `+flowCAS+` AND EXISTS (SELECT 1 FROM users
				WHERE user_id = $6 AND status = 'active' AND token_epoch = $7 AND password_hash = $9)`,
			append(flowCASArgs(f, bindingHash, now), userID, expectedUserEpoch, consentHash, expectedPasswordHash)...))
	})
}

// AuthenticateOIDCFlow accepts only the claimed callback for the active user,
// identity binding and provider version verified by the upstream service.
func (s *Store) AuthenticateOIDCFlow(ctx context.Context, id, claim, providerID, bindingHash, userID, email, issuer, oidcSubject, consentHash string, expectedUserEpoch, configVersion int64) error {
	if claim == "" || providerID == "" || userID == "" || issuer == "" || oidcSubject == "" || consentHash == "" || expectedUserEpoch <= 0 || configVersion <= 0 {
		return ErrInvalid
	}
	return s.updateOAuthFlow(ctx, id, bindingHash, FlowOIDCCallback, func(tx *sql.Tx, f Flow, now time.Time) error {
		return changedOne(tx.ExecContext(ctx, `UPDATE oauth_auth_flows SET phase = 'consent', revision = revision + 1,
			user_id = $6, user_email = $7, user_epoch = $8, authenticated_at = $5, consent_csrf_hash = $9,
			callback_claim_hash = NULL, oidc_nonce = NULL, oidc_provider_id = NULL, oidc_provider_version = 0
			WHERE `+flowCAS+` AND callback_claim_hash = $10 AND oidc_provider_id = $11 AND oidc_provider_version = $12
			AND EXISTS (SELECT 1 FROM oidc_providers p JOIN user_oidc_identities i ON i.provider_id = p.provider_id
				JOIN users u ON u.user_id = i.user_id AND u.status = 'active' AND u.token_epoch = $8
				WHERE p.provider_id = $11 AND p.enabled = TRUE AND p.enabled_for_oauth = TRUE AND p.config_version = $12
				AND p.issuer = $13 AND i.issuer = $13 AND i.subject = $14 AND i.user_id = $6)`,
			append(flowCASArgs(f, bindingHash, now), userID, email, expectedUserEpoch, consentHash,
				oidcCallbackClaimHash(claim, providerID, configVersion), providerID, configVersion, issuer, oidcSubject)...))
	})
}

// Consent consumes the authenticated flow whether the user accepts or denies it.
func (s *Store) Consent(ctx context.Context, id, bindingHash, csrfHash, codeHash string, allow bool, scope device.DeviceScope) (Flow, error) {
	if csrfHash == "" || (allow && codeHash == "") {
		return Flow{}, ErrInvalid
	}
	var scopeJSON string
	var rawDeviceIDs []string
	if allow {
		var err error
		_, scopeJSON, rawDeviceIDs, err = prepareDeviceScope(scope)
		if err != nil {
			return Flow{}, err
		}
	}
	var result Flow
	err := s.updateOAuthFlow(ctx, id, bindingHash, FlowConsent, func(tx *sql.Tx, f Flow, now time.Time) error {
		if f.ConsentHash != csrfHash {
			return ErrInvalid
		}
		if allow {
			if err := s.lockOAuthClient(ctx, tx, f.ClientID); err != nil {
				return err
			}
			for _, devID := range rawDeviceIDs {
				if err := s.requireDeviceOwnerTx(ctx, tx, devID, f.UserID); err != nil {
					return err
				}
			}
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM oauth_auth_flows WHERE `+flowCAS, flowCASArgs(f, bindingHash, now)...)
		if err := changedOne(res, err); err != nil {
			return err
		}
		if allow {
			_, err := tx.ExecContext(ctx, `INSERT INTO oauth_auth_codes
				(code_hash, client_id, user_id, user_epoch, user_email, redirect_uri, code_challenge, scope, resource, device_scope, expires_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, codeHash, f.ClientID, f.UserID, f.UserEpoch, f.Email,
				f.RedirectURI, f.Challenge, f.Scope, f.Resource, scopeJSON, now.Add(codeTTL).UnixNano())
			if err != nil {
				return err
			}
		}
		result = f
		return nil
	})
	return result, err
}

// CodeReplayError identifies the grant revoked after an authorization code replay.
type CodeReplayError struct {
	GrantID string
	UserID  string
}

func (e *CodeReplayError) Error() string { return "authorization code replay: " + ErrInvalid.Error() }
func (e *CodeReplayError) Unwrap() error { return ErrInvalid }

// ExchangeCode consumes a code and creates the independent grant in the
// same transaction under the shared authorization gate.
func (s *Store) ExchangeCode(ctx context.Context, req ExchangeCodeRequest) (Grant, error) {
	if req.CodeHash == "" || req.ClientID == "" || req.RedirectURI == "" || req.CodeChallenge == "" ||
		!validBase64Token(req.GrantID) || !validAccessTTL(req.AccessTTL) || (req.RefreshHash != "" && req.RefreshTTL < 0) {
		return Grant{}, ErrInvalid
	}
	grant := Grant{GrantID: req.GrantID, ClientID: req.ClientID}
	err := s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		if err := s.lockOAuthClient(ctx, tx, req.ClientID); err != nil {
			return err
		}
		nanos := now.UnixNano()
		var rawScope string
		const codeBinding = `code_hash = $1 AND client_id = $2 AND redirect_uri = $3 AND code_challenge = $4
			AND ($5 = '' OR resource = $5)`
		bindingArgs := []any{req.CodeHash, req.ClientID, req.RedirectURI, req.CodeChallenge, req.Resource}
		err := tx.QueryRowContext(ctx, `UPDATE oauth_auth_codes SET used_at = $6, used_grant_id = $7
			WHERE `+codeBinding+` AND used_at IS NULL AND expires_at > $6
			AND EXISTS (SELECT 1 FROM users WHERE user_id = oauth_auth_codes.user_id
				AND status = 'active' AND token_epoch = oauth_auth_codes.user_epoch)
			RETURNING user_id, user_epoch, user_email, scope, resource, device_scope`,
			append(bindingArgs, nanos, req.GrantID)...).
			Scan(&grant.UserID, &grant.UserEpoch, &grant.Email, &grant.Scope, &grant.Resource, &rawScope)
		if errors.Is(err, sql.ErrNoRows) {
			replay := &CodeReplayError{}
			err := tx.QueryRowContext(ctx, `SELECT used_grant_id, user_id FROM oauth_auth_codes
				WHERE `+codeBinding+` AND used_grant_id IS NOT NULL`, bindingArgs...).Scan(&replay.GrantID, &replay.UserID)
			if err != nil {
				return onNoRows(err, ErrInvalid)
			}
			return replay
		}
		if err != nil {
			return err
		}
		parsedScope, err := device.ParseDeviceScope(rawScope)
		if err != nil {
			return err
		}
		scopeJSON := deviceScopeJSON(parsedScope)
		grant.DeviceScope = parsedScope
		refreshable := req.RefreshHash != ""
		accessUntil := now.Add(req.AccessTTL).UnixNano()
		absolute := accessUntil
		var refreshUntil sql.NullInt64
		if refreshable {
			ttl := req.RefreshTTL
			if ttl == 0 {
				ttl = refreshTTL
			}
			absolute = now.Add(refreshMaxTTL).UnixNano()
			refreshUntil = sql.NullInt64{Int64: now.Add(min(ttl, refreshMaxTTL)).UnixNano(), Valid: true}
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO oauth_grants
			(grant_id, client_id, user_id, user_epoch, user_email, scope, resource, device_scope, refreshable,
			issued_at, last_issued_at, access_valid_until, refresh_expires_at, absolute_expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10,$11,$12,$13)
			ON CONFLICT (grant_id) DO NOTHING`, req.GrantID, req.ClientID, grant.UserID, grant.UserEpoch, grant.Email,
			grant.Scope, grant.Resource, scopeJSON, refreshable, nanos, accessUntil, refreshUntil, absolute)
		if err := changedOne(res, err); err != nil {
			return err
		}
		if refreshable {
			if err := insertRefreshToken(ctx, tx, req.GrantID, req.RefreshHash, nanos, refreshUntil.Int64); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE oauth_clients SET first_authorized_at = COALESCE(first_authorized_at, $1),
			last_used_at = $1 WHERE client_id = $2`, nanos, req.ClientID)
		if err != nil {
			return err
		}
		grant.Epoch, err = epochTx(ctx, tx)
		return err
	})
	var replay *CodeReplayError
	if errors.As(err, &replay) {
		userID, revoked, revokeErr := s.revokeReplayedGrant(ctx, replay.GrantID, req.ClientID, replay.UserID)
		if revokeErr != nil {
			return Grant{}, errors.Join(ErrInvalid, revokeErr)
		}
		if !revoked {
			return Grant{}, ErrInvalid
		}
		return Grant{}, &CodeReplayError{GrantID: replay.GrantID, UserID: userID}
	}
	if err != nil {
		return Grant{}, err
	}
	return grant, nil
}
