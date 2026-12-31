package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// OIDCProvider is a persisted provider configuration. The secret fields are
// deliberately omitted from JSON; callers may expose only their presence.
type OIDCProvider struct {
	ID                    string    `json:"id"`
	DisplayName           string    `json:"display_name"`
	Issuer                string    `json:"issuer"`
	ClientID              string    `json:"client_id"`
	ClientSecretEncrypted string    `json:"-"`
	ClientSecretEnv       string    `json:"-"`
	Scopes                []string  `json:"scopes"`
	GroupsClaim           string    `json:"groups_claim"`
	UsernameClaim         string    `json:"username_claim"`
	AllowedGroups         []string  `json:"allowed_groups"`
	AllowedEmails         []string  `json:"allowed_emails"`
	Enabled               bool      `json:"enabled"`
	EnabledForConsole     bool      `json:"enabled_for_console"`
	EnabledForOAuth       bool      `json:"enabled_for_oauth"`
	AllowSignup           bool      `json:"allow_signup"`
	ConfigVersion         int64     `json:"config_version"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// AllowsPurpose checks whether the provider is enabled for this auth flow.
func (p OIDCProvider) AllowsPurpose(purpose string, allowOAuthBind bool) bool {
	if !p.Enabled {
		return false
	}
	switch purpose {
	case "login", "reauth":
		return p.EnabledForConsole
	case "bind":
		return p.EnabledForConsole || allowOAuthBind && p.EnabledForOAuth
	case "oauth":
		return p.EnabledForOAuth
	default:
		return false
	}
}

// AllowsVerifiedEmail checks the provider's email filter. An empty email
// represents a missing or unverified claim.
func (p OIDCProvider) AllowsVerifiedEmail(email string) bool {
	return len(p.AllowedEmails) == 0 || email != "" && slices.ContainsFunc(p.AllowedEmails, func(allowed string) bool {
		return strings.EqualFold(allowed, email)
	})
}

type SaveOIDCProviderOptions struct {
	ConfirmSecretEnvReuse bool
}

var oidcProviderID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

var (
	ErrOIDCProviderChanged       = errors.New("OIDC provider does not match the delete precondition")
	ErrOIDCProviderInUse         = errors.New("OIDC provider still has linked identities")
	ErrOIDCAdminFallbackRequired = fmt.Errorf("OIDC group restriction requires an independently verified administrator login: %w", ErrInvalid)
)

const oidcProviderColumns = `provider_id, display_name, issuer, client_id,
	client_secret_enc, client_secret_env, scopes, groups_claim, username_claim,
	allowed_groups, allowed_emails, enabled, enabled_for_console, enabled_for_oauth,
	allow_signup, config_version, created_at, updated_at`

func scanOIDCProvider(row scanner) (OIDCProvider, error) {
	var p OIDCProvider
	var enc, env sql.NullString
	var scopes, groups, emails []byte
	var created, updated int64
	err := row.Scan(&p.ID, &p.DisplayName, &p.Issuer, &p.ClientID, &enc, &env,
		&scopes, &p.GroupsClaim, &p.UsernameClaim, &groups, &emails, &p.Enabled,
		&p.EnabledForConsole, &p.EnabledForOAuth, &p.AllowSignup, &p.ConfigVersion, &created, &updated)
	if err != nil {
		return OIDCProvider{}, onNoRows(err, ErrNotFound)
	}
	p.ClientSecretEncrypted, p.ClientSecretEnv = enc.String, env.String
	if json.Unmarshal(scopes, &p.Scopes) != nil || json.Unmarshal(groups, &p.AllowedGroups) != nil || json.Unmarshal(emails, &p.AllowedEmails) != nil {
		return OIDCProvider{}, ErrInvalid
	}
	p.CreatedAt, p.UpdatedAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return p, nil
}

func (s *Store) OIDCProvider(ctx context.Context, id string) (OIDCProvider, error) {
	if !oidcProviderID.MatchString(id) {
		return OIDCProvider{}, ErrInvalid
	}
	return scanOIDCProvider(s.db.QueryRowContext(ctx, `SELECT `+oidcProviderColumns+` FROM oidc_providers WHERE provider_id = $1`, id))
}

func (s *Store) ListOIDCProviders(ctx context.Context) ([]OIDCProvider, error) {
	return appendRows(ctx, s.db, []OIDCProvider{}, scanOIDCProvider, `SELECT `+oidcProviderColumns+` FROM oidc_providers ORDER BY provider_id`)
}

// OIDCIssuerOrigin returns the issuer's scheme, canonical host and effective port.
func OIDCIssuerOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(raw, "#") || (u.Scheme != "https" && u.Scheme != "http") {
		return "", ErrInvalid
	}
	host := u.Hostname()
	withoutTrailingDots := strings.TrimRight(host, ".\u3002\uff0e\uff61")
	if withoutTrailingDots == "" || strings.Contains(host, "%") ||
		utf8.RuneCountInString(host[len(withoutTrailingDots):]) > 1 {
		return "", ErrInvalid
	}
	host = strings.ToLower(withoutTrailingDots)
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else if strings.IndexFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) != -1 {
		host, err = idna.Lookup.ToASCII(host)
		if err != nil || host == "" {
			return "", ErrInvalid
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", ErrInvalid
	}
	return u.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(n)), nil
}

func (s *Store) updateOIDCProvider(ctx context.Context, actor *Actor, fn func(*sql.Tx, time.Time) error) error {
	if actor != nil {
		admin := *actor
		admin.Admin, admin.RequireReauth = true, true
		actor = &admin
	}
	plan := txPlan{Locks: []lockReq{{lockAuthzGate, modeExclusive}, {lockConfigSecrets, modeShared}}}
	return s.updateAs(ctx, plan, actor, fn)
}

// SaveOIDCProvider uses version 0 to create a provider; updates require the
// last observed version. This also fences use of an old discovery/token result.
func (s *Store) SaveOIDCProvider(ctx context.Context, p OIDCProvider, expectedVersion int64, actor *Actor, opts SaveOIDCProviderOptions) (OIDCProvider, error) {
	if !oidcProviderID.MatchString(p.ID) || p.DisplayName == "" || p.ClientID == "" ||
		p.GroupsClaim == "" || p.UsernameClaim == "" || expectedVersion < 0 ||
		((p.ClientSecretEncrypted == "") == (p.ClientSecretEnv == "")) {
		return OIDCProvider{}, ErrInvalid
	}
	origin, err := OIDCIssuerOrigin(p.Issuer)
	if err != nil {
		return OIDCProvider{}, err
	}
	var saved OIDCProvider
	err = s.updateOIDCProvider(ctx, actor, func(tx *sql.Tx, now time.Time) error {
		if expectedVersion == 0 {
			version, err := nextOIDCProviderVersionTx(ctx, tx, now)
			if err != nil {
				return err
			}
			saved, err = scanOIDCProvider(tx.QueryRowContext(ctx, `INSERT INTO oidc_providers (`+oidcProviderColumns+`)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$17)
				ON CONFLICT (provider_id) DO NOTHING RETURNING `+oidcProviderColumns, p.ID, p.DisplayName, p.Issuer, p.ClientID,
				nullableString(p.ClientSecretEncrypted), nullableString(p.ClientSecretEnv), jsonArray(p.Scopes),
				p.GroupsClaim, p.UsernameClaim, jsonArray(p.AllowedGroups), jsonArray(p.AllowedEmails),
				p.Enabled, p.EnabledForConsole, p.EnabledForOAuth, p.AllowSignup, version, now.UnixNano()))
			if errors.Is(err, ErrNotFound) {
				return ErrConflict
			}
			return err
		}
		old, err := scanOIDCProvider(tx.QueryRowContext(ctx, `SELECT `+oidcProviderColumns+` FROM oidc_providers WHERE provider_id = $1`, p.ID))
		if err != nil {
			return err
		}
		if old.ConfigVersion != expectedVersion {
			return ErrConflict
		}
		oldOrigin, err := OIDCIssuerOrigin(old.Issuer)
		if err != nil {
			return err
		}
		if oldOrigin != origin &&
			((p.ClientSecretEncrypted != "" && p.ClientSecretEncrypted == old.ClientSecretEncrypted) ||
				(p.ClientSecretEnv != "" && p.ClientSecretEnv == old.ClientSecretEnv && !opts.ConfirmSecretEnvReuse)) {
			return ErrInvalid
		}
		changesBuiltinLogin := !s.proxyLoginEnabled() && old.AllowsPurpose("login", false)
		if changesBuiltinLogin && narrowsOIDCGroupFilter(old, p) {
			independent, err := hasIndependentAdminLoginTx(ctx, tx, old.ID)
			if err != nil {
				return err
			}
			if !independent {
				return ErrOIDCAdminFallbackRequired
			}
		}
		preserveAdminLogin := false
		if changesBuiltinLogin &&
			(!p.AllowsPurpose("login", false) || old.Issuer != p.Issuer || !slices.Equal(old.AllowedEmails, p.AllowedEmails)) {
			before, err := countLoginCapableAdminsTx(ctx, tx, false)
			if err != nil {
				return err
			}
			preserveAdminLogin = before > 0
		}
		version, err := nextOIDCProviderVersionTx(ctx, tx, now)
		if err != nil {
			return err
		}
		saved, err = scanOIDCProvider(tx.QueryRowContext(ctx, `UPDATE oidc_providers SET display_name=$1, issuer=$2,
			client_id=$3, client_secret_enc=$4, client_secret_env=$5, scopes=$6, groups_claim=$7,
			username_claim=$8, allowed_groups=$9, allowed_emails=$10, enabled=$11,
			enabled_for_console=$12, enabled_for_oauth=$13, allow_signup=$14,
			config_version=$15, updated_at=$16 WHERE provider_id=$17 AND config_version=$18 RETURNING `+oidcProviderColumns,
			p.DisplayName, p.Issuer, p.ClientID, nullableString(p.ClientSecretEncrypted), nullableString(p.ClientSecretEnv),
			jsonArray(p.Scopes), p.GroupsClaim, p.UsernameClaim, jsonArray(p.AllowedGroups),
			jsonArray(p.AllowedEmails), p.Enabled, p.EnabledForConsole, p.EnabledForOAuth,
			p.AllowSignup, version, now.UnixNano(), p.ID, expectedVersion))
		if errors.Is(err, ErrNotFound) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if retainsOIDCConsoleVerification(old, saved) {
			if _, err := tx.ExecContext(ctx, `UPDATE user_oidc_identities SET console_login_version=$1
				WHERE provider_id=$2 AND console_login_version=$3`, saved.ConfigVersion, saved.ID, old.ConfigVersion); err != nil {
				return err
			}
		}
		if !preserveAdminLogin {
			return nil
		}
		after, err := countLoginCapableAdminsTx(ctx, tx, false)
		if err != nil {
			return err
		}
		if after == 0 {
			return ErrInvalid
		}
		return nil
	})
	if err != nil {
		return OIDCProvider{}, err
	}
	return saved, nil
}

func nextOIDCProviderVersionTx(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	// Console transports versions as JSON numbers; keep them exactly
	// representable by JavaScript as well as monotonic across deletion.
	const maxVersion = int64(1<<53 - 1)
	var value string
	err := tx.QueryRowContext(ctx, `SELECT value FROM system_state WHERE key='oidc_provider_version'`).Scan(&value)
	var version int64
	if err == nil {
		version, err = strconv.ParseInt(value, 10, 64)
		if err != nil || version < 0 {
			return 0, ErrInvalid
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	var existing int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(config_version),0) FROM oidc_providers`).Scan(&existing); err != nil {
		return 0, err
	}
	version = max(version, existing)
	if version >= maxVersion {
		return 0, ErrInvalid
	}
	version++
	_, err = tx.ExecContext(ctx, `INSERT INTO system_state (key, value, updated_at) VALUES ('oidc_provider_version',$1,$2)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, strconv.FormatInt(version, 10), now.UnixNano())
	return version, err
}

// DeleteOIDCProvider evaluates matches on the current provider under the same
// lock as the deletion. The predicate must be pure and must not perform I/O.
func (s *Store) DeleteOIDCProvider(ctx context.Context, id string, matches func(OIDCProvider) bool, actor *Actor) error {
	if !oidcProviderID.MatchString(id) || matches == nil {
		return ErrInvalid
	}
	return s.updateOIDCProvider(ctx, actor, func(tx *sql.Tx, now time.Time) error {
		current, err := scanOIDCProvider(tx.QueryRowContext(ctx, `SELECT `+oidcProviderColumns+` FROM oidc_providers WHERE provider_id=$1`, id))
		if err != nil {
			return err
		}
		var bound bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_oidc_identities WHERE provider_id=$1)`, id).Scan(&bound); err != nil {
			return err
		}
		if bound {
			return ErrOIDCProviderInUse
		}
		if !matches(current) {
			return ErrOIDCProviderChanged
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_auth_flows WHERE provider_id=$1 AND EXISTS (SELECT 1 FROM oidc_providers WHERE provider_id=$1 AND config_version=$2)`, id, current.ConfigVersion); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_auth_flows WHERE oidc_provider_id=$1 AND EXISTS (SELECT 1 FROM oidc_providers WHERE provider_id=$1 AND config_version=$2)`, id, current.ConfigVersion); err != nil {
			return err
		}
		changed, err := rowsAffected(tx.ExecContext(ctx, `DELETE FROM oidc_providers WHERE provider_id=$1 AND config_version=$2`, id, current.ConfigVersion))
		if err != nil {
			return err
		}
		if changed == 0 {
			return ErrOIDCProviderChanged
		}
		if changed != 1 {
			return ErrInvalid
		}
		return nil
	})
}
