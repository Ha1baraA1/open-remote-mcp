//go:build linux && !android

package hub

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

type startupSecrets struct {
	adminToken string
	sessionKey []byte
	box        *secretbox.Keyring
	oauth      *oauth.Keyring
}

func loadStartupSecrets(c *config.HubConfig) (startupSecrets, error) {
	var s startupSecrets
	var err error
	s.adminToken, err = config.BearerSecret("REMOTE_MCP_ADMIN_TOKEN")
	if err != nil {
		return s, err
	}
	if c.ConsoleAuth.Mode == config.ConsoleAuthModeBuiltin {
		s.sessionKey, err = config.OptionalBase64Key("REMOTE_MCP_CONSOLE_SESSION_KEY")
		if err != nil {
			return s, err
		}
		if s.sessionKey == nil {
			return s, errors.New("REMOTE_MCP_CONSOLE_SESSION_KEY is required in builtin mode")
		}
	}

	roots, err := loadKeyRoots("REMOTE_MCP_SECRET_ENCRYPTION_KEY", false)
	if err != nil {
		return s, err
	}
	if len(roots) != 0 {
		s.box, err = secretbox.NewKeyring(roots[0], roots[1:]...)
		clearRoots(roots)
		if err != nil {
			return s, fmt.Errorf("REMOTE_MCP_SECRET_ENCRYPTION_KEY: %w", err)
		}
	}
	roots, err = loadKeyRoots("REMOTE_MCP_OAUTH_KEY", c.MCPAuthMode == config.MCPAuthModeOAuthAndPAT)
	if err != nil {
		return s, err
	}
	if len(roots) != 0 {
		s.oauth, err = oauth.NewKeyring(roots[0], roots[1:])
		clearRoots(roots)
		if err != nil {
			return s, fmt.Errorf("REMOTE_MCP_OAUTH_KEY: %w", err)
		}
	}
	return s, nil
}

func loadKeyRoots(name string, required bool) ([][]byte, error) {
	primary, err := config.OptionalBase64Key(name)
	if err != nil {
		return nil, err
	}
	previousName := name + "_PREVIOUS"
	previous := os.Getenv(previousName)
	if primary == nil {
		if previous != "" {
			return nil, fmt.Errorf("%s requires %s", previousName, name)
		}
		if required {
			return nil, fmt.Errorf("%s is required", name)
		}
		return nil, nil
	}
	roots := [][]byte{primary}
	if previous == "" {
		return roots, nil
	}
	if strings.Count(previous, ",") > 3 {
		clearRoots(roots)
		return nil, fmt.Errorf("%s allows at most four keys", previousName)
	}
	for i, encoded := range strings.Split(previous, ",") {
		key, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != encoded {
			clear(key)
			clearRoots(roots)
			return nil, fmt.Errorf("%s key %d must be standard base64 encoding of exactly 32 bytes", previousName, i+1)
		}
		roots = append(roots, key)
	}
	return roots, nil
}

func clearRoots(roots [][]byte) {
	for _, key := range roots {
		clear(key)
	}
}

func openStore(ctx context.Context, authMode string) (*store.Store, error) {
	dsn, err := config.Secret("REMOTE_MCP_DATABASE_URL", 1)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, store.SanitizeDBError("open store", err)
	}
	if err := db.SetConsoleAuthMode(authMode); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func newOAuth(ctx context.Context, c *config.HubConfig, db *store.Store, ring *oauth.Keyring, password *authlimit.Limiter, onReject func(string, string), log *slog.Logger) (*oauth.Server, error) {
	cfg := c.OAuth
	auth, err := oauth.New(ctx, oauth.Config{
		BaseURL:                c.PublicURL,
		AllowedRedirectHosts:   cfg.AllowedRedirectHosts,
		AllowLoopbackRedirects: cfg.AllowLoopbackRedirects,
		AllowInsecureHTTP:      c.AllowInsecureLoopback,
		CIMDProtectedOrigins:   []string{c.ConsoleOrigin},
		Keyring:                ring,
		AccessTokenTTL:         time.Duration(cfg.AccessTokenTTLMinutes) * time.Minute,
		MaxDCRClients:          cfg.MaxDCRClients,
		DCRRateLimitPerMinute:  cfg.DCRRateLimitPerMinute,
		TrustedProxyCIDRs:      c.TrustedProxyCIDRs,
		PasswordLimiter:        password,
		Limiters:               oauth.NewLimiters(cfg.DCRRateLimitPerMinute, onReject),
	}, db, log)
	if err != nil {
		return nil, err
	}
	clients, err := staticClients(cfg.StaticClients)
	if err != nil {
		return nil, err
	}
	for _, client := range clients {
		seen := make(map[string]bool)
		for _, redirect := range client.RedirectURIs {
			if seen[redirect] || !auth.ValidRedirectURI(redirect) {
				return nil, fmt.Errorf("invalid redirect URI for static client %q", client.ID)
			}
			seen[redirect] = true
		}
	}
	if err := db.SyncStatic(ctx, clients); err != nil {
		return nil, store.SanitizeDBError("sync static clients", err)
	}
	return auth, nil
}

func staticClients(items []config.StaticClient) ([]store.Client, error) {
	clients := make([]store.Client, 0, len(items))
	seen := make(map[string]bool)
	for _, item := range items {
		if item.ID == "" || len(item.ID) > 128 || strings.TrimSpace(item.ID) != item.ID || seen[item.ID] || len(item.Redirects) == 0 {
			return nil, errors.New("invalid or duplicate static client")
		}
		seen[item.ID] = true
		method := cmp.Or(item.AuthMethod, "none")
		c := store.Client{ID: item.ID, Name: item.Name, AuthMethod: method, RedirectURIs: item.Redirects, GrantTypes: item.GrantTypes, Static: true}
		if len(c.GrantTypes) == 0 {
			c.GrantTypes = []string{"authorization_code"}
		}
		grantSeen := map[string]bool{}
		for _, grant := range c.GrantTypes {
			if grantSeen[grant] || grant != "authorization_code" && grant != "refresh_token" {
				return nil, errors.New("invalid static client grant_types")
			}
			grantSeen[grant] = true
		}
		if !grantSeen["authorization_code"] {
			return nil, errors.New("static client must allow authorization_code")
		}
		switch method {
		case "none":
			if item.SecretEnv != "" {
				return nil, errors.New("public static client must not have a secret")
			}
		case "client_secret_basic", "client_secret_post":
			if item.SecretEnv == "" {
				return nil, errors.New("confidential static client requires secret_env")
			}
			value, err := config.Secret(item.SecretEnv, 32)
			if err != nil {
				return nil, err
			}
			hash := sha256.Sum256([]byte(value))
			c.SecretHash = hex.EncodeToString(hash[:])
		default:
			return nil, errors.New("invalid static client authentication method")
		}
		clients = append(clients, c)
	}
	return clients, nil
}
