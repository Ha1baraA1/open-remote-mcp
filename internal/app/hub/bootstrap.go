//go:build linux && !android

package hub

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const (
	bootstrapEnvPrefix        = "REMOTE_MCP_BOOTSTRAP_"
	bootstrapAdminUserEnv     = "REMOTE_MCP_BOOTSTRAP_ADMIN_USERNAME"
	bootstrapAdminPasswordEnv = "REMOTE_MCP_BOOTSTRAP_ADMIN_PASSWORD"
	bootstrapProxyUserEnv     = "REMOTE_MCP_BOOTSTRAP_PROXY_USERNAME"
	bootstrapDisplayNameEnv   = "REMOTE_MCP_BOOTSTRAP_DISPLAY_NAME"
)

// ReadPassword reads one password from stdin, with room for a trailing CRLF.
func ReadPassword(input io.Reader) (string, error) {
	if input == nil {
		return "", nil
	}
	raw, err := io.ReadAll(io.LimitReader(input, 1027))
	if err != nil {
		return "", errors.New("could not read stdin")
	}
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if len(password) > 1024 {
		return "", errors.New("password exceeds 1024 bytes")
	}
	return password, nil
}

func buildBootstrapUser(ctx context.Context, authMode, username, displayName, proxyUsername, password string) (store.User, error) {
	proxy := authMode == config.ConsoleAuthModeProxyHeader
	if proxy && proxyUsername == "" {
		return store.User{}, errors.New("-proxy-username is required in proxy_header mode")
	}
	admin := store.User{Username: username, DisplayName: cmp.Or(displayName, username, proxyUsername), ProxyUsername: proxyUsername}
	if !proxy || password != "" {
		if _, err := config.NormalizeUsername(username); err != nil {
			return store.User{}, err
		}
		var err error
		admin.PasswordHash, err = config.HashPasswordContext(ctx, password)
		if err != nil {
			return store.User{}, err
		}
	}
	return admin, nil
}

func BootstrapAdmin(ctx context.Context, c *config.HubConfig, username, displayName, proxyUsername string, input io.Reader) (store.User, error) {
	password, err := ReadPassword(input)
	if err != nil {
		return store.User{}, err
	}
	admin, err := buildBootstrapUser(ctx, c.ConsoleAuth.Mode, username, displayName, proxyUsername, password)
	if err != nil {
		return store.User{}, err
	}
	db, err := openStore(ctx, c.ConsoleAuth.Mode)
	if err != nil {
		return store.User{}, err
	}
	defer db.Close()
	user, err := db.BootstrapAdmin(ctx, admin)
	if errors.Is(err, store.ErrBootstrapInitialized) {
		return store.User{}, errors.New("administrator bootstrap has already been initialized")
	}
	if errors.Is(err, store.ErrInvalid) {
		return store.User{}, errors.New("administrator bootstrap requires a valid account")
	}
	if err != nil {
		return store.User{}, store.SanitizeDBError("administrator bootstrap", err)
	}
	return user, nil
}

// bootstrapAdminFromEnv idempotently initializes the first administrator on an
// empty database when REMOTE_MCP_BOOTSTRAP_* variables are present. On an empty
// database, any malformed, incomplete, or unknown REMOTE_MCP_BOOTSTRAP_* variable
// fails startup closed rather than falling back to unauthenticated /auth/setup.
func bootstrapAdminFromEnv(ctx context.Context, db *store.Store, authMode string) error {
	hasUsers, err := db.HasUsers(ctx)
	if err != nil {
		return store.SanitizeDBError("check bootstrap users", err)
	}
	if hasUsers {
		return nil
	}
	anyBootstrapEnv := false
	for _, entry := range os.Environ() {
		name, val, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(name, bootstrapEnvPrefix) {
			continue
		}
		switch name {
		case bootstrapAdminUserEnv, bootstrapAdminPasswordEnv, bootstrapProxyUserEnv, bootstrapDisplayNameEnv:
		default:
			return fmt.Errorf("unknown bootstrap variable %s", name)
		}
		if strings.TrimSpace(val) != "" {
			anyBootstrapEnv = true
		}
	}
	if !anyBootstrapEnv {
		return nil
	}
	username := strings.TrimSpace(os.Getenv(bootstrapAdminUserEnv))
	password := os.Getenv(bootstrapAdminPasswordEnv)
	proxyUsername := strings.TrimSpace(os.Getenv(bootstrapProxyUserEnv))
	displayName := strings.TrimSpace(os.Getenv(bootstrapDisplayNameEnv))

	proxy := authMode == config.ConsoleAuthModeProxyHeader
	if proxy {
		if proxyUsername == "" {
			return fmt.Errorf("%s is required when %s* variables are set in proxy_header mode", bootstrapProxyUserEnv, bootstrapEnvPrefix)
		}
		if (username != "") != (password != "") {
			return fmt.Errorf("%s and %s must be set together", bootstrapAdminUserEnv, bootstrapAdminPasswordEnv)
		}
	} else {
		if proxyUsername != "" {
			return fmt.Errorf("%s requires console_auth.mode proxy_header", bootstrapProxyUserEnv)
		}
		if username == "" || password == "" {
			return fmt.Errorf("%s and %s are both required when %s* variables are set in builtin mode",
				bootstrapAdminUserEnv, bootstrapAdminPasswordEnv, bootstrapEnvPrefix)
		}
	}
	admin, err := buildBootstrapUser(ctx, authMode, username, displayName, proxyUsername, password)
	if err != nil {
		return fmt.Errorf("bootstrap admin from environment: %w", err)
	}
	_, err = db.BootstrapAdmin(ctx, admin)
	if errors.Is(err, store.ErrBootstrapInitialized) {
		return nil
	}
	if errors.Is(err, store.ErrInvalid) {
		return errors.New("bootstrap admin from environment: invalid administrator account")
	}
	if err != nil {
		return store.SanitizeDBError("bootstrap admin from environment", err)
	}
	return nil
}
