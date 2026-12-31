//go:build linux && !android

package hub

import (
	"context"
	"errors"
	"io"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

func RecoverAdminPassword(ctx context.Context, authMode string, userID, username string, input io.Reader) error {
	if authMode != config.ConsoleAuthModeBuiltin {
		return errors.New("administrator password recovery requires builtin Console authentication")
	}
	password, err := ReadPassword(input)
	if err != nil {
		return err
	}
	hash, err := config.HashPasswordContext(ctx, password)
	if err != nil {
		return err
	}
	db, err := openStore(ctx, authMode)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.RecoverAdminPassword(ctx, userID, username, hash); errors.Is(err, store.ErrInvalid) {
		return errors.New("recovery requires an active administrator and an available local username")
	} else if err != nil {
		return store.SanitizeDBError("administrator password recovery", err)
	}
	return nil
}
