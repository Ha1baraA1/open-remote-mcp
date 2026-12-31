package store

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestPATActorRecheckedForSensitiveOperations(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	u := bootstrapTestAdmin(t, s)
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "actor", u.ID, "password", u.SessionEpoch, time.Hour))
	actor := Actor{UserID: u.ID, SessionHash: "actor", SessionEpoch: u.SessionEpoch}
	input := CreateAccessTokenInput{Name: "actor-pat", OwnerUserID: u.ID, ExpectedUserEpoch: u.TokenEpoch, DeviceScope: device.AllDevicesScope()}
	token, _, err := s.CreateAccessTokenForActor(ctx, input, actor)
	testutil.NoError(t, err)
	if _, _, _, err := s.RotateAccessTokenForActor(ctx, token.ID, u.ID, u.TokenEpoch, actor); err != nil {
		t.Fatalf("fresh actor could not rotate: %v", err)
	}
	wrongActor := actor
	wrongActor.UserID = "usr_other"
	if _, _, err := s.CreateAccessTokenForActor(ctx, input, wrongActor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user creation: %v", err)
	}
	if _, _, _, err := s.RotateAccessTokenForActor(ctx, token.ID, u.ID, u.TokenEpoch, wrongActor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user rotation: %v", err)
	}
	if _, err := s.RevokeAccessTokenForActor(ctx, token.ID, u.ID, wrongActor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user revocation: %v", err)
	}
	mustExec(t, s.db, `UPDATE console_sessions SET reauthenticated_at = $1 WHERE session_hash = $2`, time.Now().Add(-11*time.Minute).UnixNano(), actor.SessionHash)
	if _, _, err := s.CreateAccessTokenForActor(ctx, input, actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("stale reauth created PAT: %v", err)
	}
	if _, _, _, err := s.RotateAccessTokenForActor(ctx, token.ID, u.ID, u.TokenEpoch, actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("stale reauth rotated PAT: %v", err)
	}
	if _, err := s.RevokeUserSessionsForActor(ctx, actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("stale reauth revoked sessions: %v", err)
	}
	if _, err := s.RevokeUserTokensForActor(ctx, actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("stale reauth revoked all tokens: %v", err)
	}
	// Single-token revocation is intentionally allowed without recent reauthentication.
	if _, err := s.RevokeAccessTokenForActor(ctx, token.ID, u.ID, actor); err != nil {
		t.Fatalf("single revocation unnecessarily required reauth: %v", err)
	}
	if _, err := s.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, u.ID, u.SessionEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeUserSessionsForActor(ctx, actor); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateAccessTokenForActor(ctx, input, actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked session created PAT: %v", err)
	}
	if _, err := s.RevokeAccessTokenForActor(ctx, token.ID, u.ID, actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked session revoked PAT: %v", err)
	}
}

func TestPATIssuanceWaitsForSessionRevocation(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	u := bootstrapTestAdmin(t, s)
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "concurrent", u.ID, "password", u.SessionEpoch, time.Hour))
	actor := Actor{UserID: u.ID, SessionHash: "concurrent", SessionEpoch: u.SessionEpoch}
	input := CreateAccessTokenInput{Name: "in-flight", OwnerUserID: u.ID, ExpectedUserEpoch: u.TokenEpoch, DeviceScope: device.AllDevicesScope()}
	token, raw, err := s.CreateAccessTokenForActor(ctx, input, actor)
	testutil.NoError(t, err)
	locked, release := make(chan error, 1), make(chan struct{})
	mutation := make(chan error, 1)
	go func() {
		mutation <- s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
			if _, err := revokeUserSessionsTx(ctx, tx, u.ID, now); err != nil {
				locked <- err
				return err
			}
			locked <- nil
			<-release
			return nil
		})
	}()
	select {
	case err := <-locked:
		if err != nil {
			<-mutation
			t.Fatal(err)
		}
	case err := <-mutation:
		t.Fatalf("could not acquire revocation transaction: %v", err)
	}
	started, results := make(chan struct{}, 2), make(chan error, 2)
	go func() {
		started <- struct{}{}
		_, _, err := s.CreateAccessTokenForActor(ctx, input, actor)
		results <- err
	}()
	go func() {
		started <- struct{}{}
		_, _, _, err := s.RotateAccessTokenForActor(ctx, token.ID, u.ID, u.TokenEpoch, actor)
		results <- err
	}()
	<-started
	<-started
	close(release)
	if err := <-mutation; err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-results; !errors.Is(err, ErrInvalid) {
			t.Fatalf("stale in-flight actor accepted: %v", err)
		}
	}
	if current, err := s.AuthenticateAccessToken(ctx, HashPAT(raw)); err != nil || current.GrantID != token.GrantID {
		t.Fatalf("failed rotation changed existing PAT: %+v, %v", current, err)
	}
	if tokens, err := s.AccessTokensOwned(ctx, u.ID); err != nil || len(tokens) != 1 {
		t.Fatalf("failed creation changed PAT list: %+v, %v", tokens, err)
	}
}

func TestProxyPATActorAllowsRevocationAndRechecksMapping(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	u := bootstrapTestAdmin(t, s)
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	actor := Actor{UserID: u.ID, ProxyUsername: u.ProxyUsername, SessionEpoch: u.SessionEpoch, ProxyReauthConfirmed: true}
	input := CreateAccessTokenInput{Name: "proxy-pat", OwnerUserID: u.ID, ExpectedUserEpoch: u.TokenEpoch, DeviceScope: device.AllDevicesScope()}
	unconfirmed := actor
	unconfirmed.ProxyReauthConfirmed = false
	if _, _, err := s.CreateAccessTokenForActor(ctx, input, unconfirmed); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("unconfirmed proxy creation: %v", err)
	}
	token, _, err := s.CreateAccessTokenForActor(ctx, input, actor)
	testutil.NoError(t, err)
	if _, _, _, err := s.RotateAccessTokenForActor(ctx, token.ID, u.ID, u.TokenEpoch, unconfirmed); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("unconfirmed proxy rotation: %v", err)
	}
	if _, _, _, err := s.RotateAccessTokenForActor(ctx, token.ID, u.ID, u.TokenEpoch, actor); err != nil {
		t.Fatalf("proxy actor could not rotate: %v", err)
	}
	if _, err := s.RevokeAccessTokenForActor(ctx, token.ID, u.ID, unconfirmed); err != nil {
		t.Fatalf("proxy actor could not revoke individual PAT: %v", err)
	}
	if _, err := s.RevokeUserTokensForActor(ctx, unconfirmed); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("unconfirmed proxy bulk revocation: %v", err)
	}
	if _, err := s.RevokeUserTokensForActor(ctx, actor); err != nil {
		t.Fatalf("proxy actor could not revoke all tokens: %v", err)
	}
	testutil.NoError(t, s.SetUserProxyUsername(ctx, u.ID, "replacement@example"))
	input.ExpectedUserEpoch++
	if _, _, err := s.CreateAccessTokenForActor(ctx, input, actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale proxy mapping created PAT: %v", err)
	}
	if _, err := s.RevokeUserTokensForActor(ctx, actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale proxy mapping revoked tokens: %v", err)
	}
}

func TestPATListAndRotationRequireCurrentEpochs(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	u, _ := ownedUsers(t, s)
	current, _, _ := ownedPAT(t, s, u)
	expired, _, _ := ownedPAT(t, s, u)
	staleGlobal, _, _ := ownedPAT(t, s, u)
	staleUser, _, _ := ownedPAT(t, s, u)
	mustExec(t, s.db, `UPDATE access_tokens SET expires_at = $1 WHERE token_id = $2`, time.Now().Add(-time.Minute).UnixNano(), expired.ID)
	mustExec(t, s.db, `UPDATE access_tokens SET token_epoch = 3 WHERE token_id = $1`, staleGlobal.ID)
	mustExec(t, s.db, `UPDATE access_tokens SET user_epoch = 2 WHERE token_id = $1`, staleUser.ID)
	// Decimal epoch formatting must not change its meaning.
	mustExec(t, s.db, `UPDATE system_state SET value = '0000' WHERE key = 'token_epoch'`)
	for _, list := range []func() ([]AccessToken, error){
		func() ([]AccessToken, error) { return s.AccessTokens(ctx) },
		func() ([]AccessToken, error) { return s.AccessTokensOwned(ctx, u.ID) },
	} {
		tokens, err := list()
		testutil.NoError(t, err)
		ids := make([]string, 0, len(tokens))
		for _, token := range tokens {
			ids = append(ids, token.ID)
		}
		if len(ids) != 2 || !slices.Contains(ids, current.ID) || !slices.Contains(ids, expired.ID) {
			t.Fatalf("list should contain current and expired tokens only: %v", ids)
		}
	}
	for _, token := range []AccessToken{staleGlobal, staleUser, expired} {
		if _, _, _, err := s.RotateAccessTokenOwned(ctx, token.ID, u.ID, u.TokenEpoch); !errors.Is(err, ErrInvalid) {
			t.Fatalf("inactive PAT %s rotated: %v", token.ID, err)
		}
	}
	if _, _, _, err := s.RotateAccessTokenOwned(ctx, current.ID, u.ID, u.TokenEpoch); err != nil {
		t.Fatalf("current PAT did not rotate: %v", err)
	}
	if _, err := s.RevokeAccessTokenOwned(ctx, expired.ID, u.ID); err != nil {
		t.Fatalf("expired PAT could not be revoked: %v", err)
	}
}

func TestPATRejectsExpirationBeyondStoredTimestamp(t *testing.T) {
	s := postgresTestStore(t)
	u := bootstrapTestAdmin(t, s)
	_, _, err := s.CreateAccessToken(t.Context(), CreateAccessTokenInput{
		Name: "overflow", OwnerUserID: u.ID, ExpectedUserEpoch: u.TokenEpoch, DeviceScope: device.AllDevicesScope(), TTL: time.Duration(1<<63 - 1),
	})
	testutil.Requiref(t, errors.Is(err, ErrInvalid), "unrepresentable expiration accepted: %v", err)
}
