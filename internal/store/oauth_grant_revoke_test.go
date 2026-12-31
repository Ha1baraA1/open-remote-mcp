package store

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRevokeOAuthGrantByIDReturnsOwnerOnce(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	g := grantTestIssue(t, s, "client-bound", "refresh-bound")
	for _, tc := range []struct {
		grantID, clientID string
	}{
		{g.GrantID, "another-client"},
		{testOAuthGrantID("unknown"), g.ClientID},
	} {
		if owner, revoked, err := s.RevokeOAuthGrantByID(ctx, tc.grantID, tc.clientID); err != nil || revoked || owner != "" {
			t.Fatalf("foreign or missing grant: owner=%q revoked=%t err=%v", owner, revoked, err)
		}
	}
	if id, owner, revoked, err := s.RevokeRefreshGrant(ctx, "refresh-bound", "another-client"); err != nil || revoked || id != "" || owner != "" {
		t.Fatalf("foreign refresh token: id=%q owner=%q revoked=%t err=%v", id, owner, revoked, err)
	}
	if err := authenticateTestGrant(ctx, s, g); err != nil {
		t.Fatalf("wrong client revoked access: %v", err)
	}
	if owner, revoked, err := s.RevokeOAuthGrantByID(ctx, g.GrantID, g.ClientID); err != nil || !revoked || owner != g.UserID {
		t.Fatalf("revoke: owner=%q revoked=%t err=%v", owner, revoked, err)
	}
	if owner, revoked, err := s.RevokeOAuthGrantByID(ctx, g.GrantID, g.ClientID); err != nil || revoked || owner != "" {
		t.Fatalf("repeat: owner=%q revoked=%t err=%v", owner, revoked, err)
	}
	if id, owner, revoked, err := s.RevokeRefreshGrant(ctx, "refresh-bound", g.ClientID); err != nil || revoked || id != "" || owner != "" {
		t.Fatalf("repeat by token: id=%q owner=%q revoked=%t err=%v", id, owner, revoked, err)
	}
	if err := authenticateTestGrant(ctx, s, g); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked access remains valid: %v", err)
	}
}

func TestPostgresRefreshRevocationContinuesAfterRequestCancellation(t *testing.T) {
	s := postgresTestStore(t)
	seedGrantTestStore(t, s)
	ctx := t.Context()
	grant := grantTestIssue(t, s, "cancelled-request", "refresh-original")
	if _, err := s.RotateRefresh(ctx, "refresh-original", "refresh-successor", grant.ClientID, grant.Resource, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET rotated_at = $1 WHERE token_hash = 'refresh-original'`,
		time.Now().Add(-refreshGrace-time.Second).UnixNano()); err != nil {
		t.Fatal(err)
	}
	blocker, err := s.db.BeginTx(ctx, nil)
	testutil.NoError(t, err)
	defer blocker.Rollback()
	// A shared lock permits replay detection and holds the exclusive revocation.
	testutil.NoError(t, acquireAdvisory(ctx, blocker, s.lockNamespace, int32(lockAuthzGate), modeShared))
	waitForRevocation := jobLockWaitProbe(t, s, blocker)
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := s.RotateRefresh(request, "refresh-original", "refresh-successor", grant.ClientID, grant.Resource, time.Minute)
		result <- err
	}()
	waitForRevocation()
	cancel()
	testutil.NoError(t, blocker.Commit())
	select {
	case err := <-result:
		var revoked *RefreshReplayError
		if !errors.As(err, &revoked) || revoked.GrantID != grant.GrantID || revoked.UserID != grant.UserID {
			t.Fatalf("revocation after request cancellation: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("revocation exceeded its independent deadline")
	}
	if err := authenticateTestGrant(ctx, s, grant); !errors.Is(err, ErrInvalid) {
		t.Fatalf("grant stayed active after cancellation: %v", err)
	}
}

func TestCodeOnlyGrantLivesWithoutRefreshToken(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	g := grantTestIssue(t, s, "code-only", "")
	var refreshRows int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_refresh_tokens WHERE grant_id = $1`, g.GrantID).Scan(&refreshRows); err != nil || refreshRows != 0 {
		t.Fatalf("code-only refresh rows: %d (%v)", refreshRows, err)
	}
	if err := authenticateTestGrant(ctx, s, g); err != nil {
		t.Fatalf("code-only access: %v", err)
	}
	if owner, revoked, err := s.RevokeOAuthGrantByID(ctx, g.GrantID, g.ClientID); err != nil || !revoked || owner != g.UserID {
		t.Fatalf("code-only revoke: owner=%q revoked=%t err=%v", owner, revoked, err)
	}
	if err := authenticateTestGrant(ctx, s, g); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked code-only access remains valid: %v", err)
	}
}

func TestRevokeOAuthGrantAndRefreshAreSerialized(t *testing.T) {
	s := grantTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g := grantTestIssue(t, s, "concurrent-grant", "refresh-original")
	start := make(chan struct{})
	revokeResult := make(chan error, 1)
	refreshResult := make(chan error, 1)
	go func() {
		<-start
		revokeResult <- s.RevokeOAuthGrantOwned(ctx, g.GrantID, g.UserID)
	}()
	go func() {
		<-start
		_, err := s.RotateRefresh(ctx, "refresh-original", "refresh-successor", g.ClientID, "", time.Minute)
		refreshResult <- err
	}()
	close(start)
	if err := <-revokeResult; err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := <-refreshResult; err != nil && !errors.Is(err, ErrInvalid) {
		t.Fatalf("refresh: %v", err)
	}
	if err := authenticateTestGrant(ctx, s, g); !errors.Is(err, ErrInvalid) {
		t.Fatalf("access survived concurrent revoke: %v", err)
	}
	if _, err := s.RotateRefresh(ctx, "refresh-successor", "refresh-next", g.ClientID, "", time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatalf("refresh successor survived concurrent revoke: %v", err)
	}
}

func TestRefreshReplayDeadlockAndClockRollback(t *testing.T) {
	s := grantTestStore(t)
	for _, tc := range []struct {
		name       string
		adjustment time.Duration
	}{
		{"past grace", -refreshGrace - time.Second},
		{"clock rollback", 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			oldHash, nextHash := "old-"+tc.name, "next-"+tc.name
			g := grantTestIssue(t, s, tc.name, oldHash)
			if _, err := s.RotateRefresh(ctx, oldHash, nextHash, g.ClientID, "", time.Minute); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET rotated_at = $1 WHERE token_hash = $2`,
				time.Now().Add(tc.adjustment).UnixNano(), oldHash); err != nil {
				t.Fatal(err)
			}
			start := make(chan struct{})
			results := make(chan error, 2)
			for range cap(results) {
				go func() {
					<-start
					_, err := s.RotateRefresh(ctx, oldHash, nextHash, g.ClientID, "", time.Minute)
					results <- err
				}()
			}
			close(start)
			replays := 0
			for range cap(results) {
				err := <-results
				testutil.Requiref(t, errors.Is(err, ErrInvalid), "replay result: %v", err)
				var replay *RefreshReplayError
				if errors.As(err, &replay) {
					testutil.Requiref(t, replay.GrantID == g.GrantID && replay.UserID == g.UserID, "replay identity: %+v", replay)
					replays++
				}
			}
			testutil.Requiref(t, replays == 1, "replays reported after committed revocation: %d", replays)
			if err := authenticateTestGrant(ctx, s, g); !errors.Is(err, ErrInvalid) {
				t.Fatalf("late replay left access valid: %v", err)
			}
		})
	}
}

func TestRefreshGraceReturnsImmediateSuccessorAndExtendsAccess(t *testing.T) {
	s := grantTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req := grantTestCode(t, s, "grace", "first")
	req.AccessTTL, req.RefreshTTL = time.Minute, time.Hour
	g, err := s.ExchangeCode(ctx, req)
	testutil.NoError(t, err)
	var initialAccess, initialRefresh int64
	query := `SELECT access_valid_until, refresh_expires_at FROM oauth_grants WHERE grant_id = $1`
	testutil.NoError(t, s.db.QueryRowContext(ctx, query, g.GrantID).Scan(&initialAccess, &initialRefresh))
	start := make(chan struct{})
	type attempt struct {
		rot Rotation
		err error
	}
	results := make(chan attempt, 2)
	for range cap(results) {
		go func() {
			<-start
			rot, err := s.RotateRefresh(ctx, "first", "second", g.ClientID, g.Resource, 2*time.Minute)
			results <- attempt{rot, err}
		}()
	}
	close(start)
	for range cap(results) {
		got := <-results
		if got.err != nil || got.rot.ActiveHash != "second" || !reflect.DeepEqual(got.rot.Grant, g) {
			t.Fatalf("concurrent rotation: %+v (%v)", got.rot, got.err)
		}
	}
	var rotatedAccess, rotatedRefresh int64
	testutil.NoError(t, s.db.QueryRowContext(ctx, query, g.GrantID).Scan(&rotatedAccess, &rotatedRefresh))
	if rotatedAccess <= initialAccess || rotatedRefresh <= initialRefresh {
		t.Fatalf("rotation did not extend access and sliding refresh bounds: %d %d", rotatedAccess, rotatedRefresh)
	}
	mustExec(t, s.db, `UPDATE oauth_refresh_tokens SET rotated_at = $1 WHERE token_hash = 'first'`,
		time.Now().Add(-175*time.Second).UnixNano())
	// The current key can propose a different successor for the original token.
	// OAuth verifies its derivation against the active hash the store returned.
	const currentKeyCandidate = "current-key-candidate"
	rot, err := s.RotateRefresh(ctx, "first", currentKeyCandidate, g.ClientID, g.Resource, 5*time.Minute)
	testutil.Requiref(t, err == nil && rot.ActiveHash == "second" && reflect.DeepEqual(rot.Grant, g), "grace retry: %+v (%v)", rot, err)
	var candidates int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_refresh_tokens WHERE token_hash = $1`, currentKeyCandidate).Scan(&candidates); err != nil || candidates != 0 {
		t.Fatalf("grace retry inserted a candidate: count=%d err=%v", candidates, err)
	}
	var retriedAccess, retriedRefresh int64
	testutil.NoError(t, s.db.QueryRowContext(ctx, query, g.GrantID).Scan(&retriedAccess, &retriedRefresh))
	if retriedAccess <= rotatedAccess || retriedRefresh != rotatedRefresh {
		t.Fatalf("grace retry expiry: access=%d refresh=%d", retriedAccess, retriedRefresh)
	}
}

func TestRefreshGraceRejectsInvalidSuccessors(t *testing.T) {
	for _, tc := range []struct {
		name, mutation string
	}{
		{"missing link", `replaced_by_hash = NULL WHERE token_hash = 'first'`},
		{"missing row", `replaced_by_hash = 'missing' WHERE token_hash = 'first'`},
		{"other grant", `replaced_by_hash = 'foreign' WHERE token_hash = 'first'`},
		{"expired successor", `expires_at = 0 WHERE token_hash = 'second'`},
		{"unrotated with replacement", `replaced_by_hash = 'third' WHERE token_hash = 'second'`},
		{"self reference", `replaced_by_hash = 'first' WHERE token_hash = 'first'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := grantTestStore(t)
			ctx := t.Context()
			g := grantTestIssue(t, s, "broken", "first")
			grantTestIssue(t, s, "foreign", "foreign")
			if _, err := s.RotateRefresh(ctx, "first", "second", g.ClientID, g.Resource, time.Minute); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET `+tc.mutation); err != nil {
				t.Fatal(err)
			}
			rot, err := s.RotateRefresh(ctx, "first", "candidate", g.ClientID, g.Resource, time.Minute)
			var replay *RefreshReplayError
			testutil.Requiref(t, errors.Is(err, ErrInvalid) && !errors.As(err, &replay) && rot.ActiveHash == "", "invalid successor: %+v (%v)", rot, err)
		})
	}
}

func TestRenewRefreshExtendsSlidingBoundsInPlace(t *testing.T) {
	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run(method, func(t *testing.T) {
			s := grantTestStore(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			publicGrant := grantTestIssue(t, s, "public-"+method, "public-refresh")
			if _, err := s.RenewRefresh(ctx, "public-refresh", publicGrant.ClientID, publicGrant.Resource, time.Minute); !errors.Is(err, ErrInvalid) {
				t.Fatalf("public client accepted by RenewRefresh: %v", err)
			}
			if _, err := s.RotateRefresh(ctx, "public-refresh", "public-next", publicGrant.ClientID, publicGrant.Resource, time.Minute); err != nil {
				t.Fatalf("public rotation failed: %v", err)
			}
			for _, badNext := range []string{"", "public-refresh"} {
				if _, err := s.RotateRefresh(ctx, "public-refresh", badNext, publicGrant.ClientID, publicGrant.Resource, time.Minute); !errors.Is(err, ErrInvalid) {
					t.Fatalf("grace retry accepted invalid nextHash %q: %v", badNext, err)
				}
			}

			client := Client{
				ID:           "confidential-" + method,
				Name:         "Confidential client",
				AuthMethod:   method,
				SecretHash:   "secret-hash",
				RedirectURIs: []string{"https://example.com/callback"},
				GrantTypes:   []string{"authorization_code", "refresh_token"},
			}
			testutil.NoError(t, s.Register(ctx, client, 10))
			req := cimdTestCode(t, s, client, method)
			req.AccessTTL, req.RefreshTTL = time.Minute, time.Hour
			tokenHash := req.RefreshHash
			g, err := s.ExchangeCode(ctx, req)
			testutil.NoError(t, err)

			if rot, err := s.RotateRefresh(ctx, tokenHash, tokenHash+"-next", client.ID, g.Resource, time.Minute); !errors.Is(err, ErrInvalid) {
				t.Fatalf("confidential client accepted by RotateRefresh: %+v (%v)", rot, err)
			}

			past := time.Now().UTC().Add(-20 * time.Minute).UnixNano()
			mustExec(t, s.db, `UPDATE oauth_grants SET last_issued_at = $1, access_valid_until = $2, refresh_expires_at = $3 WHERE grant_id = $4`,
				past, past+int64(time.Minute), time.Now().UTC().Add(30*time.Minute).UnixNano(), g.GrantID)
			mustExec(t, s.db, `UPDATE oauth_refresh_tokens SET expires_at = $1 WHERE token_hash = $2`,
				time.Now().UTC().Add(30*time.Minute).UnixNano(), tokenHash)
			mustExec(t, s.db, `UPDATE oauth_clients SET last_used_at = $1 WHERE client_id = $2`, past, client.ID)

			start := make(chan struct{})
			type attempt struct {
				grant Grant
				err   error
			}
			results := make(chan attempt, 2)
			for range cap(results) {
				go func() {
					<-start
					renewed, err := s.RenewRefresh(ctx, tokenHash, client.ID, g.Resource, 2*time.Minute)
					results <- attempt{renewed, err}
				}()
			}
			close(start)
			for range cap(results) {
				got := <-results
				if got.err != nil || !reflect.DeepEqual(got.grant, g) {
					t.Fatalf("concurrent RenewRefresh: %+v (%v)", got.grant, got.err)
				}
			}

			var rowCount int
			var tokenExpires int64
			var rotated sql.NullInt64
			var replaced sql.NullString
			testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(expires_at) FROM oauth_refresh_tokens WHERE grant_id = $1`, g.GrantID).
				Scan(&rowCount, &tokenExpires))
			testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT rotated_at, replaced_by_hash FROM oauth_refresh_tokens WHERE token_hash = $1`, tokenHash).
				Scan(&rotated, &replaced))
			if rowCount != 1 || rotated.Valid || replaced.Valid {
				t.Fatalf("unexpected refresh token state: count=%d rotated=%+v replaced=%+v", rowCount, rotated, replaced)
			}
			var lastIssued, accessUntil, refreshUntil, clientLastUsed int64
			testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT g.last_issued_at, g.access_valid_until, g.refresh_expires_at, c.last_used_at
				FROM oauth_grants g JOIN oauth_clients c ON c.client_id = g.client_id WHERE g.grant_id = $1`, g.GrantID).
				Scan(&lastIssued, &accessUntil, &refreshUntil, &clientLastUsed))
			minExpectedRefresh := time.Now().UTC().Add(refreshTTL - time.Minute).UnixNano()
			if lastIssued <= past || clientLastUsed <= past || accessUntil <= lastIssued+int64(time.Minute) ||
				refreshUntil < minExpectedRefresh || tokenExpires != refreshUntil {
				t.Fatalf("RenewRefresh did not advance bounds: last=%d access=%d refresh=%d token=%d client=%d",
					lastIssued, accessUntil, refreshUntil, tokenExpires, clientLastUsed)
			}

			cappedAbsolute := time.Now().UTC().Add(10 * time.Minute).UnixNano()
			mustExec(t, s.db, `UPDATE oauth_grants SET absolute_expires_at = $1 WHERE grant_id = $2`, cappedAbsolute, g.GrantID)
			if _, err := s.RenewRefresh(ctx, tokenHash, client.ID, g.Resource, 2*time.Minute); err != nil {
				t.Fatalf("capped RenewRefresh: %v", err)
			}
			testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT g.refresh_expires_at, t.expires_at
				FROM oauth_grants g JOIN oauth_refresh_tokens t ON t.grant_id = g.grant_id WHERE g.grant_id = $1`, g.GrantID).
				Scan(&refreshUntil, &tokenExpires))
			if refreshUntil != cappedAbsolute || tokenExpires != cappedAbsolute {
				t.Fatalf("RenewRefresh exceeded absolute_expires_at=%d: grant=%d token=%d", cappedAbsolute, refreshUntil, tokenExpires)
			}

			mustExec(t, s.db, `UPDATE oauth_refresh_tokens SET rotated_at = $1 WHERE token_hash = $2`, past, tokenHash)
			_, err = s.RenewRefresh(ctx, tokenHash, client.ID, g.Resource, time.Minute)
			var replay *RefreshReplayError
			if !errors.Is(err, ErrInvalid) || errors.As(err, &replay) {
				t.Fatalf("rotated row in RenewRefresh: %v", err)
			}
			if err := authenticateTestGrant(ctx, s, g); err != nil {
				t.Fatalf("RenewRefresh ErrInvalid unexpectedly revoked grant: %v", err)
			}
		})
	}
}
