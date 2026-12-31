package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func cimdTestClient(id string) Client {
	return Client{ID: id, Name: "Example client", AuthMethod: "none",
		RedirectURIs: []string{"https://example.com/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}}
}

func TestCIMDCoexistsWithStaticAndDCRRegistrations(t *testing.T) {
	dsn := postgresTestDSN(t)
	ctx := t.Context()
	s, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	initial := assertInitialMigration(t, s.db)
	static := cimdTestClient("https://example.com/static.json")
	static.Static = true
	dynamic := cimdTestClient("existing-dcr")
	testutil.NoError(t, s.SyncStatic(ctx, []Client{static}))
	testutil.NoError(t, s.Register(ctx, dynamic, 2))
	testutil.NoError(t, s.Close())
	reopened, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	defer reopened.Close()
	if got := assertInitialMigration(t, reopened.db); got != initial {
		t.Fatalf("migration timestamp changed: %d, want %d", got, initial)
	}
	for _, want := range []Client{static, dynamic} {
		got, cache, err := reopened.ClientForResolution(ctx, want.ID)
		if err != nil || cache.Revision != 0 || got.Static != want.Static || got.ID != want.ID ||
			got.Name != want.Name || !slices.Equal(got.RedirectURIs, want.RedirectURIs) {
			t.Fatalf("existing client %q changed: %+v, cache=%+v, err=%v", want.ID, got, cache, err)
		}
	}

	expiresAt := time.Now().Add(time.Minute)
	if err := reopened.SaveCIMDClient(ctx, cimdTestClient(static.ID), expiresAt, 0); !errors.Is(err, ErrCIMDChanged) {
		t.Fatalf("CIMD claimed an existing static ID: %v", err)
	}
	testutil.NoError(t, reopened.SyncStatic(ctx, nil))
	if _, _, err := reopened.ClientForResolution(ctx, static.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked static ID was treated as unregistered: %v", err)
	}
	if err := reopened.SaveCIMDClient(ctx, cimdTestClient(static.ID), expiresAt, 0); !errors.Is(err, ErrCIMDChanged) {
		t.Fatalf("CIMD claimed a revoked static ID: %v", err)
	}

	client := cimdTestClient("https://example.com/cimd.json")
	testutil.NoError(t, reopened.SaveCIMDClient(ctx, client, expiresAt, 0))
	if err := reopened.Register(ctx, cimdTestClient("another-dcr"), 2); err != nil {
		t.Fatalf("CIMD used a DCR slot: %v", err)
	}
	if err := reopened.Register(ctx, cimdTestClient("excess-dcr"), 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("DCR registration ignored its limit: %v", err)
	}
}

func TestCIMDMetadataRevisionAndScopedRevocation(t *testing.T) {
	for _, change := range []string{"callback change", "ID mismatch"} {
		t.Run(change, func(t *testing.T) {
			s := grantTestStore(t)
			ctx := t.Context()
			client := cimdTestClient("https://example.com/cimd.json")
			expiresAt := time.Now().Add(time.Minute)
			testutil.NoError(t, s.SaveCIMDClient(ctx, client, expiresAt, 0))
			_, original, err := s.ClientForResolution(ctx, client.ID)
			testutil.Requiref(t, err == nil && original.Revision != 0 && original.ExpiresAt.Equal(expiresAt), "initial CIMD cache=%+v err=%v", original, err)
			unaffected := grantTestIssue(t, s, "unaffected", "unaffected-refresh")
			grant, err := s.ExchangeCode(ctx, cimdTestCode(t, s, client, "existing"))
			testutil.NoError(t, err)
			unusedCode := cimdTestCode(t, s, client, "unused")
			pending := newCIMDTestFlow(t, s, client, "pending")

			client.Name = "Updated client name"
			expiresAt = expiresAt.Add(time.Minute)
			testutil.NoError(t, s.SaveCIMDClient(ctx, client, expiresAt, original.Revision))
			got, current, err := s.ClientForResolution(ctx, client.ID)
			if err != nil || current.Revision <= original.Revision || !current.ExpiresAt.Equal(expiresAt) || got.Name != client.Name {
				t.Fatalf("updated CIMD client=%+v cache=%+v err=%v", got, current, err)
			}
			if err := s.SaveCIMDClient(ctx, client, expiresAt, original.Revision); !errors.Is(err, ErrCIMDChanged) {
				t.Fatalf("stale refresh overwrote newer metadata: %v", err)
			}
			if err := s.InvalidateCIMDClient(ctx, client.ID, original.Revision); !errors.Is(err, ErrCIMDChanged) {
				t.Fatalf("stale invalidation overwrote newer metadata: %v", err)
			}
			if err := authenticateTestGrant(ctx, s, grant); err != nil {
				t.Fatalf("name update or stale invalidation revoked a grant: %v", err)
			}
			if _, err := s.FlowByID(ctx, pending.ID, pending.BindingHash); err != nil {
				t.Fatalf("name update or stale invalidation removed a flow: %v", err)
			}

			if change == "ID mismatch" {
				testutil.NoError(t, s.InvalidateCIMDClient(ctx, client.ID, current.Revision))
				got, invalid, err := s.ClientForResolution(ctx, client.ID)
				if err != nil || invalid.Revision <= current.Revision || invalid.ExpiresAt.After(time.Now()) || len(got.RedirectURIs) != 0 {
					t.Fatalf("mismatched client retained usable metadata: %+v, cache=%+v, err=%v", got, invalid, err)
				}
				if err := s.SaveCIMDClient(ctx, client, expiresAt, invalid.Revision); err != nil {
					t.Fatalf("valid document could not restore the client: %v", err)
				}
			} else {
				client.RedirectURIs = []string{"https://example.com/new-callback"}
				testutil.NoError(t, s.SaveCIMDClient(ctx, client, expiresAt, current.Revision))
			}
			if err := authenticateTestGrant(ctx, s, grant); !errors.Is(err, ErrInvalid) {
				t.Fatalf("stale CIMD access still valid: %v", err)
			}
			if _, err := s.RotateRefresh(ctx, "existing-refresh", "next-refresh", client.ID, grant.Resource, time.Minute); !errors.Is(err, ErrInvalid) {
				t.Fatalf("stale CIMD refresh still valid: %v", err)
			}
			if _, err := s.FlowByID(ctx, pending.ID, pending.BindingHash); !errors.Is(err, ErrInvalid) {
				t.Fatalf("stale CIMD flow was retained: %v", err)
			}
			if _, err := s.ExchangeCode(ctx, unusedCode); !errors.Is(err, ErrInvalid) {
				t.Fatalf("stale CIMD code still valid: %v", err)
			}
			if err := authenticateTestGrant(ctx, s, unaffected); err != nil {
				t.Fatalf("changed CIMD metadata revoked an unrelated grant: %v", err)
			}
		})
	}
}

func newCIMDTestFlow(t *testing.T, s *Store, client Client, label string) Flow {
	t.Helper()
	flow := Flow{ID: "cimd-flow-" + label, ClientID: client.ID, RedirectURI: client.RedirectURIs[0],
		Challenge: "challenge", Scope: "mcp:tools", Resource: "https://mcp.example.com/mcp", BindingHash: "binding"}
	testutil.NoError(t, s.SaveFlow(t.Context(), flow))
	return currentTestOAuthFlow(t, s, flow)
}

func cimdTestCode(t *testing.T, s *Store, client Client, label string) ExchangeCodeRequest {
	t.Helper()
	flow := newCIMDTestFlow(t, s, client, label)
	authenticatePasswordFlow(t, s, flow)
	codeHash := "cimd-code-" + label
	if _, err := s.Consent(t.Context(), flow.ID, flow.BindingHash, "csrf", codeHash, true, device.AllDevicesScope()); err != nil {
		t.Fatal(err)
	}
	return testExchangeCodeRequest(flow, codeHash, "cimd-"+label, label+"-refresh")
}
