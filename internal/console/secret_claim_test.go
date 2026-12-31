package console

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console/secrets"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func secretRequest(key string, info requestInfo) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	if info.userID != "" {
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, info))
	}
	r.SetPathValue("key", key)
	return r
}

func TestOneTimeSecretUsesStableUserID(t *testing.T) {
	var pending secrets.Store[string]
	now := func() time.Time { return time.Unix(100, 0) }
	key, err := pending.Issue("", "user-a", now, func() (string, string, error) { return "id", "secret", nil })
	testutil.NoError(t, err)
	r := secretRequest(key, requestInfo{user: "same-name", userID: "user-b"})
	if _, ok := claimSecret(httptest.NewRecorder(), r, &pending, now); ok {
		t.Fatal("different account with same display name could read secret")
	}
	alice := secretRequest(key, requestInfo{user: "same-name", userID: "user-a"})
	if value, ok := claimSecret(httptest.NewRecorder(), alice, &pending, now); !ok || value != "secret" {
		t.Fatal("owner could not read a secret after display name change")
	}
	if _, err := pending.Issue("", "", now, func() (string, string, error) { t.Fatal("empty owner issued credential"); return "", "", nil }); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("empty owner accepted: %v", err)
	}
}

func TestOneTimeSecretClaimSafety(t *testing.T) {
	var pending secrets.Store[string]
	now := func() time.Time { return time.Unix(100, 0) }
	key, err := pending.Issue("id", "alice", now, func() (string, string, error) { return "id", "private", nil })
	testutil.NoError(t, err)
	for _, tc := range []struct {
		name, user, method, purpose string
		status                      int
		code                        string
	}{
		{"unauthenticated", "", http.MethodPost, "", http.StatusNotFound, "token_unavailable"},
		{"wrong user", "bob", http.MethodPost, "", http.StatusNotFound, "token_unavailable"},
		{"read", "alice", http.MethodGet, "", http.StatusBadRequest, "token_claim_direct"},
		{"prefetch", "alice", http.MethodPost, "navigate, PREFETCH;prerender", http.StatusBadRequest, "token_claim_direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := secretRequest(key, requestInfo{userID: tc.user})
			r.Method = tc.method
			r.Header.Set("Sec-Purpose", tc.purpose)
			w := httptest.NewRecorder()
			if value, ok := claimSecret(w, r, &pending, now); ok || value != "" || w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) {
				t.Fatalf("unsafe claim: value=%q, ok=%v, status=%d, body=%s", value, ok, w.Code, w.Body.String())
			}
		})
	}
	responses := make(chan bool, 2)
	for range 2 {
		go func() {
			r := secretRequest(key, requestInfo{userID: "alice"})
			value, ok := claimSecret(httptest.NewRecorder(), r, &pending, now)
			responses <- ok && value == "private"
		}()
	}
	if a, b := <-responses, <-responses; a == b {
		t.Fatal("exactly one concurrent claim must succeed")
	}
}
