package oauth

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"net/url"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestNewKeyringDerivation(t *testing.T) {
	root := bytes.Repeat([]byte{0x11}, 32)
	ring, err := NewKeyring(root, nil)
	testutil.NoError(t, err)
	clear(root)
	if ring.primaryKID != "jMT11tVE" || hex.EncodeToString(ring.primaryRefreshKey[:]) !=
		"f61ee324c38e118d8f6ab6b61528cc026a45cb47a7f7b374580ccb4b1d140b44" {
		t.Fatal("OAuth key derivation differs from the HKDF-SHA256 test vector")
	}
}

func TestNewKeyringRejectsInvalidRoots(t *testing.T) {
	root := func(fill byte) []byte { return bytes.Repeat([]byte{fill}, 32) }
	primary := root(1)
	for _, tc := range []struct {
		name     string
		primary  []byte
		previous [][]byte
	}{
		{name: "missing primary", previous: [][]byte{root(2)}},
		{name: "long primary", primary: make([]byte, 33)},
		{name: "truncated previous", primary: primary, previous: [][]byte{make([]byte, 31)}},
		{name: "duplicate primary", primary: primary, previous: [][]byte{root(1)}},
		{name: "duplicate previous", primary: primary, previous: [][]byte{root(2), root(2)}},
		{name: "too many previous", primary: primary, previous: [][]byte{root(2), root(3), root(4), root(5), root(6)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ring, err := NewKeyring(tc.primary, tc.previous); err == nil || ring != nil {
				t.Fatal("invalid roots were accepted")
			}
		})
	}
	if _, err := NewKeyring(primary, [][]byte{root(2), root(3), root(4), root(5)}); err != nil {
		t.Fatalf("four previous roots rejected: %v", err)
	}
}

func TestRefreshGraceAcrossRootRotation(t *testing.T) {
	fixture := revocationTestServer(t, true)
	oldRoot, newRoot := bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x22}, 32)
	restart := func(primary []byte, previous [][]byte) *Server {
		t.Helper()
		ring, err := NewKeyring(primary, previous)
		testutil.NoError(t, err)
		cfg := fixture.cfg
		cfg.Keyring = ring
		s, err := New(context.Background(), cfg, fixture.db, fixture.log)
		testutil.NoError(t, err)
		return s
	}
	refresh := func(s *Server, raw string) revocationTokens {
		t.Helper()
		return revocationTokenRequest(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {raw}}, http.StatusOK)
	}
	old := restart(oldRoot, nil)
	first := revocationIssue(t, old)
	second := refresh(old, first.Refresh)
	current := restart(newRoot, nil)
	failed := revocationTokenRequest(t, current, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.Refresh}}, http.StatusBadRequest)
	testutil.Require(t, failed.Access == "" && failed.Refresh == "", "grace retry without the historical root returned tokens")
	rotated := restart(newRoot, [][]byte{bytes.Repeat([]byte{0x23}, 32), oldRoot})
	for _, access := range []string{first.Access, second.Access} {
		if _, err := rotated.Authenticate(context.Background(), access); err != nil {
			t.Fatalf("historical signing key rejected during rotation: %v", err)
		}
	}
	if retry := refresh(rotated, first.Refresh); retry.Refresh != second.Refresh {
		t.Fatal("grace retry under the historical root did not return the existing successor")
	}
	third := refresh(rotated, second.Refresh)
	if want := nextRefreshToken(&rotated.cfg.Keyring.primaryRefreshKey, second.Refresh); third.Refresh != want || third.Refresh == second.Refresh {
		t.Fatal("new rotation did not use the primary refresh key")
	}
	if retry := refresh(rotated, second.Refresh); retry.Refresh != third.Refresh {
		t.Fatal("grace retry did not return the immediate successor issued under the primary root")
	}
	if _, err := old.Authenticate(context.Background(), third.Access); err == nil {
		t.Fatal("new access token was signed with the historical key")
	}
	if _, err := current.Authenticate(context.Background(), first.Access); err == nil {
		t.Fatal("JWT verified with a removed historical key")
	}
	if _, err := current.Authenticate(context.Background(), third.Access); err != nil {
		t.Fatalf("JWT signed with current key was rejected: %v", err)
	}
	refresh(current, third.Refresh)
}
