package oauth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestAuthenticateRejectsMalformedSignedJWT(t *testing.T) {
	s := revocationTestServer(t, false)
	access := revocationIssue(t, s).Access
	if _, err := s.Authenticate(context.Background(), access); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(access, ".")
	header, err := jwtEncoding.DecodeString(parts[0])
	testutil.NoError(t, err)
	claims, err := jwtEncoding.DecodeString(parts[1])
	testutil.NoError(t, err)
	for _, tc := range []struct {
		name         string
		part         string
		old, replace string
	}{
		{name: "wrong algorithm", part: "header", old: `"EdDSA"`, replace: `"ES256"`},
		{name: "wrong type", part: "header", old: `"JWT"`, replace: `"at+jwt"`},
		{name: "unknown header", part: "header", old: `{`, replace: `{"extra":"value",`},
		{name: "duplicate header", part: "header", old: `{`, replace: `{"typ":"JWT",`},
		{name: "case variant header", part: "header", old: `"typ"`, replace: `"Typ"`},
		{name: "unknown claim", part: "claims", old: `{`, replace: `{"extra":"value",`},
		{name: "duplicate claim", part: "claims", old: `{`, replace: `{"ver":0,`},
		{name: "case variant claim", part: "claims", old: `"sub"`, replace: `"Sub"`},
		{name: "missing zero-valued epoch", part: "claims", old: `"ver":0,`, replace: ``},
		{name: "null epoch", part: "claims", old: `"ver":0`, replace: `"ver":null`},
		{name: "string epoch", part: "claims", old: `"ver":0`, replace: `"ver":"0"`},
		{name: "trailing JSON", part: "claims", old: `}`, replace: `}{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := map[string]string{"header": string(header), "claims": string(claims)}
			testutil.Require(t, strings.Contains(original[tc.part], tc.old), "test field is absent")
			original[tc.part] = strings.Replace(original[tc.part], tc.old, tc.replace, 1)
			unsigned := jwtEncoding.EncodeToString([]byte(original["header"])) + "." + jwtEncoding.EncodeToString([]byte(original["claims"]))
			signature := ed25519.Sign(s.cfg.Keyring.signingKey, []byte(unsigned))
			raw := unsigned + "." + jwtEncoding.EncodeToString(signature)
			if _, err := s.Authenticate(context.Background(), raw); !errors.Is(err, errInvalidAccessToken) {
				t.Fatalf("malformed signed JWT: expected invalid access token, got %v", err)
			}
		})
	}
	if _, err := s.Authenticate(context.Background(), access+"\n"); !errors.Is(err, errInvalidAccessToken) {
		t.Fatalf("JWT with a newline: expected invalid access token, got %v", err)
	}
}
