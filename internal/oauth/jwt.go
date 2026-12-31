package oauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const maxBearerBytes = 8192

var (
	errInvalidAccessToken = errors.New("invalid access token")
	jwtEncoding           = base64.RawURLEncoding.Strict()
)

type accessHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
	KeyID     string `json:"kid"`
}

type accessClaims struct {
	Issuer    string `json:"iss"`
	UserID    string `json:"sub"`
	Audience  string `json:"aud"`
	ClientID  string `json:"client_id"`
	GrantID   string `json:"grant_id"`
	Scope     string `json:"scope"`
	ID        string `json:"jti"`
	Version   int64  `json:"ver"`
	UserEpoch int64  `json:"uver"`
	IssuedAt  int64  `json:"iat"`
	Expires   int64  `json:"exp"`
}

func (s *Server) issueAccess(grant store.Grant, id string, now time.Time) (string, error) {
	ring := s.cfg.Keyring
	header, err := json.Marshal(accessHeader{Algorithm: "EdDSA", Type: "JWT", KeyID: ring.primaryKID})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(accessClaims{
		Issuer: s.cfg.BaseURL, UserID: grant.UserID, Audience: grant.Resource,
		ClientID: grant.ClientID, GrantID: grant.GrantID, Scope: grant.Scope, ID: id, Version: grant.Epoch, UserEpoch: grant.UserEpoch,
		IssuedAt: now.Unix(), Expires: now.Add(s.cfg.AccessTokenTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	message := jwtEncoding.EncodeToString(header) + "." + jwtEncoding.EncodeToString(claims)
	signature := ed25519.Sign(ring.signingKey, []byte(message))
	return message + "." + jwtEncoding.EncodeToString(signature), nil
}

// Authenticate verifies the token (either a Personal Access Token or an OAuth
// Ed25519 JWT) and checks all revocation state in one query.
// Every failure is closed, including an unavailable database.
func (s *Server) Authenticate(ctx context.Context, rawBearer string) (Identity, error) {
	if len(rawBearer) == 0 || len(rawBearer) > maxBearerBytes {
		return Identity{}, errInvalidAccessToken
	}
	if strings.HasPrefix(rawBearer, store.PATPrefix) {
		return s.authenticatePAT(ctx, rawBearer)
	}
	claims, err := s.verifyAccess(rawBearer)
	if err != nil {
		return Identity{}, err
	}
	scope, err := s.checkAccessGrant(ctx, claims)
	if err != nil {
		return Identity{}, errInvalidAccessToken
	}
	return Identity{
		UserID:      claims.UserID,
		ClientID:    claims.ClientID,
		GrantID:     claims.GrantID,
		Version:     claims.Version,
		UserEpoch:   claims.UserEpoch,
		AuthType:    "oauth",
		DeviceScope: scope,
		jwtExpires:  claims.Expires,
	}, nil
}

// Recheck reloads the original grant after a request body has been buffered.
func (s *Server) Recheck(ctx context.Context, id Identity) (device.DeviceScope, []string, error) {
	switch id.AuthType {
	case "pat":
		return s.db.RecheckAccessToken(ctx, id.TokenID, id.GrantID)
	case "oauth":
		scope, err := s.db.AuthenticateOAuthAccess(ctx, id.Version, id.UserID, id.UserEpoch, id.ClientID, id.GrantID)
		if err != nil || id.jwtExpires <= time.Now().Unix() {
			return device.DeviceScope{}, nil, errInvalidAccessToken
		}
		return scope, nil, nil
	default:
		return device.DeviceScope{}, nil, errInvalidAccessToken
	}
}

func (s *Server) checkAccessGrant(ctx context.Context, claims accessClaims) (device.DeviceScope, error) {
	return s.db.AuthenticateOAuthAccess(ctx, claims.Version, claims.UserID, claims.UserEpoch, claims.ClientID, claims.GrantID)
}

// verifyAccess checks only the signed JWT; callers must also check the grant
// and epoch in the store before accepting or revoking it.
func (s *Server) verifyAccess(rawBearer string) (accessClaims, error) {
	if len(rawBearer) == 0 || len(rawBearer) > maxBearerBytes || strings.ContainsAny(rawBearer, "\r\n") {
		return accessClaims{}, errInvalidAccessToken
	}
	parts := strings.Split(rawBearer, ".")
	if len(parts) != 3 {
		return accessClaims{}, errInvalidAccessToken
	}
	var header accessHeader
	if !decodeJWTFields(parts[0], &header) || header.Algorithm != "EdDSA" || header.Type != "JWT" {
		return accessClaims{}, errInvalidAccessToken
	}
	key, ok := s.cfg.Keyring.verifyKeys[header.KeyID]
	if !ok {
		return accessClaims{}, errInvalidAccessToken
	}
	sig, err := jwtEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return accessClaims{}, errInvalidAccessToken
	}
	var claims accessClaims
	if !decodeJWTFields(parts[1], &claims) {
		return accessClaims{}, errInvalidAccessToken
	}
	now := time.Now().Unix()
	if claims.Issuer != s.cfg.BaseURL || claims.Audience != s.cfg.BaseURL+"/mcp" ||
		claims.UserID == "" || claims.ClientID == "" || !validRandom(claims.GrantID) || claims.Scope != scopeTools ||
		!validRandom(claims.ID) || claims.Version < 0 || claims.UserEpoch < 1 || claims.IssuedAt <= 0 || claims.IssuedAt > now+30 ||
		claims.Expires <= now || claims.Expires <= claims.IssuedAt || claims.Expires-claims.IssuedAt > int64(time.Hour/time.Second) {
		return accessClaims{}, errInvalidAccessToken
	}
	return claims, nil
}

// JWT field names are case sensitive and all locally issued fields are required.
var jwtFields = strictjson.FieldRules{
	reflect.TypeFor[accessHeader](): {"alg": strictjson.Required, "typ": strictjson.Required, "kid": strictjson.Required},
	reflect.TypeFor[accessClaims](): {
		"iss": strictjson.Required, "sub": strictjson.Required, "aud": strictjson.Required,
		"client_id": strictjson.Required, "grant_id": strictjson.Required, "scope": strictjson.Required,
		"jti": strictjson.Required, "ver": strictjson.Required, "uver": strictjson.Required,
		"iat": strictjson.Required, "exp": strictjson.Required,
	},
}

func decodeJWTFields(part string, dst any) bool {
	data, err := jwtEncoding.DecodeString(part)
	opts := strictjson.Options{MaxDepth: 1, RequireExactFieldNames: true, FieldRules: jwtFields}
	return err == nil && strictjson.DecodeBytes(data, dst, opts) == nil
}

func (s *Server) authenticatePAT(ctx context.Context, rawBearer string) (Identity, error) {
	return authenticatePAT(ctx, s.db, rawBearer)
}

// PATOnly authenticates personal access tokens without requiring OAuth keys or routes.
type PATOnly struct{ db *store.Store }

func NewPATOnly(db *store.Store) *PATOnly { return &PATOnly{db: db} }

func (p *PATOnly) Authenticate(ctx context.Context, rawBearer string) (Identity, error) {
	if p == nil || p.db == nil || len(rawBearer) > maxBearerBytes {
		return Identity{}, errInvalidAccessToken
	}
	return authenticatePAT(ctx, p.db, rawBearer)
}

func (p *PATOnly) Recheck(ctx context.Context, id Identity) (device.DeviceScope, []string, error) {
	return p.db.RecheckAccessToken(ctx, id.TokenID, id.GrantID)
}

func authenticatePAT(ctx context.Context, db *store.Store, rawBearer string) (Identity, error) {
	if !store.ValidPATFormat(rawBearer) {
		return Identity{}, errInvalidAccessToken
	}
	token, err := db.AuthenticateAccessToken(ctx, store.HashPAT(rawBearer))
	if err != nil {
		return Identity{}, errInvalidAccessToken
	}
	return Identity{
		UserID:       token.OwnerUserID,
		ClientID:     store.PATClientPrefix + token.ID,
		GrantID:      token.GrantID,
		Version:      token.Epoch,
		UserEpoch:    token.UserEpoch,
		AuthType:     "pat",
		TokenID:      token.ID,
		DeviceScope:  token.DeviceScope,
		AllowedTools: token.AllowedTools,
	}, nil
}
