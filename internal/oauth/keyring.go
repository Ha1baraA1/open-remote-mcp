package oauth

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

const (
	hkdfInfoJWT     = "ha1bara-remote-mcp oauth jwt ed25519 v1"
	hkdfInfoRefresh = "ha1bara-remote-mcp oauth refresh chain v1"
	maxPreviousKeys = 4
	rootKeySize     = 32
)

// Keyring signs with the primary root and verifies tokens from all configured roots.
// The derived keys are immutable and can be shared across requests.
type Keyring struct {
	primaryKID        string
	signingKey        ed25519.PrivateKey
	verifyKeys        map[string]ed25519.PublicKey
	primaryRefreshKey [rootKeySize]byte
	refreshKeys       [][rootKeySize]byte
}

// NewKeyring derives separate signing and refresh keys without retaining the roots.
func NewKeyring(primary []byte, previous [][]byte) (*Keyring, error) {
	if len(previous) > maxPreviousKeys {
		return nil, errors.New("oauth: at most four previous roots are allowed")
	}
	roots := append([][]byte{primary}, previous...)
	ring := &Keyring{
		verifyKeys:  make(map[string]ed25519.PublicKey, len(roots)),
		refreshKeys: make([][rootKeySize]byte, 0, len(roots)),
	}
	for i, root := range roots {
		if len(root) != rootKeySize {
			return nil, errors.New("oauth: roots must be exactly 32 bytes")
		}
		seed, err := hkdf.Key(sha256.New, root, nil, hkdfInfoJWT, ed25519.SeedSize)
		if err != nil {
			return nil, errors.New("oauth: derive signing key")
		}
		private := ed25519.NewKeyFromSeed(seed)
		clear(seed)
		public := private.Public().(ed25519.PublicKey)
		if i > 0 {
			clear(private)
		}
		sum := sha256.Sum256(public)
		kid := base64.RawURLEncoding.EncodeToString(sum[:6])
		if _, exists := ring.verifyKeys[kid]; exists {
			return nil, errors.New("oauth: duplicate key ID")
		}
		refresh, err := hkdf.Key(sha256.New, root, nil, hkdfInfoRefresh, rootKeySize)
		if err != nil {
			clear(private)
			return nil, errors.New("oauth: derive refresh key")
		}
		refreshKey := [rootKeySize]byte(refresh)
		clear(refresh)
		ring.verifyKeys[kid] = public
		ring.refreshKeys = append(ring.refreshKeys, refreshKey)
		if i == 0 {
			ring.primaryKID = kid
			ring.signingKey = private
			ring.primaryRefreshKey = refreshKey
		}
	}
	return ring, nil
}

func nextRefreshToken(key *[rootKeySize]byte, raw string) string {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("ha1bara-remote-mcp refresh token v1\x00"))
	mac.Write([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
