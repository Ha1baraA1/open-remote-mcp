// Package secretbox encrypts database secrets with separate keys per feature.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
)

const (
	ciphertextVersion  = "v1"
	ciphertextPrefix   = "enc:" + ciphertextVersion + ":"
	domainKeyInfo      = "ha1bara-remote-mcp secretbox keyring " + ciphertextVersion + " "
	rootKeySize        = 32
	keyIDSize          = 6
	ciphertextOverhead = 12 + 16 // AES-GCM nonce and tag.
	maxPlaintextBytes  = 1 << 20
)

var errInvalidCiphertext = errors.New("secretbox: invalid ciphertext")

// Keyring encrypts with the primary root and decrypts with any configured root.
// A Keyring can be used concurrently.
type Keyring struct {
	primary *ringKey
	keys    map[string]*ringKey
}

type ringKey struct {
	kid  string
	root [rootKeySize]byte

	mu    sync.RWMutex
	aeads map[string]cipher.AEAD
}

// UnknownKeyError identifies the missing key by its public key ID.
type UnknownKeyError struct{ KID string }

func (e *UnknownKeyError) Error() string {
	return "secretbox: unknown key ID " + e.KID
}

// NewKeyring copies the roots and rejects malformed keys and duplicate IDs.
func NewKeyring(primary []byte, previous ...[]byte) (*Keyring, error) {
	roots := append([][]byte{primary}, previous...)
	ring := &Keyring{keys: make(map[string]*ringKey, len(roots))}
	for i, root := range roots {
		if len(root) != rootKeySize {
			return nil, errors.New("secretbox: key must be exactly 32 bytes")
		}
		key := &ringKey{aeads: make(map[string]cipher.AEAD)}
		copy(key.root[:], root)
		id, err := hkdf.Key(sha256.New, key.root[:], nil, "ha1bara-remote-mcp secretbox kid", keyIDSize)
		if err != nil {
			return nil, fmt.Errorf("secretbox: derive key ID: %w", err)
		}
		key.kid = base64.RawURLEncoding.EncodeToString(id)
		if _, exists := ring.keys[key.kid]; exists {
			return nil, fmt.Errorf("secretbox: duplicate key ID %s", key.kid)
		}
		ring.keys[key.kid] = key
		if i == 0 {
			ring.primary = key
		}
	}
	return ring, nil
}

// PrimaryKID returns the ID of the root used for newly sealed records.
func (r *Keyring) PrimaryKID() string {
	if r == nil || r.primary == nil {
		return ""
	}
	return r.primary.kid
}

func associatedData(domain, identity, field string) ([]byte, error) {
	if len(domain) == 0 || len(domain) > 64 {
		return nil, errors.New("secretbox: invalid domain")
	}
	for i := range len(domain) {
		c := domain[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return nil, errors.New("secretbox: invalid domain")
		}
	}
	if len(identity) == 0 || len(identity) > 512 || strings.ContainsRune(identity, 0) ||
		len(field) == 0 || len(field) > 128 || strings.ContainsAny(field, ":\x00") {
		return nil, errors.New("secretbox: invalid associated data")
	}
	return []byte(identity + ":" + field), nil
}

func (k *ringKey) aead(domain string) (cipher.AEAD, error) {
	k.mu.RLock()
	gcm := k.aeads[domain]
	k.mu.RUnlock()
	if gcm != nil {
		return gcm, nil
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	if gcm := k.aeads[domain]; gcm != nil {
		return gcm, nil
	}
	key, err := hkdf.Key(sha256.New, k.root[:], nil, domainKeyInfo+domain, rootKeySize)
	if err != nil {
		return nil, fmt.Errorf("secretbox: derive domain key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secretbox: initialize AES: %w", err)
	}
	gcm, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("secretbox: initialize GCM: %w", err)
	}
	k.aeads[domain] = gcm
	return gcm, nil
}

// Seal stores the primary key ID and a fresh nonce with the authenticated ciphertext.
func (r *Keyring) Seal(domain, identity, field string, pt []byte) (string, error) {
	if r == nil || r.primary == nil {
		return "", errors.New("secretbox: keyring is not initialized")
	}
	if len(pt) > maxPlaintextBytes {
		return "", errors.New("secretbox: plaintext is too large")
	}
	aad, err := associatedData(domain, identity, field)
	if err != nil {
		return "", err
	}
	gcm, err := r.primary.aead(domain)
	if err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nil, pt, aad)
	return ciphertextPrefix + r.primary.kid + ":" + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open validates the envelope and authenticates its contents using the identified key.
func (r *Keyring) Open(domain, identity, field, enc string) (pt []byte, kid string, err error) {
	if r == nil || r.primary == nil {
		return nil, "", errors.New("secretbox: keyring is not initialized")
	}
	aad, err := associatedData(domain, identity, field)
	if err != nil {
		return nil, "", err
	}
	envelope, ok := strings.CutPrefix(enc, ciphertextPrefix)
	if !ok {
		return nil, "", errInvalidCiphertext
	}
	kid, payload, ok := strings.Cut(envelope, ":")
	encoding := base64.RawURLEncoding.Strict()
	if !ok || len(kid) != encoding.EncodedLen(keyIDSize) ||
		len(payload) > encoding.EncodedLen(maxPlaintextBytes+ciphertextOverhead) {
		return nil, "", errInvalidCiphertext
	}
	if id, err := encoding.DecodeString(kid); err != nil || len(id) != keyIDSize {
		return nil, "", errInvalidCiphertext
	}
	// The base64 decoder ignores line breaks, which the envelope forbids.
	if strings.ContainsAny(payload, "\r\n") {
		return nil, "", errInvalidCiphertext
	}
	data, err := encoding.DecodeString(payload)
	if err != nil || len(data) < ciphertextOverhead {
		return nil, "", errInvalidCiphertext
	}
	key := r.keys[kid]
	if key == nil {
		return nil, "", &UnknownKeyError{KID: kid}
	}
	gcm, err := key.aead(domain)
	if err != nil {
		return nil, "", err
	}
	pt, err = gcm.Open(nil, nil, data, aad)
	if err != nil {
		return nil, "", errors.New("secretbox: authentication failed")
	}
	return pt, kid, nil
}

// Rewrap authenticates enc and seals it with the primary key if it used an older key.
func (r *Keyring) Rewrap(domain, identity, field, enc string) (out string, changed bool, err error) {
	pt, kid, err := r.Open(domain, identity, field, enc)
	if err != nil {
		return "", false, err
	}
	if kid == r.primary.kid {
		return enc, false, nil
	}
	out, err = r.Seal(domain, identity, field, pt)
	return out, err == nil, err
}
