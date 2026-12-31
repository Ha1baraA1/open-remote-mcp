package agentrelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// defaultVerifyKeys is a comma-separated set of public keys embedded by the release build.
var defaultVerifyKeys string

var ErrSignatureInvalid = errors.New("agent release signature is invalid")

var strictBase64URL = base64.RawURLEncoding.Strict()

// AssetClaim returns the domain-separated text authenticated by an asset signature.
func AssetClaim(version string, tunnelProto int, a Asset) ([]byte, error) {
	if !ValidVersion(version) || tunnelProto < 1 || !validTarget(a.OS, a.Arch, a.Variant) || !validFile(a.SHA256, a.Size) {
		return nil, errors.New("invalid agent release asset claim")
	}
	return fmt.Appendf(nil, "ha1bara-remote-mcp-asset-v%d\nversion=%s\ntunnel_proto=%d\nos=%s\narch=%s\nvariant=%s\nsize=%d\nsha256=%s\n",
		SchemaVersion, version, tunnelProto, a.OS, a.Arch, a.Variant, a.Size, a.SHA256), nil
}

// InstallerClaim returns the domain-separated text authenticated by an installer signature.
func InstallerClaim(version string, a InstallerAsset) ([]byte, error) {
	if !ValidVersion(version) || InstallerRelPath(a.OS, a.Arch, a.Variant, a.Format) == "" || !validFile(a.SHA256, a.Size) {
		return nil, errors.New("invalid agent release installer claim")
	}
	return fmt.Appendf(nil, "ha1bara-remote-mcp-installer-v%d\nversion=%s\nos=%s\narch=%s\nvariant=%s\nformat=%s\nsize=%d\nsha256=%s\n",
		SchemaVersion, version, a.OS, a.Arch, a.Variant, a.Format, a.Size, a.SHA256), nil
}

// KeyID returns the eight-character SHA-256 identifier of an Ed25519 public key.
func KeyID(key ed25519.PublicKey) string {
	if len(key) != ed25519.PublicKeySize {
		return ""
	}
	digest := sha256.Sum256(key)
	return base64.RawURLEncoding.EncodeToString(digest[:6])
}

type Verifier struct {
	keys map[string]ed25519.PublicKey
}

// NewVerifier uses the configured public keys, or the embedded set when that
// list is empty. An entirely unconfigured developer build gets a nil verifier.
func NewVerifier(configured []string) (*Verifier, error) {
	if len(configured) == 0 {
		if defaultVerifyKeys == "" {
			return nil, nil
		}
		configured = strings.Split(defaultVerifyKeys, ",")
	}
	if len(configured) > maxSignaturesPerItem {
		return nil, errors.New("agent release allows at most four verification keys")
	}
	v := &Verifier{keys: make(map[string]ed25519.PublicKey, len(configured))}
	for i, raw := range configured {
		key := ed25519.PublicKey(decodeKey(raw, ed25519.PublicKeySize))
		if key == nil {
			return nil, fmt.Errorf("invalid agent release verification key at index %d", i)
		}
		id := KeyID(key)
		if _, exists := v.keys[id]; exists {
			return nil, fmt.Errorf("duplicate agent release verification key at index %d", i)
		}
		v.keys[id] = key
	}
	return v, nil
}

// KeyIDs lists trusted public key IDs in a stable order.
func (v *Verifier) KeyIDs() []string {
	if v == nil || len(v.keys) == 0 {
		return []string{}
	}
	return slices.Sorted(maps.Keys(v.keys))
}

func (v *Verifier) VerifyAsset(version string, tunnelProto int, a Asset) error {
	claim, err := AssetClaim(version, tunnelProto, a)
	if err != nil {
		return errors.Join(ErrSignatureInvalid, err)
	}
	return v.verify(claim, a.Signatures)
}

func (v *Verifier) VerifyOffer(offer Offer) error {
	return v.VerifyAsset(offer.Version, offer.TunnelProto, Asset{
		OS: offer.OS, Arch: offer.Arch, Variant: offer.Variant,
		Size: offer.Size, SHA256: offer.SHA256, Signatures: offer.Signatures,
	})
}

func (v *Verifier) VerifyInstaller(version string, a InstallerAsset) error {
	claim, err := InstallerClaim(version, a)
	if err != nil {
		return errors.Join(ErrSignatureInvalid, err)
	}
	return v.verify(claim, a.Signatures)
}

func (v *Verifier) verify(claim []byte, signatures []Signature) error {
	if v == nil || !validSignatures(signatures) {
		return ErrSignatureInvalid
	}
	for _, signature := range signatures {
		if key := v.keys[signature.KeyID]; key != nil {
			raw := decodeBase64URL(signature.Sig, ed25519.SignatureSize)
			if ed25519.Verify(key, claim, raw) {
				return nil
			}
		}
	}
	return ErrSignatureInvalid
}

type Signer struct {
	keys []signingKey
}

type signingKey struct {
	id  string
	key ed25519.PrivateKey
}

// NewSigner accepts one to four ed25519-prefixed raw base64url private keys.
func NewSigner(encoded []string) (*Signer, error) {
	if len(encoded) == 0 || len(encoded) > maxSignaturesPerItem {
		return nil, errors.New("agent release requires one to four signing keys")
	}
	s := &Signer{keys: make([]signingKey, 0, len(encoded))}
	ids := make(map[string]bool, len(encoded))
	for i, raw := range encoded {
		key := ed25519.PrivateKey(decodeKey(raw, ed25519.PrivateKeySize))
		if key == nil || !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
			return nil, fmt.Errorf("invalid agent release signing key at index %d", i)
		}
		id := KeyID(key.Public().(ed25519.PublicKey))
		if ids[id] {
			return nil, fmt.Errorf("duplicate agent release signing key at index %d", i)
		}
		ids[id] = true
		s.keys = append(s.keys, signingKey{id: id, key: key})
	}
	return s, nil
}

func (s *Signer) SignAsset(version string, tunnelProto int, a Asset) ([]Signature, error) {
	return s.sign(AssetClaim(version, tunnelProto, a))
}

func (s *Signer) SignInstaller(version string, a InstallerAsset) ([]Signature, error) {
	return s.sign(InstallerClaim(version, a))
}

func (s *Signer) sign(claim []byte, err error) ([]Signature, error) {
	if err != nil {
		return nil, err
	}
	if s == nil || len(s.keys) == 0 {
		return nil, errors.New("agent release signer has no signing keys")
	}
	out := make([]Signature, 0, len(s.keys))
	for _, entry := range s.keys {
		out = append(out, Signature{
			KeyID: entry.id,
			Sig:   base64.RawURLEncoding.EncodeToString(ed25519.Sign(entry.key, claim)),
		})
	}
	return out, nil
}

func validSignatures(signatures []Signature) bool {
	if len(signatures) > maxSignaturesPerItem {
		return false
	}
	for i, signature := range signatures {
		if decodeBase64URL(signature.KeyID, 6) == nil || decodeBase64URL(signature.Sig, ed25519.SignatureSize) == nil {
			return false
		}
		for _, prior := range signatures[:i] {
			if prior.KeyID == signature.KeyID {
				return false
			}
		}
	}
	return true
}

func decodeKey(raw string, size int) []byte {
	material, ok := strings.CutPrefix(raw, "ed25519:")
	if !ok {
		return nil
	}
	return decodeBase64URL(material, size)
}

func decodeBase64URL(raw string, size int) []byte {
	if len(raw) != strictBase64URL.EncodedLen(size) {
		return nil
	}
	data, err := strictBase64URL.DecodeString(raw)
	if err != nil || len(data) != size {
		return nil
	}
	return data
}
