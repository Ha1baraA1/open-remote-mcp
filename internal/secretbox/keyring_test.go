package secretbox_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const (
	domain   = "oidc-provider"
	identity = "oidc_providers:google"
	field    = "client_secret"
)

func testRoot(octet byte) []byte {
	return bytes.Repeat([]byte{octet}, 32)
}

func newRing(t *testing.T, primary []byte, previous ...[]byte) *secretbox.Keyring {
	t.Helper()
	ring, err := secretbox.NewKeyring(primary, previous...)
	testutil.NoError(t, err)
	return ring
}

func TestKeyringWireFormatAndAssociatedData(t *testing.T) {
	root := testRoot(0x12)
	ring := newRing(t, root)
	clear(root)
	const kid = "0Oahz6ES"
	const prefix = "enc:v1:" + kid + ":"
	// Independently generated with RFC 5869 HKDF and AES-GCM, using nonce bytes 0 through 11.
	const fixture = prefix + "AAECAwQFBgcICQoLU3byBBRwwFyqYbZ8wQYoe7NfN-9NEBmhEmJc5ZN0"
	const legacyPayload = "AAECAwQFBgcICQoLuIuE1eODkKZz-3s1ktZAYvnQBUUO_TLNne9i0TZ9"
	const draftPayload = "AAECAwQFBgcICQoLQ-lzVlkpXKq0UwPAp7cAkUOUxURLckf19KDzowNC"
	if got := ring.PrimaryKID(); got != kid {
		t.Fatalf("primary key ID = %q, want %q", got, kid)
	}
	pt, gotKID, err := ring.Open(domain, identity, field, fixture)
	testutil.Requiref(t, err == nil && string(pt) == "fixture-secret" && gotKID == kid, "open fixture: plaintext %q, key ID %q, error %v", pt, gotKID, err)
	sealed, err := ring.Seal(domain, identity, field, pt)
	testutil.Requiref(t, err == nil && sealed != fixture, "seal did not produce a fresh envelope: %v", err)
	payload, ok := strings.CutPrefix(sealed, prefix)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	testutil.Requiref(t, err == nil && ok && len(raw) == 12+len(pt)+16, "invalid nonce/ciphertext/tag envelope: %q, %v", sealed, err)
	opened, gotKID, err := newRing(t, testRoot(0x12)).Open(domain, identity, field, sealed)
	testutil.Requiref(t, err == nil && bytes.Equal(opened, pt) && gotKID == kid, "open envelope: plaintext %q, key ID %q, error %v", opened, gotKID, err)

	raw[len(raw)-1] ^= 1
	for _, tt := range []struct {
		name, domain, identity, field, envelope string
	}{
		{"different domain", "device-config", identity, field, sealed},
		{"different record", domain, "oidc_providers:other", field, sealed},
		{"different field", domain, identity, "other_field", sealed},
		{"invalid domain", "a b", identity, field, sealed},
		{"empty identity", domain, "", field, sealed},
		{"ambiguous field", domain, identity, "field:other", sealed},
		{"invalid key ID", domain, identity, field, "enc:v1:0Oahz6E!:" + payload},
		{"padded base64", domain, identity, field, sealed + "="},
		{"folded base64", domain, identity, field, prefix + payload[:1] + "\r\n" + payload[1:]},
		{"short payload", domain, identity, field, prefix + "AAECAw"},
		{"legacy envelope without key ID", domain, identity, field, "enc:v1:" + legacyPayload},
		{"legacy payload relabeled with key ID", domain, identity, field, prefix + legacyPayload},
		{"draft envelope", domain, identity, field, "enc:v2:" + kid + ":" + draftPayload},
		{"draft payload relabeled to version one", domain, identity, field, prefix + draftPayload},
		{"tampered tag", domain, identity, field, prefix + base64.RawURLEncoding.EncodeToString(raw)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pt, kid, err := ring.Open(tt.domain, tt.identity, tt.field, tt.envelope)
			testutil.Requiref(t, err != nil && pt == nil && kid == "", "open accepted an invalid envelope or associated data: %q, %q, %v", pt, kid, err)
		})
	}
}

func TestKeyringRewrap(t *testing.T) {
	oldRoot := testRoot(0x34)
	oldRing := newRing(t, oldRoot)
	oldEnvelope, err := oldRing.Seal(domain, identity, field, []byte("rotated-secret"))
	testutil.NoError(t, err)
	primary := testRoot(0x56)
	ring := newRing(t, primary, testRoot(0x78), oldRoot)
	missingOld := newRing(t, primary)
	clear(oldRoot)
	newEnvelope, changed, err := ring.Rewrap(domain, identity, field, oldEnvelope)
	testutil.Requiref(t, err == nil && changed && newEnvelope != oldEnvelope, "rewrap with historical root: changed %v, error %v", changed, err)
	pt, kid, err := missingOld.Open(domain, identity, field, newEnvelope)
	if err != nil || string(pt) != "rotated-secret" || kid != ring.PrimaryKID() {
		t.Fatalf("open after rewrap: plaintext %q, key ID %q, error %v", pt, kid, err)
	}
	got, changed, err := ring.Rewrap(domain, identity, field, newEnvelope)
	testutil.Requiref(t, err == nil && !changed && got == newEnvelope, "rewrap with primary root: changed %v, error %v", changed, err)
	if _, _, err := ring.Rewrap(domain, "wrong-record", field, newEnvelope); err == nil {
		t.Fatal("rewrap skipped authentication for a primary envelope")
	}
	_, _, err = missingOld.Rewrap(domain, identity, field, oldEnvelope)
	var unknown *secretbox.UnknownKeyError
	testutil.Requiref(t, errors.As(err, &unknown) && unknown.KID == oldRing.PrimaryKID(), "rewrap with missing key: %v", err)
}

func TestNewKeyringRejectsInvalidRoots(t *testing.T) {
	primary := testRoot(1)
	for _, tt := range []struct {
		name     string
		primary  []byte
		previous [][]byte
	}{
		{"empty primary", nil, nil},
		{"short primary", make([]byte, 31), nil},
		{"long historical root", primary, [][]byte{make([]byte, 33)}},
		{"duplicate primary", primary, [][]byte{testRoot(1)}},
		{"duplicate historical roots", primary, [][]byte{testRoot(2), testRoot(2)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := secretbox.NewKeyring(tt.primary, tt.previous...); err == nil {
				t.Fatal("accepted invalid keyring")
			}
		})
	}
}

func TestKeyringPayloadBounds(t *testing.T) {
	ring := newRing(t, testRoot(0x34))
	const maxPlaintext = 1 << 20
	for _, size := range []int{0, maxPlaintext} {
		plaintext := make([]byte, size)
		sealed, err := ring.Seal(domain, identity, field, plaintext)
		testutil.Requiref(t, err == nil, "seal %d bytes: %v", size, err)
		opened, _, err := ring.Open(domain, identity, field, sealed)
		testutil.Requiref(t, err == nil && bytes.Equal(opened, plaintext), "round trip of %d bytes failed: %v", size, err)
		if size == maxPlaintext {
			if _, _, err := ring.Open(domain, identity, field, sealed+"A"); err == nil {
				t.Fatal("open accepted a ciphertext above its limit")
			}
		}
	}
	if _, err := ring.Seal(domain, identity, field, make([]byte, maxPlaintext+1)); err == nil {
		t.Fatal("seal accepted a plaintext above its limit")
	}
}

func TestKeyringConcurrentDomains(t *testing.T) {
	ring := newRing(t, testRoot(0x34))
	var wg sync.WaitGroup
	for worker := range 32 {
		wg.Go(func() {
			selectedDomain := domain
			if worker%2 == 0 {
				selectedDomain = "device-config"
			}
			record := fmt.Sprintf("record-%d", worker)
			plaintext := []byte(fmt.Sprintf("secret-%d", worker))
			sealed, err := ring.Seal(selectedDomain, record, field, plaintext)
			if err != nil {
				t.Errorf("seal %s: %v", selectedDomain, err)
				return
			}
			opened, _, err := ring.Open(selectedDomain, record, field, sealed)
			if err != nil || !bytes.Equal(opened, plaintext) {
				t.Errorf("open %s: %q, %v", selectedDomain, opened, err)
			}
		})
	}
	wg.Wait()
}
