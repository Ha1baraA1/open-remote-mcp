package config

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// MinPasswordIterations enforces a safe PBKDF2-HMAC-SHA256 work factor.
	MinPasswordIterations = 100000
	// MaxPasswordIterations prevents denial-of-service from excessive work factors.
	MaxPasswordIterations = 5000000
	// DefaultPasswordIterations is used when generating new password hashes.
	DefaultPasswordIterations = 600000

	minPasswordSaltBytes = 16
	maxPasswordSaltBytes = 64
	passwordHashBytes    = 32
	MinPasswordBytes     = 12
	MaxPasswordBytes     = 1024
)

// passwordSlots is shared by all hashing and verification entry points.
var passwordSlots = make(chan struct{}, 4)

// ValidatePassword applies the byte limits used for all new local passwords.
func ValidatePassword(password string) error {
	if len(password) < MinPasswordBytes || len(password) > MaxPasswordBytes || strings.ContainsRune(password, 0) {
		return errors.New("password must be 12 to 1024 bytes without NUL")
	}
	return nil
}

func acquirePasswordSlot(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case passwordSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// PasswordHash holds a parsed PBKDF2-HMAC-SHA256 password hash.
type PasswordHash struct {
	iterations int
	salt       []byte
	hash       []byte
}

// HashPassword generates a $pbkdf2-sha256$i=<iter>$<base64_salt>$<base64_hash> string.
func HashPassword(password string) (string, error) {
	return HashPasswordContext(context.Background(), password)
}

// HashPasswordContext permits cancelled requests to stop waiting for a slot.
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	return hashPassword(ctx, password, DefaultPasswordIterations)
}

// HashPasswordWithIterations generates a PBKDF2-HMAC-SHA256 password hash with
// an explicit iteration count within [MinPasswordIterations, MaxPasswordIterations].
func HashPasswordWithIterations(password string, iterations int) (string, error) {
	return hashPassword(context.Background(), password, iterations)
}

func hashPassword(ctx context.Context, password string, iterations int) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	if iterations < MinPasswordIterations || iterations > MaxPasswordIterations {
		return "", fmt.Errorf("password hash iterations must be between %d and %d", MinPasswordIterations, MaxPasswordIterations)
	}
	if err := acquirePasswordSlot(ctx); err != nil {
		return "", err
	}
	defer func() { <-passwordSlots }()
	salt := make([]byte, minPasswordSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, iterations, passwordHashBytes)
	if err != nil {
		return "", fmt.Errorf("derive password hash: %w", err)
	}
	return fmt.Sprintf("$pbkdf2-sha256$i=%d$%s$%s",
		iterations,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(derived),
	), nil
}

// ParsePasswordHash validates and parses a $pbkdf2-sha256$i=<iter>$<base64_salt>$<base64_hash> string.
// Errors deliberately omit the input value so hashes never leak into logs.
func ParsePasswordHash(encoded string) (*PasswordHash, error) {
	if encoded == "" || len(encoded) > 512 || strings.ContainsAny(encoded, "\r\n\x00") {
		return nil, errors.New("invalid password hash format")
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "pbkdf2-sha256" {
		return nil, errors.New("password hash must use $pbkdf2-sha256$i=<iter>$<base64_salt>$<base64_hash>")
	}
	iterRaw, ok := strings.CutPrefix(parts[2], "i=")
	if !ok || iterRaw == "" {
		return nil, errors.New("password hash missing iteration count")
	}
	iterations, err := strconv.Atoi(iterRaw)
	if err != nil || iterations < MinPasswordIterations || iterations > MaxPasswordIterations {
		return nil, fmt.Errorf("password hash iterations must be between %d and %d", MinPasswordIterations, MaxPasswordIterations)
	}
	salt, err := base64.StdEncoding.Strict().DecodeString(parts[3])
	if err != nil || len(salt) < minPasswordSaltBytes || len(salt) > maxPasswordSaltBytes {
		return nil, errors.New("password hash salt must be standard base64 of at least 16 bytes")
	}
	hash, err := base64.StdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(hash) != passwordHashBytes {
		return nil, errors.New("password hash digest must be standard base64 of exactly 32 bytes")
	}
	return &PasswordHash{
		iterations: iterations,
		salt:       salt,
		hash:       hash,
	}, nil
}

// Verify checks whether password matches the stored PBKDF2-HMAC-SHA256 hash in constant time.
func (h *PasswordHash) Verify(password string) bool {
	ok, _ := h.VerifyContext(context.Background(), password)
	return ok
}

// VerifyContext checks a password using the process-wide PBKDF2 concurrency limit.
func (h *PasswordHash) VerifyContext(ctx context.Context, password string) (bool, error) {
	if h == nil || len(h.hash) != passwordHashBytes || len(h.salt) < minPasswordSaltBytes || h.iterations < MinPasswordIterations {
		return false, nil
	}
	if err := acquirePasswordSlot(ctx); err != nil {
		return false, err
	}
	defer func() { <-passwordSlots }()
	if ValidatePassword(password) != nil {
		// Still run PBKDF2 against a dummy input so timing does not leak length checks.
		_, _ = pbkdf2.Key(sha256.New, "invalid", h.salt, h.iterations, passwordHashBytes)
		return false, nil
	}
	derived, err := pbkdf2.Key(sha256.New, password, h.salt, h.iterations, passwordHashBytes)
	if err != nil {
		return false, nil
	}
	return subtle.ConstantTimeCompare(derived, h.hash) == 1, nil
}
