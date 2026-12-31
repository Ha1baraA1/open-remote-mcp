package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
)

// OptionalBase64Key returns nil when name is unset, or a canonical standard
// base64-encoded 32-byte key. Invalid configured values fail closed.
func OptionalBase64Key(name string) ([]byte, error) {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return nil, nil
	}
	key, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != raw {
		return nil, fmt.Errorf("%s must be standard base64 encoding of exactly 32 bytes", name)
	}
	return key, nil
}

// Secret reads a required environment value without including it in errors.
func Secret(name string, min int) (string, error) {
	value := os.Getenv(name)
	if len(value) < min || strings.ContainsAny(value, "\r\n\x00") {
		return "", fmt.Errorf("%s must contain at least %d bytes and no line breaks", name, min)
	}
	return value, nil
}

// BearerSecret reads a token suitable for use in an Authorization header.
func BearerSecret(name string) (string, error) {
	value, err := Secret(name, 32)
	if err != nil {
		return "", err
	}
	if len(value) > 4096 {
		return "", fmt.Errorf("%s must be at most 4096 bytes", name)
	}
	if !validPrintableASCII(value, 4096) {
		return "", fmt.Errorf("%s must contain only printable ASCII without spaces", name)
	}
	return value, nil
}
