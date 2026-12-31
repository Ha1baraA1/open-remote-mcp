package config

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestOptionalBase64Key(t *testing.T) {
	const name = "TEST_REMOTE_MCP_OPTIONAL_KEY"
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
	if got, err := OptionalBase64Key(name); err != nil || got != nil {
		t.Fatalf("unset key: %v", err)
	}
	for _, bad := range []string{"", "bad", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n", strings.Repeat("_", 43)} {
		t.Setenv(name, bad)
		if _, err := OptionalBase64Key(name); err == nil {
			t.Fatal("accepted malformed key")
		}
	}
	t.Setenv(name, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if got, err := OptionalBase64Key(name); err != nil || len(got) != 32 {
		t.Fatalf("valid key: %v", err)
	}
}
