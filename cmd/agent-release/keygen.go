package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

func runKeygen(_ context.Context, args []string, stdout, stderr io.Writer) error {
	if err := parseFlags(releaseFlags("keygen", stderr), args); err != nil {
		return err
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "kid:         %s\nverify_key:  ed25519:%s\nsigning_key: ed25519:%s\n",
		agentrelease.KeyID(public), base64.RawURLEncoding.EncodeToString(public), base64.RawURLEncoding.EncodeToString(private))
	return err
}
