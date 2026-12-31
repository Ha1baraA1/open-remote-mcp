//go:build linux && !android

package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestHubVersionFlagsWithoutConfiguration(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-version"}, nil, &stdout, &stderr); code != 0 || stdout.String() != buildinfo.Version+"\n" {
		t.Fatalf("version: code=%d, stdout=%q, stderr=%q", code, &stdout, &stderr)
	}
	stdout.Reset()
	if code := run([]string{"-build-info"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("build info: code=%d, stderr=%q", code, &stderr)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(stdout.Bytes(), &fields); err != nil || len(fields) != 4 {
		t.Fatalf("build info: %s (%v)", &stdout, err)
	}
	var info struct {
		Version      string   `json:"version"`
		Commit       string   `json:"commit"`
		TunnelProto  int      `json:"tunnel_proto"`
		VerifyKeyIDs []string `json:"verify_key_ids"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil || info.Version != buildinfo.Version ||
		info.Commit != buildinfo.Commit || info.TunnelProto != proto.Version || info.VerifyKeyIDs == nil {
		t.Fatalf("build info: %s (%v)", &stdout, err)
	}
}

func TestHubRejectsInvalidModeAndRemovedFlag(t *testing.T) {
	for _, arg := range []string{"-mode=invalid", "-hash-password"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{arg}, nil, &stdout, &stderr); code != 2 || stderr.Len() == 0 {
			t.Errorf("%s: code=%d, stdout=%q, stderr=%q", arg, code, &stdout, &stderr)
		}
	}
}
