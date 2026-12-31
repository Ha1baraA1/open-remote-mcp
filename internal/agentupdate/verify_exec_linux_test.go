package agentupdate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestStagedBuildInfoMatchesEveryOfferField(t *testing.T) {
	offer := agentrelease.Offer{
		Version: "v2.0.0", OS: runtime.GOOS, Arch: runtime.GOARCH,
		Variant: agentrelease.DefaultVariant, TunnelProto: 3,
	}
	expected := candidateBuildInfo{offer.Version, offer.OS, offer.Arch, offer.Variant, offer.TunnelProto}
	for _, tt := range []struct {
		name      string
		change    func(*candidateBuildInfo)
		extraSize int
	}{
		{name: "complete match"},
		{name: "version", change: func(info *candidateBuildInfo) { info.Version = "v1.0.0" }},
		{name: "OS", change: func(info *candidateBuildInfo) { info.OS = "windows" }},
		{name: "arch", change: func(info *candidateBuildInfo) { info.Arch = "wrong" }},
		{name: "variant", change: func(info *candidateBuildInfo) { info.Variant = "wrong" }},
		{name: "tunnel protocol", change: func(info *candidateBuildInfo) { info.TunnelProto = 1 }},
		{name: "oversized", extraSize: maxBuildInfoBytes},
	} {
		t.Run(tt.name, func(t *testing.T) {
			metadata := expected
			if tt.change != nil {
				tt.change(&metadata)
			}
			raw, err := json.Marshal(metadata)
			testutil.NoError(t, err)
			path := filepath.Join(t.TempDir(), "agent")
			script := "#!/bin/sh\n[ \"$1\" = -build-info ] || exit 1\nprintf '%s' '" +
				strings.Repeat(" ", tt.extraSize) + string(raw) + "'\n"
			testutil.NoError(t, os.WriteFile(path, []byte(script), 0700))
			err = checkBuildInfo(t.Context(), path, offer, nil, fileID{})
			if tt.change == nil && tt.extraSize == 0 {
				testutil.NoError(t, err)
				return
			}
			var failure *Error
			testutil.Requiref(t, errors.As(err, &failure) && failure.Reason == ReasonVersionMismatch, "checkBuildInfo = %v, want %q", err, ReasonVersionMismatch)
			testutil.Requiref(t, tt.extraSize == 0 || errors.Is(err, errBuildInfoTooLong), "checkBuildInfo = %v, want output limit error", err)
		})
	}
}
