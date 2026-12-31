package hub

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestDeviceInfoVariantAndOfflineFallbackProjection(t *testing.T) {
	cp := testControlPlane(t, "pc")
	registration := testRegistration("pc")
	registration.Agent.OS = "android"
	registration.Agent.Arch = "arm64"
	registration.Agent.Variant = "termux"
	registration.Facts.ResolvedPaths = proto.ResolvedPaths{Workspace: "/data/workspace", Shell: "/data/bin/bash"}
	conn, _ := cp.register(t, registration)
	info := getTestDevice(t, cp, "pc")
	testutil.Requiref(t, info.Online && info.Platform == "android" && info.Arch == "arm64" && info.Variant == "termux" &&
		info.Shell == "/data/bin/bash" && !info.HasContext, "online device projection = %+v", info)
	encoded, err := json.Marshal(info)
	testutil.NoError(t, err)
	for _, private := range []string{"hostname", "os_user", "instance_id", "deny_paths", "isolated_paths", "readonly_paths"} {
		testutil.Requiref(t, !strings.Contains(string(encoded), `"`+private+`"`), "private field %q in %s", private, encoded)
	}
	_ = conn.CloseNow()
	await(t, func() bool { return cp.registry.session("pc") == nil })
	offline := getTestDevice(t, cp, "pc")
	testutil.Requiref(t, !offline.Online && offline.Platform == "android" && offline.Arch == "arm64" && offline.Variant == "termux" &&
		offline.Shell == "/data/bin/bash" && !offline.HasContext, "offline device projection = %+v", offline)
}
