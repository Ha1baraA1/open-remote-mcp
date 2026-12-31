package installer

import (
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

//go:embed linux/install.sh
var linuxInstaller string

//go:embed darwin/install.sh
var darwinInstaller string

//go:embed windows/Install-AgentTask.ps1
var windowsInstaller string

//go:embed linux/ha1bara-remote-mcp-agent.service
var agentServiceUnit string

const darwinLaunchAgentLabel = "com.ha1bara.remote-mcp.agent"

var (
	ErrUnknownPlatform = errors.New("unknown Agent installer")
	ErrUnconfigured    = errors.New("Agent installer requires a release source and verification keys")
)

// Render builds the current Hub's installer from a validated release
// source. The CLI can override the embedded release source and verification keys.
func Render(platform string, source *agentrelease.Source) (name, script string, err error) {
	switch platform {
	case "linux":
		name, script = "install.sh", linuxInstaller
	case "darwin":
		name, script = "install.sh", darwinInstaller
	case "windows":
		name, script = "Install-AgentTask.ps1", windowsInstaller
	default:
		return "", "", ErrUnknownPlatform
	}
	sourceURL, keys := source.URL(), source.VerificationKeys()
	if sourceURL == "" || len(keys) == 0 {
		return "", "", ErrUnconfigured
	}
	script, err = renderInstaller(platform, script, sourceURL, keys)
	return name, script, err
}

// RenderWindowsScript pins the release schema and protocol to the build
// while leaving repository location and trust anchors for the installer operator.
func RenderWindowsScript(script string) (string, error) {
	return renderInstaller("windows", script, "", nil)
}

func renderInstaller(platform, script, sourceURL string, keys []string) (string, error) {
	serviceValue := quoteBase64(agentServiceUnit)
	if platform == "darwin" {
		serviceValue = "'" + darwinLaunchAgentLabel + "'"
	}
	for _, setting := range []struct{ field, linux, darwin, windows, value string }{
		{"SOURCE", "default_release_base64", "default_release_base64", "defaultReleaseBase64", quoteBase64(sourceURL)},
		{"KEYS", "default_verify_keys", "default_verify_keys", "defaultVerifyKeys", "'" + strings.Join(keys, ",") + "'"},
		{"RELEASE_SCHEMA", "release_schema", "release_schema", "releaseSchema", strconv.Itoa(agentrelease.SchemaVersion)},
		{"PROTO", "tunnel_proto", "tunnel_proto", "tunnelProto", strconv.Itoa(proto.Version)},
		{"SERVICE_UNIT", "default_service_unit_base64", "service_unit", "", serviceValue},
	} {
		var assignment string
		switch platform {
		case "windows":
			if setting.windows == "" {
				continue
			}
			assignment = "$" + setting.windows + " = "
		case "darwin":
			assignment = "readonly " + setting.darwin + "="
		default:
			assignment = "readonly " + setting.linux + "="
		}
		marker := " # RMCP_INSTALL_" + setting.field
		if strings.Count(script, marker) != 1 {
			return "", fmt.Errorf("invalid installer defaults marker %s", setting.field)
		}
		prefix, suffix, _ := strings.Cut(script, marker)
		lastLine := strings.LastIndexByte(prefix, '\n') + 1
		script = prefix[:lastLine] + assignment + setting.value + marker + suffix
	}
	return script, nil
}

func quoteBase64(s string) string {
	return "'" + base64.StdEncoding.EncodeToString([]byte(s)) + "'"
}
