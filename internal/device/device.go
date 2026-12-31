// Package device defines the boundary between MCP routing, transport and host execution.
package device

import (
	"context"
	"time"
)

// MaxAllowedRoots bounds the number of roots in an agent's reported host facts.
const MaxAllowedRoots = 64

// MaxIsolatedPaths bounds reported isolated paths: up to 32 capabilities * (1 executable + 16 protected_paths) * 2 (clean+canonical) + control/log paths.
const MaxIsolatedPaths = 1280

// ValidDeviceID validates a device identifier (1-32 lowercase ASCII letters, digits, or hyphens, starting with a letter).
func ValidDeviceID(id string) bool {
	if len(id) == 0 || len(id) > 32 {
		return false
	}
	for i, c := range id {
		if (c < 'a' || c > 'z') && (i == 0 || (c < '0' || c > '9') && c != '-') {
			return false
		}
	}
	return true
}

type Info struct {
	ID                  string               `json:"id"`
	OwnerUserID         string               `json:"-"`
	Description         string               `json:"description"`
	HasContext          bool                 `json:"has_context"`
	Online              bool                 `json:"online"`
	MCPHidden           bool                 `json:"-"`
	Platform            string               `json:"platform,omitempty"`
	Arch                string               `json:"arch,omitempty"`
	Variant             string               `json:"variant,omitempty"`
	Shell               string               `json:"shell,omitempty"`
	Workspace           string               `json:"workspace,omitempty"`
	AllowedRoots        []string             `json:"allowed_roots,omitempty"`
	OfflineSince        *time.Time           `json:"offline_since,omitempty"`
	Capabilities        []string             `json:"capabilities,omitempty"`
	CapabilityManifests []CapabilityManifest `json:"-"`
	Ask                 []string             `json:"ask,omitempty"`
	Deny                []string             `json:"deny,omitempty"`
}

// CallInfo links audit records and approvals to one verified authorization.
// It stays within the Hub process.
type CallInfo struct {
	RequestID    string
	GrantID      string
	ClientID     string
	OwnerUserID  string
	TokenEpoch   int64
	UserEpoch    int64
	AuthType     string
	DeviceScope  DeviceScope
	AllowedTools []string
}

type callInfoKey struct{}

func WithCallInfo(ctx context.Context, info CallInfo) context.Context {
	return context.WithValue(ctx, callInfoKey{}, info)
}

func CallInfoFrom(ctx context.Context) CallInfo {
	info, _ := ctx.Value(callInfoKey{}).(CallInfo)
	return info
}
