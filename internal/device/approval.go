package device

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const ApprovalContextChanged = "approval_context_changed"

// ApprovalScope is the execution context shown to the approver. The device
// credential is checked separately and never appears in the approval preview.
type ApprovalScope struct {
	Workspace        string `json:"workspace"`
	RootsSHA256      string `json:"allowedRootsSha256"`
	AllowedRootCount int    `json:"allowedRootCount"`
	Platform         string `json:"platform"`
}

func CaptureApprovalScope(platform, workspace string, roots []string) ApprovalScope {
	if len(roots) == 0 {
		roots = []string{}
	}
	encoded, _ := json.Marshal(roots)
	digest := sha256.Sum256(encoded)
	count := len(roots)
	if count == 0 && workspace != "" {
		count = 1 // A single root at the workspace is implicit.
	}
	return ApprovalScope{Workspace: workspace, RootsSHA256: hex.EncodeToString(digest[:]), AllowedRootCount: count, Platform: platform}
}

func (info Info) ApprovalScope() ApprovalScope {
	return CaptureApprovalScope(info.Platform, info.Workspace, info.AllowedRoots)
}

func (s ApprovalScope) Fingerprint() string {
	if s == (ApprovalScope{}) {
		return ""
	}
	encoded, _ := json.Marshal(s)
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func ValidApprovalFingerprint(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func ApprovalScopeFailure() Result {
	return StatusFailure(ApprovalContextChanged, "device execution context changed; submit the request again for approval")
}
