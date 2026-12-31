package agentconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"runtime"
	"strings"
)

// Path returns the sidecar path for a startup config and device ID.
func Path(configPath, deviceID string) string {
	key := filepath.Clean(configPath)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		key = strings.ToLower(key)
	}
	digest := sha256.Sum256([]byte(key + "\x00" + deviceID))
	return filepath.Join(filepath.Dir(configPath), ".remote-mcp-state-"+hex.EncodeToString(digest[:]), "config.json")
}
