package config

import (
	"errors"
	"os"
	"syscall"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// LoadHub checks the ownership and permissions of the file the Hub reads.
// Root-owned files are accepted for deployments using a projected ConfigMap.
func LoadHub(path string) (*HubConfig, error) {
	c := HubConfig{MCPAuthMode: MCPAuthModeOAuthAndPAT}
	resolved, err := loadConfig(path, readHubConfig, &c, strictjson.Options{
		RejectNullFields: []string{"listen", "console_auth", "mcp_auth_mode"},
	})
	if err != nil {
		return nil, err
	}
	if c.MCPAuthMode == "" {
		return nil, errors.New("mcp_auth_mode must not be empty")
	}
	c.Path = resolved
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func readHubConfig(path string) ([]byte, error) {
	f, info, err := openUnixConfig(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("Hub config must be owned by root or the Hub user")
	}
	if info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("Hub config must not be writable by group or others")
	}
	return readConfigFile(f)
}
