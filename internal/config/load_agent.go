//go:build linux || windows || darwin

package config

import (
	"errors"
	"reflect"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// LoadAgent reads and validates the Agent's startup configuration.
func LoadAgent(path string) (*AgentConfig, error) {
	c, err := readStartupAgentConfig(path)
	if err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadAgentForManaged validates startup settings without requiring its paths
// to exist. The caller must validate the configuration selected for startup.
func LoadAgentForManaged(path string) (*AgentConfig, error) {
	c, err := readStartupAgentConfig(path)
	if err != nil {
		return nil, err
	}
	if err := c.validateAgentSettings(); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadAgentIdentity gets the canonical configuration path and device ID for
// local status and recovery, even if a startup setting needs to be repaired.
func LoadAgentIdentity(path string) (configPath, deviceID string, err error) {
	c, err := readStartupAgentConfig(path)
	if err != nil {
		return "", "", err
	}
	if !device.ValidDeviceID(c.DeviceID) {
		return "", "", errors.New("device_id is required and must be valid")
	}
	return c.Path, c.DeviceID, nil
}

func readStartupAgentConfig(path string) (*AgentConfig, error) {
	var c AgentConfig
	resolved, err := loadConfig(path, readAgentConfig, &c, strictjson.Options{FieldRules: strictjson.FieldRules{
		reflect.TypeFor[AgentConfig](): {
			"memory_limit_mib": strictjson.OptionalNonNull,
			"capabilities":     strictjson.OptionalNonNullTree,
		},
	}})
	if err != nil {
		return nil, err
	}
	c.Path = resolved
	return &c, nil
}
