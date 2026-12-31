package main

import "github.com/Ha1baraA1/open-remote-mcp/internal/winsec"

func validateResetPlatformIdentity() error {
	_, err := winsec.AgentUserSID()
	return err
}
