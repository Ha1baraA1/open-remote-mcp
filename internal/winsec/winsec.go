//go:build windows

// Package winsec provides Windows security and handle-relative filesystem primitives.
package winsec

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// CurrentUserSID returns the SID of the process token's user.
func CurrentUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("inspect Agent identity: %w", err)
	}
	return user.User.Sid, nil
}

// AgentUserSID returns the process user when it is allowed to run an Agent.
func AgentUserSID() (*windows.SID, error) {
	user, err := CurrentUserSID()
	if err != nil {
		return nil, err
	}
	if err := validateAgentUserSID(user); err != nil {
		return nil, err
	}
	return user, nil
}

func validateAgentUserSID(user *windows.SID) error {
	if user == nil || !user.IsValid() {
		return errors.New("inspect Agent identity: invalid user SID")
	}
	if user.IsWellKnown(windows.WinLocalSystemSid) || user.IsWellKnown(windows.WinLocalServiceSid) ||
		user.IsWellKnown(windows.WinNetworkServiceSid) {
		return errors.New("agent must run as a Windows user account")
	}
	return nil
}
