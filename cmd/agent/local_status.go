package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/app/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
)

type StatusOutput struct {
	Running    bool                          `json:"running"`
	ConfigPath string                        `json:"config_path"`
	Status     *agentconfig.AgentLocalStatus `json:"status"`
}

func status(args []string, stdout, stderr io.Writer) int {
	flags, path := newConfigFlags("agent status", stderr)
	asJSON := flags.Bool("json", false, "print status as JSON")
	if code, done := parseFlags(flags, args, path); done {
		return code
	}
	output, err := readStatus(*path)
	if err != nil {
		return fail(stderr, 1, "status failed: "+err.Error())
	}
	if *asJSON {
		return outputResult(stderr, json.NewEncoder(stdout).Encode(output))
	}
	state := "unknown"
	if output.Status != nil {
		state = string(output.Status.State)
	}
	_, err = fmt.Fprintf(stdout, "Config: %s\nRunning: %t\nState: %s\n", output.ConfigPath, output.Running, state)
	if err == nil && output.Status != nil && output.Status.LastError != "" {
		_, err = fmt.Fprintln(stdout, "Last error:", output.Status.LastError)
	}
	return outputResult(stderr, err)
}

func readStatus(path string) (StatusOutput, error) {
	configPath, deviceID, err := config.LoadAgentIdentity(path)
	if err != nil {
		return StatusOutput{}, err
	}
	statePath := agentconfig.Path(configPath, deviceID)
	store, err := agentconfig.Open(statePath, func(string) bool { return false }, nil)
	if err != nil {
		return StatusOutput{}, err
	}
	defer store.Close()
	saved, err := store.ReadStatus()
	if err != nil {
		return StatusOutput{}, fmt.Errorf("read Agent status: %w", err)
	}
	if saved != nil && saved.DeviceID != deviceID {
		return StatusOutput{}, errors.New("Agent status does not match the configured device_id")
	}
	running, err := agentconfig.Running(statePath)
	if err != nil {
		return StatusOutput{}, fmt.Errorf("probe Agent run lock: %w", err)
	}
	return StatusOutput{Running: running, ConfigPath: configPath, Status: saved}, nil
}

func checkConfig(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags, path := newConfigFlags("agent config check", stderr)
	asJSON := flags.Bool("json", false, "print the check result as JSON")
	skipToken := flags.Bool("skip-token", false, "skip the Agent token format check")
	if code, done := parseFlags(flags, args, path); done {
		return code
	}
	var result agent.ConfigCheckOutput
	c, err := config.LoadAgent(*path)
	if err != nil {
		result.Errors = []string{err.Error()}
		result.Warnings = []string{}
	} else {
		result = agent.CheckConfig(ctx, c, *skipToken)
		if result.OK {
			addPlatformDiagnostics(ctx, c, &result)
		}
	}
	result.OK = len(result.Errors) == 0
	if *asJSON {
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			return outputResult(stderr, err)
		}
	} else {
		if result.OK {
			if _, err := fmt.Fprintln(stdout, "Agent configuration is valid"); err != nil {
				return outputResult(stderr, err)
			}
		}
		for _, message := range result.Errors {
			fmt.Fprintln(stderr, "error:", message)
		}
		for _, message := range result.Warnings {
			fmt.Fprintln(stderr, "warning:", message)
		}
	}
	if !result.OK {
		return 1
	}
	return 0
}
