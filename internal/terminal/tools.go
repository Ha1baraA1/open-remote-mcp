// Package terminal provides host commands and isolated tmux sessions.
package terminal

import (
	"fmt"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

// Tools returns host tool schemas. Device routing is added by the caller.
func Tools() []device.Tool {
	const envWarning = " Only pass non-secret env values. Approvals and jobs can retain arguments. Keep credentials in device terminal.env using ${env:NAME}."
	envSchema := func(description string) map[string]any {
		return map[string]any{
			"type":                 "object",
			"maxProperties":        maxEnvVariables,
			"propertyNames":        map[string]any{"pattern": device.EnvNameRegex, "maxLength": device.MaxEnvNameBytes},
			"additionalProperties": map[string]any{"type": "string", "maxLength": maxEnvValueBytes},
			"description":          description,
		}
	}
	commandEnv := envSchema(fmt.Sprintf("Environment overrides for this command only, applied after shell startup scripts. Up to %d KiB per value and %d KiB total including names.", maxEnvValueBytes>>10, maxEnvBytes>>10))
	sessionEnv := envSchema(fmt.Sprintf("Environment overrides for this shell only. Up to %d KiB per value and %d KiB total including names. Interactive login scripts may override values.", maxEnvValueBytes>>10, maxEnvBytes>>10))
	commandSchema := func(maximum, defaultSeconds int) map[string]any {
		timeout := map[string]any{"type": "integer", "minimum": 1, "maximum": maximum}
		if defaultSeconds > 0 {
			timeout["default"] = defaultSeconds
		}
		return device.ObjectSchema(map[string]any{
			"command":         device.StringProperty(fmt.Sprintf("Shell command to execute, up to %d KiB.", limits.TerminalInputBytes>>10)),
			"cwd":             device.StringProperty("Working directory; defaults to the configured workspace."),
			"stdin":           device.StringProperty(fmt.Sprintf("UTF-8 standard input up to %d KiB, closed with EOF after writing; omit or pass empty for empty stdin.", limits.TerminalInputBytes>>10)),
			"env":             commandEnv,
			"timeout_seconds": timeout,
		}, "command")
	}
	return []device.Tool{
		{
			Name:           device.ToolRunCommand,
			Description:    fmt.Sprintf("Run a command with pipes, redirects and expansion in the shell from list_devices/get_device_context. PowerShell 7 on Windows can return exit_code=0 after earlier errors. Inspect stderr, use -ErrorAction Stop on critical cmdlets and check $LASTEXITCODE after native programs. Account for zsh nomatch on unmatched globs. Put multiline scripts in command to reserve stdin for data. For Bash, use bash -euo pipefail -c '...' when a child reads stdin. Otherwise pass the script to bash -euo pipefail on stdin. Sync calls default to %d seconds, maximum %d seconds. Use submit_job for longer runs. The command's process group is terminated on exit. For daemons, use session_start (Unix) or start/use/stop in one call. A command_timeout may include partial stdout/stderr. Check truncated and redacted. An earlier client RPC deadline can prevent a reply.", defaultCommandSeconds, maxCommandSeconds) + envWarning,
			InputSchema:    commandSchema(maxCommandSeconds, defaultCommandSeconds),
			JobInputSchema: commandSchema(limits.JobMaxTimeoutSeconds, 0),
			Annotations:    &device.ToolAnnotations{Destructive: true, OpenWorld: true},
		},
		{
			Name:        device.ToolSessionStart,
			Description: "Start a named isolated tmux login shell. Idle sessions expire after two hours." + envWarning,
			InputSchema: device.ObjectSchema(map[string]any{
				"name": device.StringProperty("Session name: 1-48 ASCII letters, digits, underscores or hyphens."),
				"cwd":  device.StringProperty("Working directory; defaults to the configured workspace."),
				"env":  sessionEnv,
			}, "name"),
			Annotations: &device.ToolAnnotations{},
		},
		{
			Name:        device.ToolSessionSend,
			Description: "Send literal text or one supported control key to a session.",
			InputSchema: device.ObjectSchema(map[string]any{
				"name":  device.StringProperty("Session name."),
				"text":  device.StringProperty(fmt.Sprintf("Literal text, up to %d KiB. Specify exactly one of text or key.", limits.TerminalInputBytes>>10)),
				"enter": map[string]any{"type": "boolean", "description": "Press Enter after sending text; defaults to false."},
				"key":   device.StringProperty("One of C-c, C-d, C-z, Enter, Escape, Tab, BSpace, Up, Down, Left, Right, PPage, NPage, Home, End."),
			}, "name"),
			Annotations: &device.ToolAnnotations{Destructive: true, OpenWorld: true},
		},
		{
			Name:        device.ToolSessionRead,
			Description: "Capture recent managed session output; terminal control sequences are removed.",
			InputSchema: device.ObjectSchema(map[string]any{
				"name":  device.StringProperty("Session name."),
				"lines": map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
			}, "name"),
			Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
		},
		{
			Name:        device.ToolSessionList,
			Description: "List managed sessions on the isolated tmux socket.",
			InputSchema: device.ObjectSchema(map[string]any{}),
			Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
		},
		{
			Name:        device.ToolSessionKill,
			Description: "Kill a managed tmux session.",
			InputSchema: device.ObjectSchema(map[string]any{"name": device.StringProperty("Session name.")}, "name"),
			Annotations: &device.ToolAnnotations{Destructive: true},
		},
	}
}
