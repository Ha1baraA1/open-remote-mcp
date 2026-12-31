package proto

import (
	"reflect"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// These fields permit zero values that cannot prove presence after decoding.
// Validate them during the same scan that checks for duplicate fields.
var wireFields = strictjson.FieldRules{
	reflect.TypeFor[HeartbeatStats](): {
		"uptime_sec": strictjson.Required, "mem_bytes": strictjson.Required, "mem_limit_bytes": strictjson.Required,
		"goroutines": strictjson.Required, "active_calls": strictjson.Required, "active_jobs": strictjson.Required,
		"pending_results": strictjson.Required, "pending_result_bytes": strictjson.Required,
	},
	reflect.TypeFor[agentrelease.Agent](): {"can_update": strictjson.Required},
	reflect.TypeFor[Register]():           {"isolated_paths": strictjson.RequiredNullable, "jobs": strictjson.Required},
	reflect.TypeFor[HostFacts]():          {"capabilities": strictjson.OptionalNonNullTree},
	reflect.TypeFor[AgentCapabilities](): {
		"managed_fields": strictjson.RequiredNullable, "shells": strictjson.RequiredNullable,
	},
	reflect.TypeFor[AgentConfigState]():        {"config_version": strictjson.Required},
	reflect.TypeFor[config.ReportedConfig]():   {"terminal": strictjson.Required},
	reflect.TypeFor[config.ReportedTerminal](): {"login_env": strictjson.Required},
	reflect.TypeFor[ConfigPublish]():           {"base_version": strictjson.Required},
	reflect.TypeFor[RuntimeBoot]():             {"debug": strictjson.Required},
	reflect.TypeFor[RuntimeState]():            {"debug": strictjson.Required},
	reflect.TypeFor[JobProgress]():             {"chunk": strictjson.Required},
	reflect.TypeFor[ToolResult]():              {"result": strictjson.Required},
	reflect.TypeFor[device.Result]():           {"value": strictjson.RequiredNullable},
	reflect.TypeFor[ExecStats]():               {"exec_ms": strictjson.Required, "process_ms": strictjson.OptionalNonNull},
}
