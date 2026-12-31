//go:build linux && !android

package hub

import (
	"fmt"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestConfirmedPlatformFailureAlert(t *testing.T) {
	const scrapeLabels = `namespace="ha1bara-remote-mcp",job="remote-mcp-hub",endpoint="admin"`
	series := func(mode, tool, source, reason string) string {
		return fmt.Sprintf(`remote_mcp_execution_outcomes_total{%s,mode=%q,tool=%q,source=%q,reason=%q}`,
			scrapeLabels, mode, tool, source, reason)
	}
	persistence := `remote_mcp_job_result_persist_errors_total{` + scrapeLabels + `}`
	for _, tc := range []struct {
		name       string
		additional map[string]string
		fires      bool
	}{
		{name: "idle"},
		{name: "non-platform results", additional: map[string]string{
			series("sync", "run_command", "command", "nonzero_exit"): "0+5x30",
			series("async", "run_command", "command", "timeout"):     "0+5x30",
			series("sync", "run_command", "hub", "reply_timeout"):    "0+5x30",
			series("async", "read_file", "executor", "tool_error"):   "0+5x30",
			series("sync", "read_file", "tunnel", "disconnected"):    "0+5x30",
		}},
		{name: "synchronous panic", additional: map[string]string{
			series("sync", "run_command", "executor", "panic"): "0+2x30",
		}, fires: true},
		{name: "asynchronous Hub unavailable", additional: map[string]string{
			series("async", "read_file", "hub", "unavailable"): "0+1x30",
		}, fires: true},
		{name: "asynchronous result persistence", additional: map[string]string{persistence: "0+1x30"}, fires: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			samples := map[string]string{persistence: "0+0x30"}
			for _, mode := range []string{"sync", "async"} {
				samples[series(mode, "unknown", "hub", "unavailable")] = "0+0x30"
				samples[series(mode, "unknown", "hub", "internal_error")] = "0+0x30"
				samples[series(mode, "unknown", "executor", "panic")] = "0+0x30"
			}
			for name, values := range tc.additional {
				samples[name] = values
			}
			inputs := make([]map[string]string, 0, len(samples))
			for name, values := range samples {
				inputs = append(inputs, map[string]string{"series": name, "values": values})
			}
			const alert = "RemoteMCPToolOrJobErrorSpike"
			end := map[string]any{"eval_time": "25m", "alertname": alert}
			if tc.fires {
				end["exp_alerts"] = []map[string]any{{
					"exp_labels":      map[string]string{"namespace": "ha1bara-remote-mcp", "severity": "warning"},
					"exp_annotations": map[string]string{"summary": "Remote MCP 已确认的平台故障增多"},
				}}
			}
			cases, err := yaml.Marshal(map[string]any{
				"rule_files": []string{"rules.yml"}, "evaluation_interval": "1m",
				"tests": []map[string]any{{"interval": "1m", "input_series": inputs, "alert_rule_test": []map[string]any{
					{"eval_time": "5m", "alertname": alert}, end,
				}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			checkPrometheusRules(t, cases)
		})
	}
}
