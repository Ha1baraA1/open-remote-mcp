//go:build linux && !android

package hub

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"go.yaml.in/yaml/v3"
)

func TestDatabaseCleanupStatusTracksConsecutiveObservedFailures(t *testing.T) {
	_, metrics := openMetricsFixture(t)
	cleanupFailed := errors.New("test cleanup failure")
	for _, run := range []struct {
		err  error
		want float64
	}{
		{nil, 0}, {cleanupFailed, 1}, {nil, 0}, {cleanupFailed, 1}, {cleanupFailed, 2}, {nil, 0},
	} {
		metrics.observeCleanup(run.err)
		assertMetricValue(t, metricFamilies(t, metrics), "remote_mcp_db_cleanup_consecutive_failures", nil, run.want)
	}
}

func TestDatabaseCleanupAlertAtHourlyCadence(t *testing.T) {
	checkPrometheusRules(t, []byte(cleanupRuleCases))
}

func prometheusRuleSpec(t *testing.T) *yaml.Node {
	t.Helper()
	manifest, err := os.Open(filepath.Join("..", "..", "..", "deploy", "examples", "prometheus-monitoring.yaml"))
	testutil.NoError(t, err)
	defer manifest.Close()
	decoder := yaml.NewDecoder(manifest)
	var spec *yaml.Node
	for {
		var doc struct {
			Kind string    `yaml:"kind"`
			Spec yaml.Node `yaml:"spec"`
		}
		if err := decoder.Decode(&doc); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if doc.Kind == "PrometheusRule" {
			testutil.Require(t, spec == nil, "multiple PrometheusRule documents")
			spec = &doc.Spec
		}
	}
	testutil.Require(t, spec != nil, "PrometheusRule is missing")
	return spec
}

func checkPrometheusRules(t *testing.T, cases []byte) {
	t.Helper()
	promtool, err := exec.LookPath("promtool")
	if err != nil {
		t.Skip("promtool is required to evaluate alert rules")
	}
	ruleSpec, err := yaml.Marshal(prometheusRuleSpec(t))
	testutil.NoError(t, err)
	dir := t.TempDir()
	for name, content := range map[string][]byte{"rules.yml": ruleSpec, "test.yml": cases} {
		testutil.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0600))
	}
	cmd := exec.CommandContext(t.Context(), promtool, "test", "rules", "test.yml")
	cmd.Dir = dir
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Prometheus rule test: %v\n%s", err, raw)
	}
}

const cleanupRuleCases = `
rule_files: [rules.yml]
evaluation_interval: 1m
tests:
  - interval: 1m
    input_series:
      - series: 'remote_mcp_db_cleanup_runs_total{namespace="ha1bara-remote-mcp",job="remote-mcp-hub",endpoint="admin",outcome="error"}'
        values: '0+0x59 1+0x59 2+0x119'
      - series: 'remote_mcp_db_cleanup_consecutive_failures{namespace="ha1bara-remote-mcp",job="remote-mcp-hub",endpoint="admin"}'
        values: '0+0x59 1+0x59 2+0x59 0+0x59'
    alert_rule_test:
      - eval_time: 119m
        alertname: RemoteMCPHubDBCleanupFailing
      - eval_time: 121m
        alertname: RemoteMCPHubDBCleanupFailing
        exp_alerts: &firing
          - exp_labels:
              namespace: ha1bara-remote-mcp
              job: remote-mcp-hub
              endpoint: admin
              severity: warning
            exp_annotations:
              summary: Remote MCP 数据库定期清理连续失败
      - eval_time: 179m
        alertname: RemoteMCPHubDBCleanupFailing
        exp_alerts: *firing
      - eval_time: 180m
        alertname: RemoteMCPHubDBCleanupFailing
  - interval: 1m
    input_series:
      - series: 'remote_mcp_db_cleanup_runs_total{namespace="ha1bara-remote-mcp",job="remote-mcp-hub",endpoint="admin",outcome="error"}'
        values: '0+0x59 1+0x119 2+0x59'
      - series: 'remote_mcp_db_cleanup_consecutive_failures{namespace="ha1bara-remote-mcp",job="remote-mcp-hub",endpoint="admin"}'
        values: '0+0x59 1+0x59 0+0x59 1+0x59'
    alert_rule_test:
      - eval_time: 121m
        alertname: RemoteMCPHubDBCleanupFailing
      - eval_time: 181m
        alertname: RemoteMCPHubDBCleanupFailing
      - eval_time: 239m
        alertname: RemoteMCPHubDBCleanupFailing
`
