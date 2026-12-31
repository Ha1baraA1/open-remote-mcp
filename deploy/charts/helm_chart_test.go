package charts_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"go.yaml.in/yaml/v3"
)

const helmChartPath = "ha1bara-remote-mcp"

func helmChartCommand(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		testutil.Require(t, os.Getenv("REMOTE_MCP_REQUIRE_HELM") != "1", "helm is required when REMOTE_MCP_REQUIRE_HELM=1")
		t.Skip("helm is not installed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, helm, args...)
	state := t.TempDir()
	cmd.Env = append(os.Environ(), "HELM_CACHE_HOME="+filepath.Join(state, "cache"),
		"HELM_CONFIG_HOME="+filepath.Join(state, "config"), "HELM_DATA_HOME="+filepath.Join(state, "data"))
	return cmd.CombinedOutput()
}

func helmChartArgs(t *testing.T, release, fixture string, overrides map[string]any) []string {
	t.Helper()
	args := []string{"template", release, helmChartPath, "--namespace", "ha1bara-remote-mcp",
		"--values", filepath.Join(helmChartPath, "ci", fixture+"-values.yaml")}
	if overrides != nil {
		data, err := json.Marshal(overrides)
		testutil.NoError(t, err)
		path := filepath.Join(t.TempDir(), "values.json")
		testutil.NoError(t, os.WriteFile(path, data, 0600))
		args = append(args, "--values", path)
	}
	return args
}

func helmChartRender(t *testing.T, release, fixture string, overrides map[string]any) []map[string]any {
	t.Helper()
	return helmChartRenderArgs(t, helmChartArgs(t, release, fixture, overrides)...)
}

func helmChartRenderArgs(t *testing.T, args ...string) []map[string]any {
	t.Helper()
	output, err := helmChartCommand(t, args...)
	testutil.Requiref(t, err == nil, "helm template: %v\n%s", err, output)
	decoder := yaml.NewDecoder(bytes.NewReader(output))
	var docs []map[string]any
	for {
		var doc map[string]any
		if err := decoder.Decode(&doc); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("decode rendered manifest: %v", err)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
	return docs
}

func helmChartField(t *testing.T, object any, path string) any {
	t.Helper()
	for _, part := range strings.Split(path, ".") {
		fields, ok := object.(map[string]any)
		testutil.Requiref(t, ok, "%s: expected object at %s, got %T", path, part, object)
		object, ok = fields[part]
		testutil.Requiref(t, ok, "%s: missing field %s", path, part)
	}
	return object
}

func helmChartSingle(t *testing.T, object any, path string) any {
	t.Helper()
	values := helmChartField(t, object, path).([]any)
	testutil.Requiref(t, len(values) == 1, "%s = %v, want exactly one element", path, values)
	return values[0]
}

func helmChartObject(t *testing.T, docs []map[string]any, kind, name string) map[string]any {
	t.Helper()
	for _, doc := range docs {
		if doc["kind"] == kind && helmChartField(t, doc, "metadata.name") == name {
			return doc
		}
	}
	t.Fatalf("missing %s %s", kind, name)
	return nil
}

func helmChartAssert(t *testing.T, object any, path string, want any) {
	t.Helper()
	if got := helmChartField(t, object, path); !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", path, got, want)
	}
}

func helmChartLabels(t *testing.T, resource any, path string, want map[string]any) {
	t.Helper()
	labels := helmChartField(t, resource, path).(map[string]any)
	for key, value := range want {
		if labels[key] != value {
			t.Errorf("%s[%q] = %#v, want %#v", path, key, labels[key], value)
		}
	}
}

func chartOverride(path string, value any) map[string]any {
	key, child, nested := strings.Cut(path, ".")
	if nested {
		value = chartOverride(child, value)
	}
	return map[string]any{key: value}
}

func helmChartHubConfig(t *testing.T, docs []map[string]any, release string) config.HubConfig {
	t.Helper()
	cm := helmChartObject(t, docs, "ConfigMap", release+"-config")
	raw := helmChartField(t, cm, "data").(map[string]any)["hub.json"]
	text, ok := raw.(string)
	testutil.Requiref(t, ok, "ConfigMap hub.json = %T, want JSON string", raw)
	var cfg config.HubConfig
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		t.Fatalf("decode Hub config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("rendered Hub config is invalid: %v", err)
	}
	if cfg.Listen != (config.ListenConfig{Public: "0.0.0.0:8080", Agent: "0.0.0.0:8081", Admin: "0.0.0.0:8082", Console: "0.0.0.0:8083"}) {
		t.Errorf("Hub listeners do not match Service ports: %+v", cfg.Listen)
	}
	return cfg
}

func TestHelmChartBuiltin(t *testing.T) {
	t.Parallel()
	docs := helmChartRender(t, "remote-mcp", "builtin", nil)
	kinds := map[string]int{}
	for _, doc := range docs {
		kinds[doc["kind"].(string)]++
		helmChartAssert(t, doc, "metadata.namespace", "ha1bara-remote-mcp")
	}
	if want := map[string]int{"Deployment": 1, "Service": 4, "ConfigMap": 1, "NetworkPolicy": 1}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("default resources = %v, want %v", kinds, want)
	}
	if cfg := helmChartHubConfig(t, docs, "remote-mcp"); cfg.ConsoleAuth.Mode != config.ConsoleAuthModeBuiltin {
		t.Errorf("default Console auth mode = %q", cfg.ConsoleAuth.Mode)
	}
	deployment := helmChartObject(t, docs, "Deployment", "remote-mcp-hub")
	for path, want := range map[string]any{
		"spec.replicas":      1,
		"spec.strategy.type": "Recreate",
		"spec.template.spec.terminationGracePeriodSeconds":       65,
		"spec.template.spec.automountServiceAccountToken":        false,
		"spec.template.spec.securityContext.runAsNonRoot":        true,
		"spec.template.spec.securityContext.runAsUser":           65532,
		"spec.template.spec.securityContext.runAsGroup":          65532,
		"spec.template.spec.securityContext.seccompProfile.type": "RuntimeDefault",
	} {
		helmChartAssert(t, deployment, path, want)
	}
	container := helmChartSingle(t, deployment, "spec.template.spec.containers")
	for path, want := range map[string]any{
		"image": "ghcr.io/ha1baraa1/open-remote-mcp:ci-test",
		"securityContext.allowPrivilegeEscalation": false,
		"securityContext.readOnlyRootFilesystem":   true,
		"securityContext.capabilities.drop":        []any{"ALL"},
		"startupProbe.httpGet.path":                "/healthz",
		"readinessProbe.httpGet.path":              "/readyz",
		"livenessProbe.httpGet.path":               "/healthz",
		"startupProbe.httpGet.port":                "admin",
		"readinessProbe.httpGet.port":              "admin",
		"livenessProbe.httpGet.port":               "admin",
	} {
		helmChartAssert(t, container, path, want)
	}
	helmChartAssert(t, helmChartSingle(t, container, "envFrom"), "secretRef.name", "remote-mcp-secrets")
	for listener, port := range map[string]int{"public": 8080, "agent": 8081, "admin": 8082, "console": 8083} {
		service := helmChartObject(t, docs, "Service", "remote-mcp-"+listener)
		helmChartAssert(t, service, "spec.type", "ClusterIP")
		servicePort := helmChartSingle(t, service, "spec.ports")
		helmChartAssert(t, servicePort, "port", port)
		helmChartAssert(t, servicePort, "targetPort", listener)
	}
}

func TestHelmChartProxyAndStreaming(t *testing.T) {
	t.Parallel()
	docs := helmChartRender(t, "remote-mcp", "proxy", nil)
	if cfg := helmChartHubConfig(t, docs, "remote-mcp"); cfg.ConsoleAuth.Mode != config.ConsoleAuthModeProxyHeader {
		t.Errorf("proxy fixture Console auth mode = %q", cfg.ConsoleAuth.Mode)
	}
	publicPaths := map[string]string{
		"/mcp": "Exact", "/.well-known/oauth-protected-resource": "Exact",
		"/.well-known/oauth-protected-resource/mcp": "Exact", "/.well-known/oauth-authorization-server": "Exact",
		"/.well-known/openid-configuration": "Exact", "/oauth/register": "Exact", "/oauth/authorize": "Exact",
		"/oauth/login": "Exact", "/oauth/login/oidc": "PathPrefix", "/oauth/consent": "Exact",
		"/oauth/token": "Exact", "/oauth/revoke": "Exact", "/oidc": "PathPrefix",
	}
	for _, tc := range []struct {
		backend, hostname, gateway string
		port                       int
		paths                      map[string]string
	}{
		{"remote-mcp-public", "mcp.example.com", "public-gateway", 8080, publicPaths},
		{"remote-mcp-console", "mcp-console.example.com", "internal-gateway", 8083, map[string]string{"/": "PathPrefix"}},
	} {
		route := helmChartObject(t, docs, "HTTPRoute", tc.backend)
		helmChartAssert(t, route, "spec.hostnames", []any{tc.hostname})
		helmChartAssert(t, route, "spec.parentRefs", []any{map[string]any{
			"name": tc.gateway, "namespace": "gateway-system", "sectionName": "https",
		}})
		rule := helmChartSingle(t, route, "spec.rules")
		helmChartAssert(t, rule, "timeouts.request", "0s")
		helmChartAssert(t, rule, "timeouts.backendRequest", "0s")
		backend := helmChartSingle(t, rule, "backendRefs")
		helmChartAssert(t, backend, "name", tc.backend)
		helmChartAssert(t, backend, "port", tc.port)
		paths := map[string]string{}
		for _, match := range helmChartField(t, rule, "matches").([]any) {
			paths[helmChartField(t, match, "path.value").(string)] = helmChartField(t, match, "path.type").(string)
		}
		if !reflect.DeepEqual(paths, tc.paths) {
			t.Errorf("%s route paths = %v, want %v", tc.backend, paths, tc.paths)
		}
	}
	policy := helmChartObject(t, docs, "SecurityPolicy", "remote-mcp-console-authelia")
	helmChartAssert(t, policy, "spec.extAuth.failOpen", false)
	helmChartAssert(t, policy, "spec.extAuth.http.path", "/api/authz/ext-authz")
	helmChartAssert(t, policy, "spec.extAuth.http.headersToBackend", []any{"Remote-User"})
	target := helmChartSingle(t, policy, "spec.targetRefs")
	helmChartAssert(t, target, "kind", "HTTPRoute")
	helmChartAssert(t, target, "name", "remote-mcp-console")
	backend := helmChartSingle(t, policy, "spec.extAuth.http.backendRefs")
	helmChartAssert(t, backend, "name", "authelia")
	helmChartAssert(t, backend, "namespace", "auth-system")
	helmChartAssert(t, backend, "port", 9091)
	network := helmChartObject(t, docs, "NetworkPolicy", "remote-mcp-hub")
	consoleRules := 0
	for _, rule := range helmChartField(t, network, "spec.ingress").([]any) {
		for _, port := range helmChartField(t, rule, "ports").([]any) {
			if helmChartField(t, port, "port") != 8083 {
				continue
			}
			consoleRules++
			peer := helmChartSingle(t, rule, "from")
			for _, selector := range []string{"namespaceSelector", "podSelector"} {
				helmChartAssert(t, peer, selector+".matchLabels.remote-mcp-console-access", "envoy")
			}
		}
	}
	if consoleRules != 1 {
		t.Errorf("Console ingress rules = %d, want 1", consoleRules)
	}
}

func TestHelmChartPATOnly(t *testing.T) {
	t.Parallel()
	mode := map[string]any{"mcp_auth_mode": config.MCPAuthModePATOnly, "oauth": nil}
	docs := helmChartRender(t, "remote-mcp", "builtin", chartOverride("hub.config", mode))
	cfg := helmChartHubConfig(t, docs, "remote-mcp")
	if cfg.MCPAuthMode != config.MCPAuthModePATOnly || cfg.OAuth != nil {
		t.Errorf("PAT-only config = mode %q, OAuth %+v; want pat_only without OAuth", cfg.MCPAuthMode, cfg.OAuth)
	}
}

func TestHelmChartExternalPolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		release, fullname string
	}{
		{"remote-mcp", ""},
		{"another-hub", "renamed-control-plane"},
	} {
		t.Run(tc.release, func(t *testing.T) {
			prefix := cmp.Or(tc.fullname, tc.release)
			docs := helmChartRender(t, tc.release, "proxy", map[string]any{
				"fullnameOverride": tc.fullname,
				"consoleAuth":      map[string]any{"existingSecurityPolicy": "shared-authelia", "authelia": map[string]any{"enabled": false}},
				"routes":           chartOverride("console.labels", map[string]any{"app.kubernetes.io/component": "console"}),
			})
			helmChartHubConfig(t, docs, prefix)
			console := helmChartObject(t, docs, "HTTPRoute", prefix+"-console")
			deployment := helmChartObject(t, docs, "Deployment", prefix+"-hub")
			for _, resource := range []map[string]any{console, deployment} {
				helmChartLabels(t, resource, "metadata.labels", map[string]any{"app.kubernetes.io/component": "hub"})
			}
			helmChartAssert(t, console, "metadata.namespace", "ha1bara-remote-mcp")
			for _, doc := range docs {
				if doc["kind"] == "SecurityPolicy" {
					t.Error("external policy mode rendered a competing SecurityPolicy")
				}
			}
		})
	}
}

func TestHelmChartStringImageReference(t *testing.T) {
	t.Parallel()
	repository := "registry.example.com:5000/apps/hub"
	digest := "sha256:" + strings.Repeat("b", 64)
	for _, image := range []string{repository + ":1.2.3", repository + "@" + digest, repository + ":1.2.3@" + digest} {
		t.Run(image, func(t *testing.T) {
			docs := helmChartRender(t, "remote-mcp", "builtin", map[string]any{"image": image})
			helmChartHubConfig(t, docs, "remote-mcp")
			deployment := helmChartObject(t, docs, "Deployment", "remote-mcp-hub")
			container := helmChartSingle(t, deployment, "spec.template.spec.containers")
			helmChartAssert(t, container, "image", image)
			helmChartAssert(t, container, "imagePullPolicy", "IfNotPresent")
			helmChartAssert(t, deployment, "spec.selector.matchLabels", map[string]any{"app": "remote-mcp-hub"})
			helmChartLabels(t, deployment, "spec.template.metadata.labels", map[string]any{"app.kubernetes.io/component": "hub"})
		})
	}
}

func TestHelmChartImageDigestAndConfigRollout(t *testing.T) {
	t.Parallel()
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tag := range []string{"", "ignored-tag"} {
		docs := helmChartRender(t, "remote-mcp", "builtin", map[string]any{
			"image": map[string]any{"tag": tag, "digest": digest, "pullPolicy": "Always"},
		})
		deployment := helmChartObject(t, docs, "Deployment", "remote-mcp-hub")
		container := helmChartSingle(t, deployment, "spec.template.spec.containers")
		helmChartAssert(t, container, "image", "ghcr.io/ha1baraa1/open-remote-mcp@"+digest)
		helmChartAssert(t, container, "imagePullPolicy", "Always")
	}
	checksum := func(overrides map[string]any) any {
		docs := helmChartRender(t, "remote-mcp", "builtin", overrides)
		deployment := helmChartObject(t, docs, "Deployment", "remote-mcp-hub")
		annotations := helmChartField(t, deployment, "spec.template.metadata.annotations").(map[string]any)
		value, ok := annotations["checksum/config"].(string)
		if !ok || len(value) != 64 {
			t.Fatalf("checksum/config = %#v, want SHA-256", annotations["checksum/config"])
		}
		return value
	}
	before := checksum(nil)
	if got := checksum(nil); got != before {
		t.Error("unchanged config produced a different rollout checksum")
	}
	if got := checksum(chartOverride("hub.config.allowed_origins", []any{"https://claude.ai"})); got == before {
		t.Error("Hub config change did not update the Pod rollout checksum")
	}
	if got := checksum(chartOverride("resources.limits.memory", "3Gi")); got != before {
		t.Error("resource change changed the configuration checksum")
	}
}

func TestHelmChartPodLabels(t *testing.T) {
	t.Parallel()
	docs := helmChartRender(t, "remote-mcp", "builtin", map[string]any{
		"podLabels": map[string]any{
			"observability.example.com/otlp-http-client": "true",
			"app": "unrelated-hub", "app.kubernetes.io/name": "unrelated-app",
			"app.kubernetes.io/instance": "another-release", "app.kubernetes.io/component": "console",
			"app.kubernetes.io/managed-by": "another-controller", "helm.sh/chart": "another-chart",
		},
	})
	deployment := helmChartObject(t, docs, "Deployment", "remote-mcp-hub")
	const podLabels = "spec.template.metadata.labels"
	helmChartLabels(t, deployment, podLabels, map[string]any{"observability.example.com/otlp-http-client": "true"})
	for _, path := range []string{"metadata.labels", "spec.selector.matchLabels"} {
		helmChartLabels(t, deployment, podLabels, helmChartField(t, deployment, path).(map[string]any))
	}
}

func TestHelmChartManagedMetadataAndDenyAll(t *testing.T) {
	t.Parallel()
	docs := helmChartRender(t, "remote-mcp", "proxy", chartOverride("routes.public.labels", map[string]any{
		"app": "unrelated-hub", "app.kubernetes.io/instance": "another-release", "custom-label": "retained",
	}))
	public := helmChartObject(t, docs, "HTTPRoute", "remote-mcp-public")
	helmChartLabels(t, public, "metadata.labels", map[string]any{
		"app": "remote-mcp-hub", "app.kubernetes.io/instance": "remote-mcp", "custom-label": "retained",
	})
	docs = helmChartRender(t, "remote-mcp", "builtin", map[string]any{
		"networkPolicy": map[string]any{
			"ingress": map[string]any{"public": []any{}, "agent": []any{}, "admin": []any{}, "console": []any{}},
			"egress":  []any{},
		},
	})
	network := helmChartObject(t, docs, "NetworkPolicy", "remote-mcp-hub")
	helmChartAssert(t, network, "spec.policyTypes", []any{"Ingress", "Egress"})
	helmChartAssert(t, network, "spec.ingress", []any{})
	helmChartAssert(t, network, "spec.egress", []any{})
}

func TestHelmChartEgressAllowlistAndAgentRoute(t *testing.T) {
	t.Parallel()
	rules := []any{map[string]any{
		"to":    []any{map[string]any{"ipBlock": map[string]any{"cidr": "192.0.2.1/32"}}},
		"ports": []any{map[string]any{"protocol": "TCP", "port": 443}},
	}}
	docs := helmChartRender(t, "remote-mcp", "proxy", map[string]any{
		"networkPolicy": map[string]any{
			"allowClusterDNS": true,
			"egress":          rules,
			"ingress": map[string]any{
				"agent": []any{map[string]any{"ipBlock": map[string]any{"cidr": "192.0.2.0/24"}}},
			},
		},
		"routes": map[string]any{
			"agent": map[string]any{
				"enabled":    true,
				"parentRefs": []any{map[string]any{"name": "internal-gateway", "namespace": "gateway-system", "sectionName": "https"}},
			},
		},
		"consoleAuth": map[string]any{
			"authelia":      map[string]any{"enabled": false},
			"externalProxy": true,
		},
	})
	network := helmChartObject(t, docs, "NetworkPolicy", "remote-mcp-hub")
	helmChartAssert(t, network, "spec.policyTypes", []any{"Ingress", "Egress"})
	egress := helmChartField(t, network, "spec.egress").([]any)
	testutil.Requiref(t, len(egress) == 2, "egress rules with allowClusterDNS = %d, want 2", len(egress))
	agentRoute := helmChartObject(t, docs, "HTTPRoute", "remote-mcp-agent")
	helmChartAssert(t, agentRoute, "spec.hostnames", []any{"agent.example.com"})
	rule := helmChartSingle(t, agentRoute, "spec.rules")
	helmChartAssert(t, rule, "timeouts.request", "0s")
	helmChartAssert(t, rule, "timeouts.backendRequest", "0s")
	backend := helmChartSingle(t, rule, "backendRefs")
	helmChartAssert(t, backend, "name", "remote-mcp-agent")
	helmChartAssert(t, backend, "port", 8081)
	match := helmChartSingle(t, rule, "matches")
	helmChartAssert(t, match, "path.type", "Exact")
	helmChartAssert(t, match, "path.value", "/agent/connect")
}

func TestHelmChartExamples(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file, mode string
	}{
		{"hub.chart-values.yaml", config.ConsoleAuthModeBuiltin},
		{"hub.chart-proxy-values.yaml", config.ConsoleAuthModeProxyHeader},
	} {
		t.Run(tc.file, func(t *testing.T) {
			values := filepath.Join("..", "examples", tc.file)
			output, err := helmChartCommand(t, "lint", "--strict", helmChartPath,
				"--values", values, "--set-string", "image.tag=ci-test")
			testutil.Requiref(t, err == nil, "example helm lint: %v\n%s", err, output)
			docs := helmChartRenderArgs(t, "template", "remote-mcp", helmChartPath,
				"--namespace", "ha1bara-remote-mcp", "--values", values, "--set-string", "image.tag=ci-test")
			cfg := helmChartHubConfig(t, docs, "remote-mcp")
			if cfg.ConsoleAuth.Mode != tc.mode {
				t.Errorf("example auth mode = %q, want %q", cfg.ConsoleAuth.Mode, tc.mode)
			}
			helmChartObject(t, docs, "HTTPRoute", "remote-mcp-public")
			helmChartObject(t, docs, "HTTPRoute", "remote-mcp-console")
			network := helmChartObject(t, docs, "NetworkPolicy", "remote-mcp-hub")
			helmChartAssert(t, network, "spec.policyTypes", []any{"Ingress"})
			if _, ok := helmChartField(t, network, "spec").(map[string]any)["egress"]; ok {
				t.Error("default network policy must omit egress")
			}
		})
	}
}

func TestHelmChartAsDependency(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	testutil.NoError(t, os.CopyFS(filepath.Join(parent, "charts", "ha1bara-remote-mcp"), os.DirFS(helmChartPath)))
	read := func(file string, target any) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(helmChartPath, file))
		testutil.NoError(t, err)
		testutil.NoError(t, yaml.Unmarshal(data, target))
	}
	var child struct {
		Name    string `yaml:"name"`
		Version string `yaml:"version"`
	}
	var fixture map[string]any
	read("Chart.yaml", &child)
	read("ci/builtin-values.yaml", &fixture)
	for name, value := range map[string]any{
		"Chart.yaml": map[string]any{
			"apiVersion": "v2", "name": "remote-mcp-parent", "version": "0.1.0",
			"dependencies": []any{map[string]any{"name": child.Name, "version": child.Version}},
		},
		"values.yaml": map[string]any{child.Name: fixture},
	} {
		data, err := yaml.Marshal(value)
		testutil.NoError(t, err)
		testutil.NoError(t, os.WriteFile(filepath.Join(parent, name), data, 0600))
	}
	docs := helmChartRenderArgs(t, "template", "parent-release", parent, "--namespace", "ha1bara-remote-mcp")
	helmChartHubConfig(t, docs, "parent-release")
}

func TestHelmChartScalarNames(t *testing.T) {
	t.Parallel()
	docs := helmChartRenderArgs(t, "template", "true", helmChartPath, "--namespace", "123",
		"--values", filepath.Join(helmChartPath, "ci", "proxy-values.yaml"), "--set-string", "existingSecret=456")
	for _, doc := range docs {
		helmChartAssert(t, doc, "metadata.namespace", "123")
		helmChartLabels(t, doc, "metadata.labels", map[string]any{"app.kubernetes.io/instance": "true"})
	}
	deployment := helmChartObject(t, docs, "Deployment", "true-hub")
	container := helmChartSingle(t, deployment, "spec.template.spec.containers")
	secret := helmChartSingle(t, container, "envFrom")
	helmChartAssert(t, secret, "secretRef.name", "456")
	helmChartHubConfig(t, docs, "true")
}

func TestHelmChartReleaseIsolation(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, release := range []string{"remote-mcp", "another-hub"} {
		docs := helmChartRender(t, release, "proxy", nil)
		helmChartHubConfig(t, docs, release)
		console := helmChartObject(t, docs, "HTTPRoute", release+"-console")
		policy := helmChartObject(t, docs, "SecurityPolicy", release+"-console-authelia")
		helmChartAssert(t, policy, "metadata.namespace", helmChartField(t, console, "metadata.namespace"))
		helmChartAssert(t, policy, "spec.targetRefs", []any{map[string]any{
			"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": helmChartField(t, console, "metadata.name"),
		}})
		if _, present := helmChartField(t, policy, "spec").(map[string]any)["targetSelectors"]; present {
			t.Error("Console policy selected labels instead of binding the Console Route identity")
		}
		deployment := helmChartObject(t, docs, "Deployment", release+"-hub")
		selector := helmChartField(t, deployment, "spec.selector.matchLabels")
		if want := map[string]any{"app": release + "-hub"}; !reflect.DeepEqual(selector, want) {
			t.Errorf("Deployment selector = %v, want %v", selector, want)
		}
		helmChartLabels(t, deployment, "spec.template.metadata.labels", selector.(map[string]any))
		volume := helmChartSingle(t, deployment, "spec.template.spec.volumes")
		helmChartAssert(t, volume, "configMap.name", release+"-config")
		for _, doc := range docs {
			identity := fmt.Sprint(doc["kind"]) + "/" + fmt.Sprint(helmChartField(t, doc, "metadata.name"))
			if seen[identity] {
				t.Errorf("release names collide at %s", identity)
			}
			seen[identity] = true
			if doc["kind"] == "Service" {
				helmChartAssert(t, doc, "spec.selector", selector)
			}
		}
	}
}

func TestHelmChartRejectsInvalidValues(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, fixture, want string
		overrides           map[string]any
	}{
		{"missing image tag", "builtin", "image", chartOverride("image.tag", "")},
		{"empty image reference", "builtin", "image", map[string]any{"image": ""}},
		{"unversioned image reference", "builtin", "image", map[string]any{"image": "registry.example.com/apps/hub"}},
		{"double image tag", "builtin", "image", map[string]any{"image": "hub:123:latest"}},
		{"tagged image repository", "builtin", "repository", chartOverride("image.repository", "registry.example.com/hub:old")},
		{"invalid image reference digest", "builtin", "image", map[string]any{"image": "registry.example.com/apps/hub@sha256:abc"}},
		{"invalid digest", "builtin", "digest", chartOverride("image.digest", "sha256:abc")},
		{"missing Secret", "builtin", "existingSecret", map[string]any{"existingSecret": ""}},
		{"missing public URL", "builtin", "public_url", chartOverride("hub.config.public_url", "")},
		{"missing Console origin", "builtin", "console_origin", chartOverride("hub.config.console_origin", "")},
		{"multiple replicas", "builtin", "replicas", map[string]any{"replicas": 2}},
		{"excessive resource name", "builtin", "fullnameOverride", map[string]any{"fullnameOverride": strings.Repeat("a", 48)}},
		{"manual config checksum", "builtin", "checksum/config", chartOverride("podAnnotations.checksum/config", "manual-checksum")},
		{"non-string Pod label", "builtin", "podLabels", map[string]any{"podLabels": map[string]any{"observability.example.com/otlp-http-client": true}}},
		{"IPv4 literal in public Route", "proxy", "DNS hostname", chartOverride("hub.config.public_url", "https://192.0.2.10")},
		{"agent Route without wss URL", "builtin", "agent_ws_url", map[string]any{
			"hub":    chartOverride("config.agent_ws_url", "ws://192.168.1.10:8081/agent/connect"),
			"routes": chartOverride("agent", map[string]any{"enabled": true, "parentRefs": []any{map[string]any{"name": "gw"}}}),
		}},
		{"agent Route without ingress peers", "builtin", "ingress.agent", map[string]any{
			"routes": chartOverride("agent", map[string]any{"enabled": true, "parentRefs": []any{map[string]any{"name": "gw"}}}),
		}},
		{"externalProxy with builtin auth", "builtin", "proxy_header", chartOverride("consoleAuth.externalProxy", true)},
		{"changed listener", "builtin", "listen", chartOverride("hub.config.listen.admin", "0.0.0.0:9090")},
		{"conflicting auth modes", "builtin", "console_auth", chartOverride("hub.config.console_auth.proxy_header.header", "Remote-User")},
		{"missing trusted proxy", "proxy", "trusted_proxy_cidrs", chartOverride("hub.config.trusted_proxy_cidrs", []any{})},
		{"disabled proxy network policy", "proxy", "networkPolicy", chartOverride("networkPolicy.enabled", false)},
		{"empty Console peers", "proxy", "console", chartOverride("networkPolicy.ingress.console", []any{})},
		{"Console CIDR bypass", "proxy", "console", chartOverride("networkPolicy.ingress.console", []any{map[string]any{"ipBlock": map[string]any{"cidr": "0.0.0.0/0"}}})},
		{"empty Console selectors", "proxy", "console", chartOverride("networkPolicy.ingress.console", []any{map[string]any{"namespaceSelector": map[string]any{}, "podSelector": map[string]any{}}})},
		{"Console namespace-only peer", "proxy", "console", chartOverride("networkPolicy.ingress.console", []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"role": "envoy"}}}})},
		{"missing Console policy", "proxy", "consoleAuth", chartOverride("consoleAuth.authelia.enabled", false)},
		{"competing Console policies", "proxy", "consoleAuth", chartOverride("consoleAuth.existingSecurityPolicy", "shared-authelia")},
		{"Authelia with builtin auth", "builtin", "proxy_header", map[string]any{
			"consoleAuth": map[string]any{"authelia": map[string]any{"enabled": true, "service": map[string]any{"name": "authelia"}}},
			"routes":      map[string]any{"console": map[string]any{"enabled": true, "parentRefs": []any{map[string]any{"name": "internal-gateway"}}}},
		}},
		{"Authelia without Console Route", "proxy", "consoleAuth", chartOverride("routes.console.enabled", false)},
		{"unexpected identity header", "proxy", "Remote-User", chartOverride("hub.config.console_auth.proxy_header.header", "X-User")},
		{"missing Gateway parent", "proxy", "parentRefs", chartOverride("routes.console.parentRefs", []any{})},
		{"Service parent", "proxy", "kind", chartOverride("routes.console.parentRefs", []any{map[string]any{"name": "service", "kind": "Service"}})},
		{"non-Gateway parent group", "proxy", "group", chartOverride("routes.console.parentRefs", []any{map[string]any{"name": "gateway", "group": "example.com"}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, err := helmChartCommand(t, helmChartArgs(t, "remote-mcp", tc.fixture, tc.overrides)...)
			testutil.Requiref(t, err != nil, "unsafe or invalid values were accepted:\n%s", output)
			if !strings.Contains(strings.ToLower(string(output)), strings.ToLower(tc.want)) {
				t.Errorf("error did not identify %q:\n%s", tc.want, output)
			}
		})
	}
}

func TestHelmChartLint(t *testing.T) {
	t.Parallel()
	for _, fixture := range []string{"builtin", "proxy"} {
		t.Run(fixture, func(t *testing.T) {
			output, err := helmChartCommand(t, "lint", "--strict", helmChartPath,
				"--values", filepath.Join(helmChartPath, "ci", fixture+"-values.yaml"))
			testutil.Requiref(t, err == nil, "helm lint: %v\n%s", err, output)
		})
	}
}
