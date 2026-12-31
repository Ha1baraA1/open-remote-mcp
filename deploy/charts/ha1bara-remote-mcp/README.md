# open-remote-mcp Helm chart

English · [简体中文](README.zh-cn.md)

This chart installs a single Hub Deployment, four private ClusterIP Services, its JSON ConfigMap, and a NetworkPolicy.
Gateway API HTTPRoutes and an Envoy Gateway Authelia SecurityPolicy are optional.
It uses an existing PostgreSQL 18 database, Kubernetes Secret, and any selected Gateway or authentication infrastructure.

The Deployment uses one replica, `Recreate`, and a default termination grace period of 65 seconds to match the Hub's database lease and shutdown sequence.
Updates restart the single Hub and reconnect its streams and Agent tunnels.
Independent installations need their own database or database schema.

## Install

Use Helm 3 or 4 and Kubernetes 1.30 or newer with NetworkPolicy enforcement.
Install Gateway API and the relevant controller before enabling HTTPRoutes.
The Authelia policy also requires Envoy Gateway's SecurityPolicy CRD.
Configure HTTPS listeners and certificates on the existing Gateways.

### Prepare the Secret

Create the application namespace and provision an existing Secret in that namespace before installation.
Set `existingSecret` to its name.
The Deployment reads the following environment variables through `envFrom`.

| Variable | Use |
| --- | --- |
| `REMOTE_MCP_DATABASE_URL` | PostgreSQL connection URL for the Hub database. |
| `REMOTE_MCP_ADMIN_TOKEN` | Admin API bearer token, 32–4096 printable ASCII bytes without spaces. |
| `REMOTE_MCP_OAUTH_KEY` | Canonical Base64-encoded 32-byte root when using `oauth_and_pat`. |
| `REMOTE_MCP_CONSOLE_SESSION_KEY` | Canonical Base64-encoded 32-byte key for built-in Console sessions. |
| `REMOTE_MCP_SECRET_ENCRYPTION_KEY` | Canonical Base64-encoded 32-byte storage key. Required to store or read encrypted secrets such as review API keys and OIDC client secrets in the database. |

Include any environment variables referenced by OIDC providers or confidential static OAuth clients, plus any previous keys needed during rotation.
Keep secret values out of `hub.config` because the chart stores it in a ConfigMap.
After changing the external Secret, restart the Deployment so its environment is refreshed.
See the [operations guide](../../../docs/operations.md#hub-secrets-and-rotation) for key rotation and retention.

Each user can save multiple model approval upstreams and their API keys in the Console.
Changing those settings takes effect without a Hub restart.
HTTPS uses the Hub's trusted certificate authorities.
Users can explicitly select HTTP for a private gateway.
This sends the review input and any API key in plaintext on the HTTP connection.

### Build from source

The source chart requires an explicit Hub image.
Its `appVersion` is descriptive metadata.
You can install from a checkout before an image or OCI chart is published.
Run the following commands from the repository root to build for a local cluster and copy the [built-in Console example](../../examples/hub.chart-values.yaml).

```sh
docker build -f deploy/Dockerfile -t open-remote-mcp:local .
cp deploy/examples/hub.chart-values.yaml hub-values.yaml
```

Load the image into each eligible node's container runtime using your cluster's image import command.
For a remote cluster, use an image repository accessible to its nodes and specify an immutable tag or digest.
For proxy authentication, copy the [Authelia example](../../examples/hub.chart-proxy-values.yaml) instead.
Replace the example domains, Gateway names, network selectors and CIDRs.
The chart disables routes by default.
Both examples enable Public and Console routes to existing Gateways.

Merge the following settings into `hub-values.yaml` for a local image.
Keep the other `hub.config` fields in the example.

```yaml
image:
  repository: open-remote-mcp
  tag: local
  pullPolicy: Never
hub:
  config:
    agent_release_base_url: "none"
```

The value `"none"` disables Agent release discovery and Console installer downloads.
An empty or omitted `agent_release_base_url` selects `https://ha1baraa1.github.io/open-remote-mcp/releases`.
Enable downloads once a signed catalog and corresponding trusted verification keys are available.
Use `hub.config.agent_release_verify_keys` to specify public keys or leave it empty to use the keys embedded in the Hub build.
The local Docker build above embeds no keys, so the Hub skips signature verification unless you configure them.
The [quickstart](../../../docs/quickstart.md) covers building an Agent from source.

### Render and install

```sh
helm lint deploy/charts/ha1bara-remote-mcp -f hub-values.yaml --strict
helm template remote-mcp deploy/charts/ha1bara-remote-mcp \
  --namespace ha1bara-remote-mcp -f hub-values.yaml > hub-rendered.yaml
```

Review `hub-rendered.yaml` and confirm that all prerequisites, including the Secret, exist before installing.

```sh
helm upgrade --install remote-mcp deploy/charts/ha1bara-remote-mcp \
  --namespace ha1bara-remote-mcp --create-namespace -f hub-values.yaml --wait
```

### Use a published package

The release workflow for `v*.*.*` tags targets `oci://ghcr.io/ha1baraa1/charts/ha1bara-remote-mcp` and pins the Hub image by digest.
Once a version is published, download it with `helm pull oci://ghcr.io/ha1baraa1/charts/ha1bara-remote-mcp --version <version>`, omitting the leading `v` from the chart version.
Use the downloaded archive in place of the chart directory and omit the local `image` override to keep the packaged digest and pull policy.
Flux can consume the chart's OCI digest with an `OCIRepository` and `HelmRelease.chartRef`.

### Create the first administrator

Restrict Console access to the intended operator until the first account exists.
On an empty database, supply `REMOTE_MCP_BOOTSTRAP_ADMIN_USERNAME` and `REMOTE_MCP_BOOTSTRAP_ADMIN_PASSWORD` through `existingSecret` for built-in login, or `REMOTE_MCP_BOOTSTRAP_PROXY_USERNAME` for `proxy_header`.
The Hub skips this step once the database has users.
Remove one-time bootstrap credentials from the Secret and restart the Deployment after setup.

For manual setup, built-in login offers `/auth/setup` on an empty database.
The following `kubectl exec` example bootstraps a proxy administrator using the identity sent by your gateway in place of `PROXY_USER`.

```sh
kubectl -n ha1bara-remote-mcp exec -i deployment/remote-mcp-hub -- \
  /hub -config /etc/remote-mcp/hub.json -mode hub \
  -bootstrap-admin -proxy-username PROXY_USER </dev/null
```

To use the CLI in built-in mode, replace the final line with `-bootstrap-admin -username USERNAME` and feed the new password securely through standard input.
For an existing active administrator in built-in mode, run `/hub -recover-admin -user-id USER_ID -config /etc/remote-mcp/hub.json -mode hub` with a new password on standard input.
Add `-username USERNAME` if the account has no local username.

## Values

| Value | Purpose |
| --- | --- |
| `image` | Object settings below, or a complete tagged/digest image reference for Flux image setters. |
| `image.repository`, `image.tag`, `image.digest` | Hub image. A digest takes precedence over a tag. |
| `imagePullSecrets` | References to existing registry Secrets in the application namespace. |
| `existingSecret` | Existing Secret containing the Hub environment variables. |
| `hub.config` | Hub configuration using the same field names as `HubConfig` JSON. |
| `routes.public`, `routes.console`, `routes.agent` | Enable HTTPRoutes and select existing Gateway `parentRefs`. Labels and annotations are configurable. |
| `consoleAuth.externalProxy` | Acknowledge an externally managed authenticating Ingress or proxy in `proxy_header` mode (non-Envoy Gateway). |
| `consoleAuth.authelia` | Create an Envoy Gateway ext-auth SecurityPolicy targeting the Console route. |
| `consoleAuth.existingSecurityPolicy` | Acknowledge an externally managed Envoy SecurityPolicy that targets the Console route. |
| `networkPolicy.allowClusterDNS` | Enables egress isolation and prepends a UDP/TCP 53 rule for `kube-dns`, even if `egress` is omitted. |
| `networkPolicy.ingress` | Listener-specific ingress peers. |
| `networkPolicy.egress` | List of outbound rules. Omit it and leave `allowClusterDNS` false to keep egress unmanaged by this chart. |
| `resources`, `goMemoryLimit` | Container resources and `GOMEMLIMIT`. |
| `podLabels`, `podAnnotations`, `nodeSelector`, `tolerations`, `affinity` | Pod metadata and scheduling. Chart identity labels take precedence over `podLabels`. |
| `fullnameOverride` | Override the release-derived resource name prefix, up to 47 characters. |

Flux image setters can replace `image` with a full reference such as `registry.example.com/apps/hub:1.2.3` or `repository:tag@sha256:...`.
The string form requires an explicit tag or SHA-256 digest and uses `imagePullPolicy: IfNotPresent`.
Use the default object form to customize `image.pullPolicy`.

The chart serializes `hub.config` directly to `hub.json` and the Hub validates application settings.
Helm merges configuration mappings with the defaults.
When selecting `hub.config.mcp_auth_mode: pat_only`, also set `hub.config.oauth: null` to remove the default OAuth block.
The four listener addresses are fixed to `0.0.0.0:8080` through `0.0.0.0:8083` to match Services and probes.
The Pod's configuration checksum changes when `hub.config` changes, which triggers a restart on upgrade.

With release name `remote-mcp`, resources use the `remote-mcp-` prefix and Pods retain `app: remote-mcp-hub` for existing monitoring selectors.
Use the release name or `fullnameOverride` consistently with external policies and monitoring resources.
All chart resources use `app.kubernetes.io/component: hub` because Console is the management listener inside the Hub process.
Route names identify the separate entry points.
Authentication policies bind to the Console Route through `targetRefs`.
Use string values in `podLabels` for cluster integrations such as an OTLP collector's ingress selector.
The chart preserves its identity labels so custom Pod labels cannot change the Deployment or Service selectors.

## Networking

The chart exposes Public, Agent, Admin, and Console as separate ClusterIP Services.
Public and Console HTTPRoute hostnames come from `hub.config.public_url` and `hub.config.console_origin` respectively.
Routes disable request and backend timeouts for streaming.
Configure the Gateway to preserve streams and leave buffering and compression disabled.
For an Agent HTTPRoute, set `routes.agent.enabled: true`, specify a `wss://<dns-host>/agent/connect` URL in `hub.config.agent_ws_url` and configure `networkPolicy.ingress.agent` peers.
The route matches only `/agent/connect`.
Keep Admin access private and use your internal monitoring setup.

NetworkPolicy is enabled by default.
The default Public peers require `remote-mcp-access: public-gateway` on both the namespace and Pods.
Console peers require `remote-mcp-console-access: envoy` on both.
Apply these labels only to the intended Gateway namespace and data-plane Pods, or replace the selectors with your actual labels.
Agent and Admin peer lists default to empty.
Configure the Agent sources and authorized operational or monitoring clients you need.
Verify probes with your CNI and configure node CIDRs for the Admin listener if its enforcement requires them.

By default the chart renders an ingress-only policy.
The Hub can reach approval gateways and other destinations allowed by your network, including any other Kubernetes policies, service mesh rules and firewalls.

To restrict outbound traffic, set `networkPolicy.egress` to a complete list of Kubernetes `NetworkPolicyEgressRule` objects.
Include DNS and PostgreSQL, plus any approval gateways, OIDC providers, CIMD metadata hosts, Agent release sources and OTLP collectors in use.
Helm replaces the entire list on override.
With `allowClusterDNS: false`, an explicit `egress: []` enables egress isolation and allows no outbound traffic through this policy.
Setting `allowClusterDNS: true` on its own allows only DNS through this policy, so add a rule for PostgreSQL as well.
Kubernetes combines permissions from all matching NetworkPolicies, so a separate policy may still allow connections.

The optional [Prometheus resources](../../examples/prometheus-monitoring.yaml) are applied separately and assume release `remote-mcp` in namespace `ha1bara-remote-mcp`.

## Proxy authentication and Authelia

Set `hub.config.console_auth.mode: proxy_header`, configure `trusted_proxy_cidrs` with the direct proxy source addresses observed by the Hub, and keep NetworkPolicy enabled.
Each Console ingress peer must select both a namespace and Pods.
Permit only the authenticating proxy's data plane.
Configure it to strip client-supplied identity headers and forward only verified identities.
For Authelia, strip `Remote-User` before ext-auth and forward only the value returned by Authelia.
Preserve `X-Console-Reauth-Confirm`, `Sec-Fetch-Site`, and `Origin` for the Hub's reauthentication and origin checks.

Choose one policy arrangement for a proxy-authenticated Console Route.

- Set `consoleAuth.externalProxy: true` when an external Ingress controller, Traefik ForwardAuth, or reverse proxy enforces authentication and injects the identity header before forwarding to the Console Service.
- Set `consoleAuth.authelia.enabled: true` and configure its Service and verified ext-auth path to create a fail-closed Envoy Gateway `SecurityPolicy`.
  The policy uses `targetRefs` to bind the Console Route and requires `Remote-User` as the configured proxy identity header.
- Set `consoleAuth.existingSecurityPolicy` to the existing policy's name in the application namespace, keep `consoleAuth.authelia.enabled: false`, and configure that policy's `targetRefs` to bind the generated Console HTTPRoute.
  This setting only acknowledges the external policy.
  The chart neither updates it nor verifies its live binding.

For release `remote-mcp`, use the following external SecurityPolicy binding.

```yaml
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: remote-mcp-console
```

Keep the existing fail-closed `extAuth` configuration and use the rendered Route's namespace and name when changing the release name or `fullnameOverride`.
Remove `targetSelectors` when switching the policy to `targetRefs` because the two targeting modes are mutually exclusive.
The `component` label identifies the entire Hub, so using it as an authentication selector would also match other routes.
Verify the policy is accepted and enforces authentication on the Console Route before exposing it.

For cross-namespace ext-auth Services under Gateway API, create a `ReferenceGrant` in the auth Service's namespace allowing `SecurityPolicy` references from the Hub namespace.
The chart manages resources in its own namespace.
Infrastructure owners manage shared grants and Gateway configuration.

## Migrate an existing deployment

Render with release `remote-mcp` and namespace `ha1bara-remote-mcp` to retain the previous Deployment, Service, route, and policy names and Pod selector.
Carry over the exact image, existing Secret, Hub configuration, Gateway references, and network rules into your values file.
Review the rendered manifests against the running deployment before transferring resource ownership or replacing existing resources in a maintenance window.
Kustomize-created resources need an explicit ownership transfer or replacement before Helm can manage them.

The chart uses a fixed ConfigMap name and a Pod checksum in place of hash-suffixed generated ConfigMaps.
After verifying the rollout, remove obsolete generated ConfigMaps through your existing deployment workflow.
Check application and database compatibility when selecting an older chart or image for rollback.

## Validate and package

Run the chart's lint, rendering, configuration and security regression checks from the repository root.

```sh
REMOTE_MCP_REQUIRE_HELM=1 go test -mod=readonly -count=1 ./deploy/charts ./cmd/chart-release
helm package deploy/charts/ha1bara-remote-mcp --destination /tmp/remote-mcp-chart
```

The CI validation job runs these checks and packages the chart for validation.
The Hub release pipeline produces a versioned package after publishing the corresponding image.
