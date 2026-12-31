# Configuration examples

English · [简体中文](README.zh-cn.md)

For a local trial, follow the [quickstart](../../docs/quickstart.md) to build the Hub from source and start it with PostgreSQL using [Docker Compose](../compose/).
The examples below cover standalone processes and Kubernetes.
Copy the files you need and keep credentials outside the repository.

## Standalone Hub

| File | When to use it |
| --- | --- |
| [`hub.local.json`](hub.local.json) | Loopback listeners, built-in Console login and personal access tokens (PATs) only for MCP. |
| [`hub.local-console.json`](hub.local-console.json) | Loopback listeners, built-in login and both OAuth and PATs for MCP. Allows loopback OAuth redirects. |
| [`hub.oidc-console.json`](hub.oidc-console.json) | Loopback listeners behind an HTTPS/WSS proxy. Replace the example origins and redirect hosts. The Console uses `builtin`. Add an OIDC provider under **Administration → OIDC providers** after startup. |

See the [operations guide](../../docs/operations.md#hub-secrets-and-rotation) for the database connection, Hub secrets and key rotation.
When `agent_release_base_url` is omitted or empty, the Hub uses `https://ha1baraa1.github.io/open-remote-mcp/releases`.
Until a signed catalog and trusted verification keys are available, set `"agent_release_base_url": "none"` to disable release discovery and Console installer downloads.
Build the Agent from source as shown in the quickstart.

## Kubernetes

Follow the [Helm chart guide](../charts/ha1bara-remote-mcp/README.md) to select an image, provision the Secret and review the rendered routes.

- [`hub.chart-values.yaml`](hub.chart-values.yaml) uses built-in Console login with Gateway API routes.
- [`hub.chart-proxy-values.yaml`](hub.chart-proxy-values.yaml) trusts an identity header (`proxy_header`) from an authenticating gateway.
- [`prometheus-monitoring.yaml`](prometheus-monitoring.yaml) adds an optional `PodMonitor`, `NetworkPolicy` and `PrometheusRule`. Apply it separately after matching the namespace, release and Prometheus selectors to your cluster.

## Host Agent

For manual startup, choose [Linux](agent.json), [Android with Termux](agent.termux.json) or [Windows](agent.windows.json).
For macOS, follow the [Agent installation instructions](../../docs/operations.md#install-an-agent).
Set `device_id` to the device registered in the Console, replace `CHANGE_ME` and adapt the workspace, allowed roots and `hub_ws_url` to your host.
Supply the **device token** through `REMOTE_MCP_AGENT_TOKEN`.
The MCP client uses its own PAT or OAuth grant.

The example `allowed_release_origins` entry is a placeholder.
For managed updates, replace it with the trusted HTTPS origin of the download server, without a path.
An empty list allows any valid HTTPS origin.
Check the Agent's `release_verify_keys` and the Hub's `agent_release_verify_keys` before enabling updates.
For reviewed jobs in a disposable environment, see the [Linux Agent guide](../agent-linux/README.md).
