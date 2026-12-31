# 配置示例

[English](README.md) · 简体中文

本机试用请按[快速上手](../../docs/quickstart.zh-cn.md)从源码构建 Hub，用 [Docker Compose](../compose/) 启动 Hub 和 PostgreSQL。
下面的示例适合单独运行 Hub 或 Agent，以及在 Kubernetes 上部署 Hub。
按需复制配置文件，凭据保存在仓库外。

## 单独运行 Hub

| 文件 | 适用场景 |
| --- | --- |
| [`hub.local.json`](hub.local.json) | 仅监听回环地址，控制台使用内置登录，MCP 只接受个人访问令牌（PAT）。 |
| [`hub.local-console.json`](hub.local-console.json) | 仅监听回环地址，控制台使用内置登录，MCP 同时接受 OAuth 和 PAT，允许 OAuth 重定向到回环地址。 |
| [`hub.oidc-console.json`](hub.oidc-console.json) | 在 HTTPS/WSS 反向代理后监听回环地址。请替换示例中的来源地址和重定向主机名。控制台仍使用 `builtin`，启动后在**实例管理 → OIDC 提供方**中添加提供方。 |

数据库连接、Hub 凭据和密钥轮换详见[运维指南](../../docs/operations.zh-cn.md#hub-密钥与轮换)。
省略 `agent_release_base_url` 或将其留空时，Hub 默认使用 `https://ha1baraa1.github.io/open-remote-mcp/releases`。
在签名发布目录和受信任的验签公钥就绪前，设置 `"agent_release_base_url": "none"` 可关闭版本发现和控制台安装包下载。
此时可按快速上手从源码构建 Agent。

## Kubernetes

按 [Helm Chart 部署指南](../charts/ha1bara-remote-mcp/README.zh-cn.md)选择镜像、准备 Secret 并核对渲染出的路由。

- [`hub.chart-values.yaml`](hub.chart-values.yaml) 使用控制台内置登录和 Gateway API 路由。
- [`hub.chart-proxy-values.yaml`](hub.chart-proxy-values.yaml) 使用 `proxy_header` 模式，信任认证网关注入的身份请求头。
- [`prometheus-monitoring.yaml`](prometheus-monitoring.yaml) 提供可选的 `PodMonitor`、`NetworkPolicy` 和 `PrometheusRule`。根据集群调整命名空间、Helm release 名称和 Prometheus 选择器后单独应用。

## 在主机上运行 Agent

手动启动时，按平台选择 [Linux](agent.json)、[Android（Termux）](agent.termux.json) 或 [Windows](agent.windows.json) 配置。
macOS 请参阅 [Agent 安装说明](../../docs/operations.zh-cn.md#安装-agent)。
把 `device_id` 改为控制台中注册的设备 ID，替换 `CHANGE_ME`，并按主机环境调整工作区、允许访问的根目录和 `hub_ws_url`。
通过 `REMOTE_MCP_AGENT_TOKEN` 提供**设备令牌**。
MCP 客户端使用单独的 PAT 或 OAuth 授权。

示例中的 `allowed_release_origins` 是占位值。
使用托管更新时，请填入受信任的下载服务器 HTTPS 来源地址，不含路径。
空列表允许任意有效的 HTTPS 来源。
启用更新前，请核对 Agent 的 `release_verify_keys` 和 Hub 的 `agent_release_verify_keys`。
如需在用完即销毁的环境里执行经过审批的作业，请参阅 [Linux Agent 部署指南](../agent-linux/README.zh-cn.md)。
