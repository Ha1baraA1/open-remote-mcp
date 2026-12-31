# open-remote-mcp Helm Chart

[English](README.md) · 简体中文

此 Chart 创建一个 Hub Deployment、四个集群内部的 ClusterIP Service、保存 JSON 配置的 ConfigMap 和一份 NetworkPolicy。
还可以按需创建 Gateway API 的 HTTPRoute，以及对接 Authelia 的 Envoy Gateway SecurityPolicy。
安装前需准备 PostgreSQL 18 数据库、Kubernetes Secret，以及所选的网关和认证服务。

为配合 Hub 的数据库租约和停机流程，Deployment 使用单副本和 `Recreate` 更新策略，默认终止宽限期为 65 秒。
升级会重启 Hub，流式连接和 Agent 隧道需要重连。
不同部署实例应各用独立的数据库或数据库 schema。

## 安装

使用 Helm 3 或 4，以及 Kubernetes 1.30 或更新版本。
集群需要支持并执行 NetworkPolicy。
启用 HTTPRoute 前，请先安装 Gateway API 和相应的控制器。
使用 Authelia 策略时，还需安装 Envoy Gateway 的 SecurityPolicy CRD。
在已有的 Gateway 上配置 HTTPS 监听器和证书。

### 准备 Secret

安装前先创建应用命名空间，并在该命名空间中准备好 Secret。
将 `existingSecret` 设为其名称。
Deployment 通过 `envFrom` 读取以下环境变量。

| 变量 | 用途 |
| --- | --- |
| `REMOTE_MCP_DATABASE_URL` | Hub 数据库的 PostgreSQL 连接 URL。 |
| `REMOTE_MCP_ADMIN_TOKEN` | Admin API 的 Bearer 令牌，长度为 32–4096 字节，只允许不含空格的可打印 ASCII 字符。 |
| `REMOTE_MCP_OAUTH_KEY` | `oauth_and_pat` 模式需要的 32 字节根密钥，使用标准 Base64 编码。 |
| `REMOTE_MCP_CONSOLE_SESSION_KEY` | 控制台内置登录需要的 32 字节会话密钥，使用标准 Base64 编码。 |
| `REMOTE_MCP_SECRET_ENCRYPTION_KEY` | 32 字节存储加密密钥，使用标准 Base64 编码。在数据库中保存或读取加密的审批服务 API 密钥、OIDC 客户端密钥等敏感值时需要此密钥。 |

如果 OIDC 提供方或静态注册的机密 OAuth 客户端引用了环境变量，请一并写入 Secret。
密钥轮换期间也要保留仍需使用的旧密钥。
`hub.config` 会写入 ConfigMap，请勿将敏感值放在其中。
更新外部 Secret 后，重启 Deployment 以刷新环境变量。
密钥轮换与保留规则详见[运维指南](../../../docs/operations.zh-cn.md#hub-密钥与轮换)。

每位用户都可以在控制台保存多个模型审批服务及其 API 密钥。
修改这些设置后立即生效，无需重启 Hub。
使用 HTTPS 时，Hub 通过受信任的 CA 校验证书。
如果用户为私有网关显式选择 HTTP，审批输入和 API 密钥将以明文传输。

### 从源码构建

使用源码中的 Chart 时需要明确指定 Hub 镜像。
`appVersion` 只描述版本信息。
即使尚未发布镜像或 OCI Chart，也可以直接从源码部署。
在仓库根目录执行以下命令，为本地集群构建镜像，并复制[内置登录示例](../../examples/hub.chart-values.yaml)。

```sh
docker build -f deploy/Dockerfile -t open-remote-mcp:local .
cp deploy/examples/hub.chart-values.yaml hub-values.yaml
```

使用集群提供的镜像导入命令，将镜像导入所有可能调度到的节点的容器运行时。
远程集群应使用各节点均可访问的镜像仓库，指定不可变标签或摘要。
使用代理认证时，改为复制 [Authelia 示例](../../examples/hub.chart-proxy-values.yaml)。
替换示例中的域名、Gateway 名称、网络选择器和 CIDR。
Chart 默认关闭所有路由。
两份示例都启用了指向已有 Gateway 的 Public 和 Console 路由。

使用本地镜像时，将以下内容合并到 `hub-values.yaml`，保留示例中 `hub.config` 的其他字段。

```yaml
image:
  repository: open-remote-mcp
  tag: local
  pullPolicy: Never
hub:
  config:
    agent_release_base_url: "none"
```

`"none"` 会关闭 Agent 版本发现和控制台安装包下载。
省略 `agent_release_base_url` 或将其留空时，默认来源是 `https://ha1baraa1.github.io/open-remote-mcp/releases`。
请在签名发布目录和对应的受信任验签公钥就绪后再启用下载。
可通过 `hub.config.agent_release_verify_keys` 指定公钥，留空时使用构建 Hub 时内嵌的公钥。
上面的本地 Docker 构建命令没有内嵌公钥，如果也未配置公钥，Hub 会跳过签名验证。
从源码构建 Agent 的方法见[快速上手](../../../docs/quickstart.zh-cn.md)。

### 渲染并安装

```sh
helm lint deploy/charts/ha1bara-remote-mcp -f hub-values.yaml --strict
helm template remote-mcp deploy/charts/ha1bara-remote-mcp \
  --namespace ha1bara-remote-mcp -f hub-values.yaml > hub-rendered.yaml
```

检查 `hub-rendered.yaml`，确认 Secret 等依赖已就绪后再安装。

```sh
helm upgrade --install remote-mcp deploy/charts/ha1bara-remote-mcp \
  --namespace ha1bara-remote-mcp --create-namespace -f hub-values.yaml --wait
```

### 使用已发布的包

由 `v*.*.*` 标签触发的发布工作流将 Chart 推送到 `oci://ghcr.io/ha1baraa1/charts/ha1bara-remote-mcp`，并用摘要固定配套的 Hub 镜像。
版本发布后，可用 `helm pull oci://ghcr.io/ha1baraa1/charts/ha1bara-remote-mcp --version <version>` 下载。
Chart 版本号不含开头的 `v`。
安装时用下载的压缩包替换命令中的 Chart 目录，去掉本地的 `image` 配置，以沿用包内的镜像摘要和拉取策略。
Flux 可以通过 `OCIRepository` 和 `HelmRelease.chartRef` 引用 Chart 的 OCI 摘要。

### 创建首个管理员

在首个账户创建完成前，只允许负责初始化的人员访问控制台。
数据库为空时，使用内置登录可通过 `existingSecret` 提供 `REMOTE_MCP_BOOTSTRAP_ADMIN_USERNAME` 和 `REMOTE_MCP_BOOTSTRAP_ADMIN_PASSWORD`，使用 `proxy_header` 则提供 `REMOTE_MCP_BOOTSTRAP_PROXY_USERNAME`。
数据库已有用户时，Hub 会跳过这一步。
初始化完成后，从 Secret 中移除一次性凭据并重启 Deployment。

如需手动初始化，内置登录模式在数据库为空时提供 `/auth/setup` 页面。
以下 `kubectl exec` 命令适用于代理认证模式，执行前将 `PROXY_USER` 替换为网关实际转发的用户身份。

```sh
kubectl -n ha1bara-remote-mcp exec -i deployment/remote-mcp-hub -- \
  /hub -config /etc/remote-mcp/hub.json -mode hub \
  -bootstrap-admin -proxy-username PROXY_USER </dev/null
```

在内置登录模式下使用命令行创建首个管理员时，将最后一行替换为 `-bootstrap-admin -username USERNAME`，通过安全的标准输入通道传入新密码。
重置现有活跃管理员的内置登录密码时，执行 `/hub -recover-admin -user-id USER_ID -config /etc/remote-mcp/hub.json -mode hub`，同样通过标准输入传入新密码。
如果账户尚无本地用户名，请加上 `-username USERNAME`。

## 配置项

| 配置项 | 用途 |
| --- | --- |
| `image` | 使用下面的对象字段，或为 Flux 镜像更新器提供包含标签或摘要的完整镜像引用。 |
| `image.repository`、`image.tag`、`image.digest` | Hub 镜像。摘要优先于标签。 |
| `imagePullSecrets` | 引用应用命名空间中已有的镜像仓库 Secret。 |
| `existingSecret` | 包含 Hub 环境变量的已有 Secret。 |
| `hub.config` | Hub 配置，字段名与 `HubConfig` 的 JSON 字段一致。 |
| `routes.public`、`routes.console`、`routes.agent` | 启用 HTTPRoute，通过 `parentRefs` 指定已有 Gateway，也可配置标签和注解。 |
| `consoleAuth.externalProxy` | 在 `proxy_header` 模式下，声明由外部 Ingress 或反向代理负责认证，适用于非 Envoy Gateway 方案。 |
| `consoleAuth.authelia` | 创建针对 Console 路由的 Envoy Gateway 外部认证 SecurityPolicy。 |
| `consoleAuth.existingSecurityPolicy` | 声明已有外部管理的 Envoy SecurityPolicy 绑定到 Console 路由。 |
| `networkPolicy.allowClusterDNS` | 启用出站隔离，并在规则开头允许通过 UDP/TCP 53 访问 `kube-dns`。即使省略 `egress` 也会生效。 |
| `networkPolicy.ingress` | 各监听端口允许的入站来源。 |
| `networkPolicy.egress` | 出站规则列表。省略此项且保持 `allowClusterDNS` 为 false 时，Chart 不限制出站流量。 |
| `resources`、`goMemoryLimit` | 容器资源和 `GOMEMLIMIT`。 |
| `podLabels`、`podAnnotations`、`nodeSelector`、`tolerations`、`affinity` | Pod 元数据及调度设置。Chart 的标识标签优先于 `podLabels`。 |
| `fullnameOverride` | 覆盖由 release 名称生成的资源名前缀，最长 47 个字符。 |

使用 Flux 镜像更新器时，可以将 `image` 整体替换为 `registry.example.com/apps/hub:1.2.3` 或 `repository:tag@sha256:...` 这样的完整引用。
字符串形式必须显式指定标签或 SHA-256 摘要，拉取策略固定为 `imagePullPolicy: IfNotPresent`。
需要自定义 `image.pullPolicy` 时，使用默认的对象形式。

Chart 将 `hub.config` 直接序列化为 `hub.json`，应用配置由 Hub 校验。
Helm 会将配置映射与默认值合并。
选择 `hub.config.mcp_auth_mode: pat_only` 时，还需设置 `hub.config.oauth: null` 以移除默认的 OAuth 配置块。
为与 Service 和探针匹配，四个监听地址固定为 `0.0.0.0:8080` 到 `0.0.0.0:8083`。
修改 `hub.config` 会改变 Pod 的配置校验和，在升级时触发重启。

使用 release 名称 `remote-mcp` 时，资源名前缀为 `remote-mcp-`，Pod 保留 `app: remote-mcp-hub` 标签，方便现有监控选择器匹配。
外部策略和监控资源应与 release 名称或 `fullnameOverride` 保持一致。
控制台是 Hub 进程内的管理入口，因此 Chart 创建的资源统一使用 `app.kubernetes.io/component: hub`。
各入口通过路由名称区分，认证策略通过 `targetRefs` 绑定到 Console 路由。
如需匹配 OTLP 采集器的入站选择器等集群配置，可通过 `podLabels` 添加字符串标签。
Chart 会保留自身的标识标签，自定义 Pod 标签不会覆盖 Deployment 或 Service 的选择器。

## 网络

Public、Agent、Admin 和 Console 各有一个独立的 ClusterIP Service。
Public 和 Console 路由的主机名分别来自 `hub.config.public_url` 和 `hub.config.console_origin`。
为支持流式传输，路由关闭了请求和后端超时。
网关也应保持流式连接，关闭缓冲和压缩。
如需 Agent 的 HTTPRoute，请启用 `routes.agent.enabled: true`，将 `hub.config.agent_ws_url` 设为 `wss://<dns-host>/agent/connect` 形式的地址，并在 `networkPolicy.ingress.agent` 中指定允许的来源。
该路由只匹配 `/agent/connect`。
Admin 入口应保持私有，监控通过内部网络访问。

NetworkPolicy 默认开启。
Public 入口默认要求来源命名空间和 Pod 都带有 `remote-mcp-access: public-gateway` 标签。
Console 入口则要求两者都带有 `remote-mcp-console-access: envoy` 标签。
仅为指定的 Gateway 命名空间和数据平面 Pod 添加对应标签，或按实际标签替换选择器。
Agent 和 Admin 的来源列表默认为空。
请按需配置 Agent 来源和获准访问的运维或监控客户端。
结合集群的 CNI 验证探针能否访问 Admin 入口，必要时放行节点的 CIDR。

默认情况下，Chart 只生成入站策略。
Hub 可以连接网络允许的审批网关和其他目标，出站流量仍受集群中的其他 Kubernetes 策略、服务网格规则和防火墙约束。

如需限制出站流量，请在 `networkPolicy.egress` 中提供完整的 Kubernetes `NetworkPolicyEgressRule` 列表。
放行 DNS 和 PostgreSQL，并按需放行审批网关、OIDC 提供方、CIMD 元数据主机、Agent 发布源和 OTLP 采集器。
覆盖列表时，Helm 会替换整个列表。
在 `allowClusterDNS: false` 时显式设置 `egress: []` 会启用出站隔离，这份策略不会放行任何出站流量。
单独设置 `allowClusterDNS: true` 时，这份策略只允许 DNS 流量，需另行添加 PostgreSQL 规则。
Kubernetes 会合并所有匹配的 NetworkPolicy 所允许的流量，因此其他策略仍可能放行连接。

可选的 [Prometheus 资源](../../examples/prometheus-monitoring.yaml) 需要单独应用，示例使用命名空间 `ha1bara-remote-mcp` 和 release 名称 `remote-mcp`。

## 代理认证与 Authelia

设置 `hub.config.console_auth.mode: proxy_header`，将 Hub 实际观察到的直连代理源地址填入 `trusted_proxy_cidrs`，并保持 NetworkPolicy 开启。
Console 的每条入站来源规则都要同时选择命名空间和 Pod。
只放行负责认证的代理数据平面。
代理应移除客户端提供的身份请求头，只转发经过验证的身份。
使用 Authelia 时，先移除 `Remote-User` 再调用外部认证服务，并且只转发 Authelia 返回的值。
请保留 `X-Console-Reauth-Confirm`、`Sec-Fetch-Site` 和 `Origin`，以便 Hub 执行身份复核和来源检查。

为使用代理认证的 Console 路由选择以下一种策略。

- 若由外部 Ingress 控制器、Traefik ForwardAuth 或反向代理完成认证并在转发到 Console Service 前注入身份请求头，请设置 `consoleAuth.externalProxy: true`。
- 若要创建认证失败时拒绝访问的 Envoy Gateway `SecurityPolicy`，请设置 `consoleAuth.authelia.enabled: true`，并配置对应的 Service 和已验证的外部认证路径。
  该策略通过 `targetRefs` 绑定到 Console 路由，代理身份请求头必须为 `Remote-User`。
- 如需复用应用命名空间中已有的策略，将 `consoleAuth.existingSecurityPolicy` 设为该策略的名称，保持 `consoleAuth.authelia.enabled: false`，并用该策略的 `targetRefs` 绑定生成的 Console HTTPRoute。
  此配置仅声明使用外部策略，Chart 不会更新策略或验证集群中的实际绑定关系。

当 release 名称为 `remote-mcp` 时，在外部 SecurityPolicy 中使用以下绑定。

```yaml
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: remote-mcp-console
```

保留现有 `extAuth` 在认证失败时拒绝访问的配置。
如果更改 release 名称或 `fullnameOverride`，应按渲染结果填写路由的命名空间和名称。
`targetSelectors` 和 `targetRefs` 互斥，切换到 `targetRefs` 时请移除 `targetSelectors`。
`component` 标签标识整个 Hub，用它选择认证目标会同时匹配其他路由。
开放 Console 路由前，请确认网关已接受策略，且认证确实生效。

如果外部认证 Service 位于其他命名空间，请在该 Service 所在的命名空间创建 `ReferenceGrant`，允许来自 Hub 命名空间的 `SecurityPolicy` 引用它。
Chart 只管理自身命名空间中的资源。
共享授权和 Gateway 配置由基础设施维护者管理。

## 迁移已有部署

使用 release 名称 `remote-mcp` 和命名空间 `ha1bara-remote-mcp` 渲染，可以沿用原有的 Deployment、Service、路由和策略名称以及 Pod 选择器。
将当前使用的镜像版本、已有 Secret、Hub 配置、Gateway 引用和网络规则完整迁入 values 文件。
先将渲染结果与运行中的资源对比，再在维护窗口内转移资源所有权或替换资源。
对于 Kustomize 创建的资源，需要先显式转移所有权或替换，Helm 才能接管。

Chart 使用固定的 ConfigMap 名称，通过 Pod 上的配置校验和触发更新。
确认部署正常后，按现有部署流程清理带哈希后缀的旧 ConfigMap。
如需回滚到较早版本的 Chart 或镜像，请先检查应用与数据库的兼容性。

## 验证和打包

从仓库根目录运行以下命令，完成 Chart 静态检查、渲染、配置及安全回归测试。

```sh
REMOTE_MCP_REQUIRE_HELM=1 go test -mod=readonly -count=1 ./deploy/charts ./cmd/chart-release
helm package deploy/charts/ha1bara-remote-mcp --destination /tmp/remote-mcp-chart
```

CI 会运行这些检查并试打包 Chart。
Hub 发布工作流在推送配套镜像后生成带版本号的 Chart 包。
