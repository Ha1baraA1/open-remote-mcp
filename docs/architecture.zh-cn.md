# 架构与协议

[English](architecture.md) · 简体中文

[首页](../README.zh-cn.md) · [快速上手](quickstart.zh-cn.md) · [部署与运维](operations.zh-cn.md)

[端口](#2-监听端口与生命周期) · [认证](#3-身份验证与-console-api) · [存储](#4-存储锁与加密) · [审批与作业](#5-路由审批与作业) · [Agent 更新](#6-隧道与-agent-更新) · [主机权限](#7-主机安全边界) · [审计](#8-审计追踪与指标) · [源码目录](#9-仓库结构)

## 1. 部署与请求流程

MCP 客户端把工具调用发到 Hub 的 `/mcp`。Hub 校验身份、参数和授权范围。
Hub 负责列出设备、查询和取消作业。目标设备上的 Agent 负责读写文件、运行命令等操作。

![设备操作按策略审批，同步调用直接进入派发检查，后台作业先排队。Hub 复核授权和操作内容后发给 Agent。](images/tool-dispatch.zh-cn.svg)

**Host Agent**（`cmd/agent`）在 Linux、macOS 13+、Windows 或 Android（Termux）上以普通用户身份运行。
Agent 主动连接 Hub，在本机应用托管配置，并以当前账号的权限执行工具。
Hub 通过这条 WebSocket 连接派发任务，设备离线后仍保留授权。

**Hub**（`cmd/hub`）运行在 Linux 上，用 PostgreSQL 18 保存账号、授权、设备配置版本、审批和作业状态。
每个数据库模式（schema）只能运行一个 Hub。Hub 通过 PostgreSQL 咨询锁持有独占租约。
获取锁失败时无法启动，运行中丢失租约会取消当前任务并关闭服务。

[Helm Chart](../deploy/charts/ha1bara-remote-mcp/README.zh-cn.md) 以 `Recreate` 策略部署单个副本，修改 `hub.config` 会重启该副本。
PostgreSQL、Kubernetes Secret、网关和外部身份提供方需另行配置。

[Hub 启动流程](../internal/app/hub) · [租约检查](../internal/app/hub/lease_linux.go) · [Agent 启动流程](../internal/app/agent)

## 2. 监听端口与生命周期

`listen` 下的四个 HTTP 服务默认只监听回环地址。
对外提供服务时，在网关[终止 TLS](operations.zh-cn.md#通过-https-接入-hub)，Agent 和 Admin 端口仅限内网访问。
要在 `public_url` 和 `console_origin` 上使用回环 HTTP，需启用 `allow_insecure_loopback`。

| 监听服务 | 默认地址 | 路由 |
| --- | --- | --- |
| Public | `127.0.0.1:8080` | `/mcp`，以及按配置启用的 OAuth、OIDC 和服务发现端点 |
| Agent | `127.0.0.1:8081` | `/agent/connect` WebSocket，通过设备专属 Bearer 令牌和 `X-Device-Id` 验证身份 |
| Admin | `127.0.0.1:8082` | `/healthz`、`/readyz`、`/metrics`，以及需要令牌的 `/admin/{pause,resume,revoke-all}` |
| Console | `127.0.0.1:8083` | 内嵌 React 控制台、JSON 接口 `/api/*` 和按用户隔离的服务端推送事件（SSE）`/api/events` |

Public 路由限制请求体大小，并为上传请求体、同步执行和流式写入分别设置超时。
Admin 拒绝带有 `Origin` 或非空 `Sec-Fetch-Site` 请求头的写请求。
设备和客户端授权由 Console 管理。Admin 端口上的 `/admin/devices` 和 `/admin/clients` 返回 `404`。

Hub 关闭时先标记为未就绪，关闭 SSE，结束审批和作业等待，再停止监听并写完调用记录。
随后关闭 Agent 会话（`manager_closed`）、停止作业服务、刷新遥测数据并关闭数据库连接。
租约最后释放。清理超时则持有租约直至进程退出。

[监听服务](../internal/app/hub/listeners.go) · [超时控制](../internal/mcpserver/cancellation.go) · [Admin](../internal/app/hub/admin.go) · [生命周期](../internal/app/hub/lifecycle.go)

## 3. 身份验证与 Console API

### MCP 与 OAuth

`/mcp` 使用无状态 Streamable HTTP。
Hub 逐次验证请求中的 Bearer 令牌，认证失败时返回 Bearer 质询。
`pat_only` 接受由 Console 签发的个人访问令牌（`rmcp_pat_...`）。
Hub 在 `access_tokens` 中保存令牌的 SHA-256 哈希，授权 ID 以 `pat:` 开头。
`oauth_and_pat` 还接受使用 Ed25519 签名的 OAuth 访问令牌（JWT）。

OAuth 2.1 授权服务器支持服务发现、客户端 ID 元数据文档（CIMD）、动态客户端注册（RFC 7591）、PKCE S256、严格的重定向地址匹配、用户授权、刷新令牌与撤销。
机密客户端（`client_secret_basic`、`client_secret_post`）使用绑定客户端密钥的随机刷新令牌，按滑动窗口原地续期而不做单次轮换。
公共客户端（`none`）在每次刷新时轮换刷新令牌：轮换后的 180 秒内，只要新令牌仍是当前有效的刷新令牌，用上一枚令牌重试就会返回同一枚新令牌；超过 180 秒或新令牌已再次轮换后重用旧令牌会导致该授权被撤销。
`REMOTE_MCP_OAUTH_KEY` 用于派生签名密钥与公共客户端刷新令牌链密钥，轮换期间由 `REMOTE_MCP_OAUTH_KEY_PREVIOUS` 提供旧密钥。
上游 OIDC 身份提供方可用于 OAuth 登录、Console 登录或同时用于两者。

[MCP 服务](../internal/mcpserver) · [OAuth](../internal/oauth) · [OIDC](../internal/oidc)

### Console 登录与写入保护

`builtin` 支持密码和 OIDC 登录，签发带签名的 `HttpOnly` Cookie，并在 `console_sessions` 中保存会话哈希。
`proxy_header` 只信任与 Hub 直接连接的受信代理。代理必须覆盖客户端传入的身份请求头。

Console API 写请求会校验 `Origin` 和 Fetch Metadata。

| 级别 | 要求 |
| --- | --- |
| L3 | 已登录 |
| L2 | 在写事务内复核操作者身份和权限 |
| L1 | 另需近期重新验证凭据（`builtin`）或提交 `X-Console-Reauth-Confirm: 1`（`proxy_header`） |

放宽策略或扩大授权范围也可能触发二次确认。缺少确认时返回 `403 reauth_required`。
API 错误采用 RFC 9457 的 `application/problem+json` 格式。

编辑已有设备时，客户端通过 `If-Match: "<generation>"` 指定设备的注册代次。
Hub 在设备行锁内核对代次，不匹配时返回 `412 device_changed`，以免操作误及复用同一 ID 的新设备。
批量更新需携带每台所选设备的代次。
`POST /api/{device,token}-secrets/{key}/claim` 用于领取设备令牌或 PAT。每个领取凭证只能使用一次。

[路由](../internal/console/resource_routes.go) · [写入保护](../internal/console/guard.go) · [一次性领取凭证](../internal/console/secrets)

### 执行记录与实时数据

| 接口 | 返回内容 |
| --- | --- |
| `GET /api/jobs` | 当前用户的执行记录，`mode` 可选 `sync`、`async`、`all` |
| `GET /api/jobs/calls/{id}` | 同步调用详情和仍在保留期内的结果 |
| `GET /api/jobs/{id}` | 后台作业详情和仍在保留期内的结果 |
| `GET /api/admin/audit/jobs` | 管理员可查的跨账号执行元数据，列表和搜索均排除目标摘要 |

所有者可查看最多 16 KiB 的[目标摘要](../internal/targetsummary)。
`run_command` 可包含脱敏后的命令和工作目录，`session_send` 省略输入正文。

`GET /api/admin/dashboard` 返回设备和进程的实时状态，以及启动以来的计数或最近 `24h`、`7d` 的执行统计。
同步调用按发起时间分组，后台作业按完成时间分组。没有保留样本的时段留空。
设备筛选同时匹配所有者、设备 ID 和注册代次。

`GET /api/events` 按用户推送数据变更通知，客户端收到后重新获取相关资源。
事件队列溢出时，客户端收到 `resync` 并重新同步。
后台读取携带 `X-Console-Passive: 1`，避免延长会话的空闲期限。

[执行记录](../internal/console/jobs.go) · [仪表盘](../internal/console/dashboard.go) · [事件](../internal/console/events.go) · [事件分发](../internal/console/eventstream/broker.go)

## 4. 存储、锁与加密

Hub 启动时先核对已记录迁移的版本号和名称，再在迁移锁保护下执行未完成的迁移。
写事务使用 `READ COMMITTED` 隔离级别，按需依次获取授权锁、业务锁和行锁。
派发和结果提交持有共享授权锁，暂停服务和撤销授权则持有独占授权锁。

配置 `REMOTE_MCP_SECRET_ENCRYPTION_KEY` 后，`secretbox.Keyring` 使用 HKDF 按用途派生密钥，并将记录标识和字段名作为关联数据。
字段以 AES-GCM 加密，封装格式为 `enc:v1:<kid>:<payload>`。
若现有密钥无法解密某条加密记录，Hub 启动失败。
下表列出受保护的字段。

| 表 | 字段 |
| --- | --- |
| `device_config_versions` | `content`、`content_hash`、`env_origins_json`、`change_summary_json` |
| `device_config_state` | `reported_hash`、`desired_base_hash`、`reported_config`、`startup_config` |
| `oidc_providers` | `client_secret_enc` |
| `approval_upstream` | `api_key_enc` |

[初始结构](../internal/store/schema/initial.go) · [数据库迁移](../internal/store/schema/migrations.go) · [锁定义](../internal/store/locks.go) · [存储层](../internal/store) · [加密字段](../internal/store/device_config_encryption.go) · [密钥环](../internal/secretbox)

## 5. 路由、审批与作业

### 设备发现与路由

`tools/list` 发布静态工具目录，每个内置工具均带有 `readOnlyHint`、`destructiveHint`、`idempotentHint` 和 `openWorldHint` 标注。
`list_devices` 列出可见设备及其可用状态。
仅在响应包含 `default_device` 时省略 `device`。解析默认设备时，Hub 会统计当前账号和授权允许访问的全部已启用设备，包括隐藏和离线设备。
同步设备调用要求设备在线。设备离线时，异步作业仍可排队。

`get_device_context` 返回运行环境、Markdown 格式的设备说明和主机能力目录。
传入 `capabilities` 时，只返回所选能力的输入模式。
两个发现接口都支持通过 `include_global` 刷新账号级说明。`initialize` 和 `server/discover` 也会附加这些说明，缓存范围为私有。
能力输入模式和全局说明需分开请求。

`get_device_context` 的可选字段 `activity` 只反映当前设备连接上同一授权的近期请求，包含调用者自己。
Hub 将文件变更或执行请求成功放入设备发送队列后，分别更新 `last_file_dispatch_at` 或 `last_execution_dispatch_at`。
执行请求包括命令、自定义能力和可执行输入的终端操作。仅读取、提交作业等待派发、审批或轮询都不会刷新时间。
每条连接最多保留 128 份授权的记录，时间超过 2 分钟即失效。设备重连、Hub 重启或记录淘汰后提示可能消失。
这些时间无法证明操作已执行、另一个窗口在线或设备空闲。

[设备上下文](../internal/mcpserver/context.go) · [路由解析](../internal/device/resolver.go)

### 策略与审批

- **内置工具**　全局 `deny` 和 Agent 的 `deny_tools` 优先。其余情况先看设备规则，再看全局规则，默认 `allow`。
  Agent 的 `ask_tools` 会让原本放行的操作改为人工审批。
- **[自定义能力](capabilities.zh-cn.md)**　策略、作业和审计按 `cap.<name>` 区分 `run_capability` 调用。每项能力只用设备规则，默认 `ask`。

发现接口只标记实际生效模式为 `ask` 的操作。
策略直接拒绝时返回 `approval_source: "policy"`，不写审批记录。其余审批来源为 `auto`、`human` 或 `timeout`，不返回内部原因码。

**超时处理**　同步队列串行处理人工决定和到期事件。后台作业的加锁和审批记录更新在同一事务内完成。
遇到 `destructive_action`、`injection_suspected`、`ambiguous_effect` 或 `input_restricted`，`EffectiveOnTimeout` 强制超时拒绝。
待审批列表、历史记录和到期处理使用生效值，派发复核仍使用原始 `on_timeout`。

**派发前**　Hub 复核授权和已批准的操作，Agent 校验工作区、允许访问的根目录和平台的指纹。
`GET /api/approvals/history` 按 `(resolved_at, id)` 分页返回当前用户的审批记录。
关联执行详情时须匹配所有者、设备、工具、客户端，以及同步请求 ID 或异步作业 ID。

[策略计算](../internal/store/policy_defaults.go) · [路由与审批队列](../internal/toolpolicy) · [作业审批](../internal/store/job_approvals.go)

### 模型审核

`auto` 对每次操作最多请求一次模型，结论不明确时转人工。`session_send` 不支持模型审核。

- **审核内容**　模型能看到 `run_command` 命令中的管道、重定向和展开表达式，无法读取命令引用的本地脚本。
- **脱敏范围**　Hub 按内置键名、`redaction.extra_keys` 和 `redaction.extra_patterns` 遮盖审核副本中的凭据，包括 `run_command` 和 `session_start` 的敏感 `env` 值。派发指纹和 Agent 参数仍用原始输入。
  文件写入的审核副本只说明条件类型，省略版本值。同步审批和后台作业都保留原始写入条件。
- **跳过请求**　输入格式有误、规则说明含敏感信息，或处理前后任一份载荷超过 64 KiB 时，Hub 不会把请求发给模型。

`GET` 和 `PATCH /api/account/approval-upstreams` 读写当前账号的提供方和规则集，共用一个列表修订号。
每个提供方最多关联本账号的一个规则集。
全局策略也使用调用者启用的提供方。Hub 在发送请求和接收结果时复核修订号，切换后再切回原提供方或修改所用规则都会改变修订号。

`POST /api/account/approval-upstreams/test` 需重新验证身份并提供同一修订号。
测试用服务端样例、提供方草稿和已存或草拟的规则，共用正式审核的输入过滤、固定提示词、输出约束、超时和错误脱敏逻辑。
测试不入审批队列、不写审批历史，也不派发到设备。

HTTPS 请求使用官方 SDK。显式选用私有 HTTP 时，传输限制与输出检查相同，但数据以明文传输。
向非回环地址发送带身份验证的 OpenAI 私有 HTTP 请求时，适配器使用 SDK 的请求类型并直接发送 HTTP POST。

[审核输入与提示词](../internal/toolpolicy/approval_gate.go) · [模型适配器](../internal/autoreview)

### 持久化作业与进度

HTTP 断开会取消同步调用，已持久化的作业仍可继续。
`timeout_seconds` 限制执行时间，`wait_seconds` 只限制本次请求的等待时间。
`submit_job`、`get_job`、`list_jobs` 和 `cancel_job` 均受当前授权范围限制。

下图以[快速上手中的 `pwd` 作业](quickstart.zh-cn.md#审批一条命令可选)为例，审批策略为「人工审批」和「到期不执行」。

![等待审批的作业被拒绝后进入 denied，超时进入 approval_timeout。批准后从 queued 进入 running，执行结果为 succeeded 或 failed。](images/job-approval.zh-cn.svg)

- **待审批**　`pending_approval` 时，有 `approval_expires_at` 表示等待人工审批，否则表示模型仍在审核。
- **其他非终态**　`queued`、`running`、`orphaned`。查询到这些状态时，作业还没有最终结果。
- **终态**　`succeeded`、`failed`、`cancelled`、`denied`、`approval_timeout`。取消可能先于清理完成，已执行的操作不会回滚。

| 操作 | 约定 |
| --- | --- |
| 重试提交 | 记录保留期内复用 `idempotency_key`。`job_submission_keys` 按所有者和授权保存摘要 |
| 分页查询 | `list_jobs` 按 `(created_at, job_id)` 分页 |
| 回放事件 | `get_job` 设 `include_result=false`，省略 `since_seq` |
| 增量读取 | 把上次的 `last_seq` 作为 `since_seq`，传入 `stream_generation`，将 `wait_seconds` 设为正数。检查 `events_truncated` 判断是否缺失事件 |

`submit_job` 返回完整、未截断的 `run_command` 或 `run_capability` 结果时，输出只在 `job.result` 中出现一次，`events=[]`，退出码非零也一样。
作业运行中或结果不完整时仍可能返回进度事件。

每个持久化的 `job_id` 最多执行一次。Hub 提交结果时复核授权，确认终态后才通知 Agent 已收到结果。
写入结果不确定时，`confirmTerminal` 会比对数据库中的作业身份、状态、错误码、修订号和完成时间。
作业结束后，Hub 清除参数，保留目标摘要等元数据。

[作业服务](../internal/jobs) · [MCP 作业工具](../internal/mcpserver/jobs.go)

### 输出脱敏

Hub 对 MCP 文本输出应用已启用的全局和设备级规则，原文件、图像字节和已存储的作业结果保持不变。
对于扩展名可识别的源文件，`read_file.content`、`edit_file.diff` 以及 `search_content` 的匹配行和上下文会跳过内置键名检查。
Hub 同时扫描单行和整个搜索窗口，并按原路径与行号统一处理重叠片段中的脱敏位置。
命令输出、进度事件、路径缺失或无法识别的内容仍会检查键名。
内置凭据格式、自定义正则表达式以及已启用的电话和 IP 规则仍然适用。IP 规则排除文档专用地址段和三个标准 IPv6 前缀字面量。
诊断日志单独使用 `redaction.extra_keys` 和 `redaction.extra_patterns`。

[响应脱敏](../internal/mcpserver/redaction.go) · [规则](../internal/config/output_redaction.go)

## 6. 隧道与 Agent 更新

每个 WebSocket 文本帧携带一个有明确类型的 `Envelope`。
Hub 通过 `conn_id` 区分连接代次，并用心跳和空闲超时识别停滞的连接。
若身份验证被拒绝、设备授权被撤销、账号被停用或其他 Agent 实例接管设备，Agent 会取消尚未完成的作业。
重新连接时，Agent 会上报仍在执行的作业和等待确认的结果。
`config.set` 携带 `base_version` 和 `base_hash`，Agent 通过 `config.ack` 返回处理结果。
运行时设置（`runtime.set` 和 `runtime.ack`）及版本更新由独立处理器负责。

[消息封装](../internal/tunnel/proto/envelope.go) · [24 个参考帧](../internal/tunnel/proto/testdata/frames) · [控制平面](../internal/tunnel/hub)

| 标识 | 版本 | 核对位置 |
| --- | --- | --- |
| 数据库结构 | `3` | `initial`、`002_execution_target_summary`、`003_sync_call_result` |
| 发布索引和版本清单 | `1` | `index.json` 和 `<version>/release.json` 中的 `schema` |
| Hub–Agent 隧道 | `1` | `-build-info`、索引条目和版本清单中的 `tunnel_proto` |

### 发布制品与签名验证

推送匹配 `v*.*.*` 的标签后，Hub 和 Agent 分别发布。

- **Hub**　Linux 的 `amd64`、`arm64` 镜像和 Helm Chart 发布到 GHCR。
- **Agent**　为 Linux、macOS、Windows 构建 `amd64` 和 `arm64` 版本，Android 仅构建 `arm64`。
  仓库设置 `AGENT_RELEASE_VERIFY_KEYS` 后才会运行此任务，签名需要 `AGENT_RELEASE_SIGNING_KEYS`。
  GitHub Pages 托管发布目录，GitHub Release 提供二进制文件、Windows ZIP 包、清单和校验和。

`agent_release_base_url` 默认为 `https://ha1baraa1.github.io/open-remote-mcp/releases`，支持[自建 HTTPS 发布源](operations.zh-cn.md#在线安装与自建发布源)。
设为 `"none"` 会禁用版本发现和控制台安装脚本下载。生成脚本需要发布源和验签公钥。
刷新索引后，Hub 复核所选版本的发布源、版本号和清单 SHA-256。

二进制制品和安装包的声明分别用 Ed25519 签名（`ha1bara-remote-mcp-asset-v1`、`ha1bara-remote-mcp-installer-v1`）。
Hub 读取 `agent_release_verify_keys`，Agent 读取 `release_verify_keys`，未配置时各自使用构建时嵌入的公钥。
**如果既未配置公钥，也没有内置公钥，该端会跳过验签。**

**Agent 自更新**要求使用发布版本，安装目录可写，并通过 WSS 或回环地址连接 Hub。
Agent 检查 `allowed_release_origins`、目标平台、文件大小和 SHA-256 后暂存更新。
等任务结束且收到 `update.commit` 后，Agent 原子替换程序，在重新注册时确认更新。
Windows ZIP 的五个文件中，`cmd/agent-recovery` 负责恢复中断的替换，`SupervisorJob.cs` 负责清理子进程树。
隧道协议不匹配时，需手动或通过安装程序安装兼容版本。

[发布格式](../internal/agentrelease) · [Agent 更新](../internal/agentupdate) · [安装程序](../deploy/installer) · [发布工作流](../.github/workflows)

## 7. 主机安全边界

`workspace` 决定相对路径的起点和命令的默认工作目录。
**`files.allowed_roots` 只限制文件和搜索工具。** Shell 和自定义能力均使用 Agent 账号的系统权限。
需要隔离时，参考[一次性 Linux Agent 示例](../deploy/agent-linux/README.zh-cn.md)。

### 文件访问

`fspolicy` 按每次派发的策略快照检查根目录、禁用名称和路径、只读子目录，以及配置和状态文件的隔离范围。
两端比较 macOS 和 Windows 路径时都考虑大小写折叠。`ManagedConfig` 哈希与平台无关。

Linux、Android 和 macOS 通过 `hostfs` 固定目录与文件句柄。
macOS 使用 `O_EVTONLY | O_SYMLINK | O_NONBLOCK`、`F_GETPATH` 和 `RenameatxNp(RENAME_EXCL)`。
新文件以原子方式写入且不会覆盖已有路径。若显式指定 `mode`，Agent 会先在暂存文件上应用并校验权限。
替换现有文件时保留所有者、组、权限和扩展 ACL（Linux 和 Android 上的 `system.posix_acl_access`，macOS 上的 `com.apple.system.Security`）。
若替换时显式指定权限，原文件的权限必须与之相符，且不能有扩展 ACL。
Windows 拒绝 `mode`，由 `winsec` 处理 NT 句柄、重解析点检查和 ACL 校验。

**[文件条件写入](clients.zh-cn.md#多个窗口修改同一文件)**　默认每次 `read_file` 都在同一文件句柄上流式计算整文件版本，即使只返回一页。各页独立读取，`include_total_lines` 控制是否要求精确行数。
Agent 用进程随机密钥对授权 ID、规范路径、文件对象标识和全部原始字节计算 HMAC-SHA256。Agent 重启后旧版本失效，单纯重连不影响版本。
`allow_lossy=true` 时不发版本。响应空间不足时优先保留正文，完整保留或整体省略版本。脱敏规则改写版本时，Hub 移除该字段并设置 `revision_unavailable=true`。

Agent 在进程内的同一路径锁下核对版本并提交，成功后返回本次暂存文件对应的版本。并发修改不同文件可以各自成功。
版本仅核对当前基线，不能证明期间从未发生变化。它不授予访问权限，也不提供多文件事务。
`move_file` 继续禁止覆盖目标，不检查源版本。其他 Agent 进程、编辑器、命令和生成器不受这把锁约束。

### 命令与会话

`run_capability` 按设备预设的程序和参数模板直接执行，不做 Shell 展开。
程序需要从 `stdin` 读取数据时，将多行脚本放入 `command`。
命令退出时，`procgroup` 清理进程组，已脱离进程组的后代进程可能继续运行。
如果 Agent 对 `run_command` 返回 `command_timeout` 或 `timeout`，重试前先检查后台服务、进程、锁和输出文件。
已交给其他服务的任务可能在超时后继续执行。

| 平台 | 进程管理 | 终端 |
| --- | --- | --- |
| Linux、Android | `pidfd`、`Wait4` | `session_*` 使用独立的 `tmux` 会话 |
| macOS | `kqueue`、`EVFILT_PROC`、`KERN_PROC_PGRP` | `session_*` 使用独立的 `tmux` 会话 |
| Windows | Job Object | `run_command` 使用 PowerShell 7，禁用 `session_*` |

在 Windows 上，Agent 加载 PowerShell 配置文件前会设置 `$ProgressPreference = 'SilentlyContinue'`，默认抑制 `stderr` 中的进度记录。
中途报错后，若最后一步成功，仍可能返回 `exit_code=0`。请检查 `stderr`，对关键 cmdlet 使用 `-ErrorAction Stop`，运行原生程序后检查 `$LASTEXITCODE`。

单次调用传入的 `env` 只作用于目标 shell。
Windows 在加载配置文件后通过引导管道注入变量。
Unix 会话使用校验对端身份的套接字（Linux 和 Android 上的 `SO_PEERCRED`，macOS 上的 `LOCAL_PEERCRED` 和 `LOCAL_PEERPID`）。
Agent 保留自己的令牌变量，以及 `REMOTE_MCP_` 和 `AGENT_RELEASE_SIGNING_` 前缀。

[hostfs](../internal/hostfs) · [winsec](../internal/winsec) · [fspolicy](../internal/executor/fspolicy) · [procgroup](../internal/procgroup) · [terminal](../internal/terminal)

## 8. 审计、追踪与指标

Hub 在 MCP 接口处统一判定同步调用结果，判定时不持有策略锁或路由锁。
结构化审计日志（`event="audit"`、`audit_type`、`outcome`）包含关联 ID、参数结构和大小，省略原始路径、命令、文件内容和凭据。
执行记录单独存储，可能保留结果。
可通过 `telemetry.otlp_endpoint` 启用 Hub 链路追踪导出。只有 Hub 链接 OpenTelemetry 和 Protobuf。
Admin 端口通过 `/metrics` 提供 Prometheus 指标。

[MCP 审计](../internal/mcpserver/audit.go) · [遥测](../internal/telemetry) · [指标](../internal/app/hub/metrics_linux.go) · [告警示例](../deploy/examples/prometheus-monitoring.yaml)

## 9. 仓库结构

```text
cmd/
  hub/                   # Linux Hub 和管理命令行
  agent/                 # Agent 服务、诊断、状态和重置命令
  agent-recovery/        # Windows 更新中断恢复程序
  agent-release/         # Agent 制品构建、签名、发布和索引维护
  chart-release/         # 固定 Hub 镜像摘要并打包 Helm Chart
internal/
  app/{agent,hub}/       # 运行时组装、监听端口、租约和生命周期
  config/                # HubConfig、AgentConfig 和脱敏策略
  agentconfig/           # 本地私有状态、回执和运行锁
  agentrelease/          # 发布目录、制品格式与签名校验
  agentupdate/           # 更新暂存与校验、原子替换和 Windows 恢复
  console/               # Console HTTP 路由、认证、写入保护和 SSE（含 apitest、eventstream、secrets）
  store/                 # PostgreSQL 存储、锁和加密（含 schema、storetest）
  targetsummary/         # 执行目标摘要的脱敏与格式化
  oauth/                 # OAuth 2.1 授权服务、CIMD、DCR 和令牌
  oidc/                  # 上游 OIDC 身份提供方与登录流程
  mcpserver/             # Streamable HTTP MCP 服务、审计、脱敏和作业工具
  toolpolicy/            # 策略评估和同步审批决策
  jobs/                  # 持久化作业调度、派发和恢复
  tunnel/{agent,hub,proto,tunneltest}/
                         # 出站 WebSocket 会话、传输协议和消息处理器
  device/                # 设备、工具、策略和执行的共享类型与约定
  executor/              # 文件、图像和命令执行器
    fspolicy/            # 允许访问的根目录、路径限制与隔离
    search/              # 文件列表与内容搜索
  hostfs/ winsec/ procgroup/ terminal/
                         # 主机文件系统、ACL、进程树和 tmux 边界
  telemetry/             # Hub 追踪、日志和结果分类
web/                     # React Console 和内嵌静态资源服务
  tests/{node,browser}/  # 按功能分组的 Node 和浏览器测试
deploy/                  # Hub Dockerfile、Compose 和配置示例
  agent-linux/           # Linux Agent 容器隔离示例
  charts/                # Helm Chart 和渲染测试
  installer/             # 内嵌 Agent 安装程序和各平台资源
    {darwin,linux,windows}/
scripts/ci/              # Helm 安装和 macOS 验证脚本
integration/             # 使用 PostgreSQL 的 Hub 与 Agent 端到端测试
```
