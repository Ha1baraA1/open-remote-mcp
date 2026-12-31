# 部署与运维

[English](operations.md) · 简体中文

[首页](../README.zh-cn.md) · [快速上手](quickstart.zh-cn.md) · [配置示例](../deploy/examples/README.zh-cn.md) · [架构与协议](architecture.zh-cn.md)

[部署](#部署-hub) · [HTTPS](#通过-https-接入-hub) · [登录与授权](#控制台登录与-mcp-授权) · [安装](#安装-agent) · [更新](#在线安装与自建发布源) · [权限](#限制客户端权限) · [密钥](#hub-密钥与轮换) · [备份与排错](#备份恢复与排错)

## 部署 Hub

Hub 运行在 Linux 上。数据库租约确保每个 PostgreSQL 18 schema 同时只有一个活跃的 Hub。

- **Docker Compose**　按[快速上手](quickstart.zh-cn.md#启动-hub)启动 Hub 和 PostgreSQL。[默认配置](../deploy/compose/docker-compose.yml)只在宿主机的回环地址上开放四个端口。
- **Kubernetes**　准备 PostgreSQL、Secret 和集群能拉取的 Hub 镜像，按 [Helm 部署指南](../deploy/charts/ha1bara-remote-mcp/README.zh-cn.md)安装。

在 `deploy/compose` 下执行 Compose 命令，沿用启动时的项目名和镜像。
如果按快速上手部署，先执行 `export COMPOSE_PROJECT_NAME=mcp-demo HUB_IMAGE=open-remote-mcp:local`。
更改前用 `docker compose ps` 核对目标服务。

## 通过 HTTPS 接入 Hub

箭头从发起连接的一端指向接收端。图中标注 Hub 的默认监听端口，代理对外端口可另行配置。

![客户端、浏览器、健康检查和 Agent 分别连接 Hub 的 8080、8083、8082 和 8081 端口，Hub 连接 PostgreSQL](images/hub-connections.zh-cn.svg)

对外开放控制台前，先在受限网络中创建首个管理员。
宿主机上的代理可直连以下端口，独立容器中的代理通过私有网络访问 Hub 服务地址。

| 监听端口 | 路由 | 代理配置 |
| --- | --- | --- |
| 公共接口 · 8080 | `/mcp`，启用 OAuth 后还有 `/.well-known/*`、`/oauth/*` 和 `/oidc/*` | 允许 64 MiB 请求体，关闭 SSE 缓冲，同步调用的读写超时建议至少 180 秒。 |
| Agent · 8081 | `/agent/connect` | 支持 WebSocket 升级，转发 `Authorization` 和 `X-Device-Id` 请求头。跨网络使用 WSS。 |
| 管理接口 · 8082 | `/healthz`、`/readyz`、`/metrics` 和 `/admin/*` | 仅限内部访问。探针和指标接口不检查 Bearer 令牌。 |
| 控制台 · 8083 | 网页、`/auth/*`、`/api/*` 和 SSE 接口 `/api/events` | 保留浏览器发来的 Host 和 Origin，关闭 SSE 缓冲。 |

在 [`hub.json`](../deploy/compose/hub.json) 中更新以下字段，保留现有监听地址。
`public_url` 和 `console_origin` 只填协议、主机和可选端口，末尾不加斜杠。

```json
{
  "allow_insecure_loopback": false,
  "public_url": "https://mcp.example.com",
  "console_origin": "https://console.example.com",
  "agent_ws_url": "wss://agent.example.com/agent/connect"
}
```

此示例用宿主机上的 Caddy 终止 TLS，自动处理 WebSocket 升级，实时转发 `text/event-stream` 响应。

```caddyfile
mcp.example.com {
    request_body {
        max_size 67108864
    }
    reverse_proxy 127.0.0.1:8080
}

agent.example.com {
    reverse_proxy 127.0.0.1:8081
}

console.example.com {
    reverse_proxy 127.0.0.1:8083
}
```

修改 `hub.json` 后重启 Hub。

- **MCP 客户端**连接 `https://mcp.example.com/mcp`。
- **Agent** 主动连接 Hub，设备无需开放入站端口。
  新下载的 `agent.json` 中，`hub_ws_url` 取自 Hub 的 `agent_ws_url`。已有设备需手动修改地址并重启 Agent。

远程设备上的 `127.0.0.1` 指向设备自身。
明文 `ws://` 只支持 `localhost`、回环 IP 或直接填写的私有 IP。监听链路即可读到设备令牌。

## 控制台登录与 MCP 授权

### 控制台登录

- **内置登录（默认）**　空库首次启动时，在控制台创建管理员，或预设 `REMOTE_MCP_BOOTSTRAP_ADMIN_USERNAME` 和 `REMOTE_MCP_BOOTSTRAP_ADMIN_PASSWORD`。
  初始化后移除这两个变量。修改它们不会重置已有账号。
- **OIDC**　在「实例管理 → OIDC 提供方」为控制台、MCP OAuth 或两者启用登录。
  向身份提供方登记界面显示的完整回调地址。控制台域名下的回调路径为 `/auth/oidc/{provider_id}/callback`，MCP 公共域名下为 `/oidc/{provider_id}/callback`。
- **代理身份头**　将 `console_auth.mode` 设为 `proxy_header`，移除 `console_auth.builtin`，在顶层 `trusted_proxy_cidrs` 填入 Hub 看到的直连代理地址段。
  网关须清除外部身份头，认证后写入 `Remote-User` 或 `console_auth.proxy_header.header` 指定的头，并阻止绕过网关直连控制台。
  上面的 Caddyfile 只做 TLS 和转发。首次启动可传入 `REMOTE_MCP_BOOTSTRAP_PROXY_USERNAME`，Compose 需显式添加到 `services.hub.environment`。

### MCP 客户端

`mcp_auth_mode` 默认值为 `oauth_and_pat`，接受个人访问令牌（PAT）和 OAuth 2.1。
OAuth 支持客户端 ID 元数据文档（CIMD）、动态注册（RFC 7591）和静态配置。
仅用 PAT 时，改为 `pat_only` 并删除整个 `oauth` 对象。

| 客户端请求 | Hub 配置 |
| --- | --- |
| 带 `Origin` 请求头 | 将完整来源加入 `allowed_origins` |
| OAuth 使用 HTTPS 回调 | 将回调**主机名**加入 `oauth.allowed_redirect_hosts` |
| OAuth 使用本机 HTTP 回调 | 开启 `oauth.allow_loopback_redirects` |

OAuth 和 PAT 都可授权全部或指定设备。
在「访问令牌」里为 PAT 选定设备和工具。**默认允许全部工具，工具列表留空也不受限。**
从 `list_devices` 隐藏设备后仍可按 ID 访问。
仅当账号和授权范围内恰好有一台已启用设备时，才能省略 `device`。隐藏和离线设备也计入总数。

各客户端的配置和令牌刷新问题见[客户端接入指南](clients.zh-cn.md)。

## 安装 Agent

在控制台的「设备」页添加设备，分别保存 `agent.json` 和只显示一次的设备令牌。
配置文件只记录令牌的环境变量名 `REMOTE_MCP_AGENT_TOKEN`。PAT 仅供 MCP 客户端使用。

用独立的普通账号运行 Agent。工作目录须为绝对路径，放在安装目录和状态目录之外。
工作目录和 `hub_ws_url` 也可在安装时按提示填写。
控制台未提供脚本时，改用[离线安装](#离线安装)。

Linux 和 Termux 需要 `jq`、`sha256sum`、`realpath`、`flock` 和 `timeout`，在线安装另需 `curl` 和 `gzip`。
首次在线安装需用 OpenSSL 3 验签。

| [目标平台](../cmd/agent-release/build.go) | 在安装脚本和 `agent.json` 所在目录运行 | 服务与依赖 |
| --- | --- | --- |
| Linux · amd64、arm64 | `bash install.sh` | `systemd --user`。如需开机免登录启动，用 Agent 账号执行 `loginctl enable-linger "$(id -un)"`。 |
| macOS 13+ · Intel、Apple 芯片 | `zsh install.sh` | `launchd` 用户级 LaunchAgent 需要 `gui/$UID` 图形登录会话。 |
| Android · arm64、Termux | `bash install.sh --service termux-services` | 先安装 `termux-services` 并重新打开 Termux。默认不托管服务。 |
| Windows · amd64、arm64 | `pwsh -File .\Install-AgentTask.ps1` | PowerShell 7，当前用户的计划任务，凭据由 DPAPI CurrentUser 保护。 |

在目标设备上实测启动、注销和重连，交叉编译无法验证系统服务。
Unix 上的 `session_*` 需要 `tmux`，Windows 上的 `run_command` 通过 PowerShell 7 执行。
文件和搜索工具内置，可选装可信的 `rg` 加速搜索。

### 离线安装

可直接使用可信的本地安装包，或在 Linux、macOS、Termux 上用 Go 1.26 和已下载的依赖从仓库根目录构建。

```sh
go build -o ./agent ./cmd/agent
```

Unix 脚本会运行 `--binary` 指定的程序检查构建信息，请先核实来源。
按平台运行安装命令，输入设备 ID、WebSocket 地址、工作目录和设备令牌。

- **Linux 或 Termux**　`bash deploy/installer/linux/install.sh --binary ./agent`。安装 systemd 服务时，将[服务单元文件](../deploy/installer/linux/ha1bara-remote-mcp-agent.service)与脚本放在同一目录。
- **macOS**　`zsh deploy/installer/darwin/install.sh --binary ./agent`。
- **Windows**　使用发布工具为目标架构生成的五文件 ZIP 包，从独立可信的记录取得 ZIP 摘要并赋给 `$trustedSha256`。
  以下命令在仓库根目录运行，使用[自建发布源](#在线安装与自建发布源)生成的 amd64 包。

```powershell
pwsh -File .\deploy\installer\windows\Install-AgentTask.ps1 -PackagePath .\release\windows\amd64\agent.zip -ExpectedSha256 $trustedSha256 -InstallDir "$env:LOCALAPPDATA\ha1bara-remote-mcp"
```

Unix 安装时加 `--service none` 可跳过服务托管。
若沿用默认路径，在新的 Bash 或 Zsh 会话中前台启动 Agent。

```sh
(
    set -a
    . "$HOME/.config/ha1bara-remote-mcp/agent.env" || exit 1
    set +a
    exec "$HOME/.local/bin/agent" -config "$HOME/.config/ha1bara-remote-mcp/agent.json"
)
```

### 在线安装与自建发布源

Hub 的 `agent_release_base_url` 默认为 `https://ha1baraa1.github.io/open-remote-mcp/releases`。
确认有兼容版本，并从可信渠道取得验签公钥。
控制台有发布源和至少一把公钥才能生成安装脚本。普通源码构建不内嵌公钥。
设置 `"agent_release_base_url": "none"` 可禁用发布目录和脚本下载。

**自建发布源**　在私密终端执行 `go run ./cmd/agent-release keygen`，命令会输出公钥和私钥。
仅在构建环境中将 `signing_key` 和 `verify_key` 分别导出为 `AGENT_RELEASE_SIGNING_KEYS` 和 `AGENT_RELEASE_VERIFY_KEYS`。
在仓库根目录构建版本并发布到本地目录。

```sh
go run ./cmd/agent-release build --version v1.0.0 --out release
unset AGENT_RELEASE_SIGNING_KEYS
go run ./cmd/agent-release publish --version v1.0.0 --dir release \
  --store dir --store-dir ./public-releases
```

通过 HTTPS 提供 `public-releases/`，确保 `index.json` 和 `v1.0.0/release.json` 可直接下载，无重定向。

| 位置 | 配置 |
| --- | --- |
| Hub | `agent_release_base_url` 填目录地址。检查「实例管理 → 实例设置」有无覆盖地址 |
| 验签公钥 | `hub.json` 的 `agent_release_verify_keys` 和 `agent.json` 的 `release_verify_keys` 均填 `ed25519:<base64url>` 公钥数组。非空数组会替换内嵌公钥 |
| 仅覆盖本次安装 | `--release-base-url` 和 `--verify-key`，Windows 用 `-ReleaseBaseUrl` 和 `-VerifyKey` |
| Agent 更新来源 | 用 `"allowed_release_origins": ["https://releases.example.com"]` 限制下载来源。空列表允许任意合法 HTTPS 来源 |

**更新前检查 Hub 和 Agent 两端的公钥。**
任一端既未配置也未内嵌公钥时，该端会跳过验签。Agent 会记录警告。
仅凭 SHA-256 摘要无法确认发布者身份。

自更新依赖正式版本号、可写的安装目录、兼容的隧道协议和 WSS 或回环连接。
在控制台选择版本，等任务结束、设备重连后核对新版本。
`go build` 生成的 `dev` 版本需手动替换。协议不兼容时，在设备上重装兼容版本。

### 升级到文件条件写入

[文件工具参数](clients.zh-cn.md#多个窗口修改同一文件)已变更，隧道仍为 v1。连接正常无法证明两端都支持新条件。

1. 暂停新的 `edit_file` 和 `write_file` 请求，包括后台作业。切换前核实在途写入的结果。
2. 升级 Hub。恢复派发前，Hub 将 `pending_approval` 和 `queued` 中旧版无条件文件写作业标为 `failed`，错误码为 `dispatch_invalid`，同时关闭待审批记录。
   每次认领文件写作业后，Hub 还会在发往 Agent 前核对原始参数，拦截启动扫描后才提交入库的旧作业。
   无法确认清理完成时，Hub 启动失败。`running` 和 `orphaned` 作业继续按原有回执和重连流程对账。
3. 升级 Agent，刷新客户端的 `tools/list` 并更新脚本。核实两端版本和读取权限后再开放写入。
   只有写权限的调用方仍可新建文件，替换已有文件必须提供有效版本。

新 Agent 会拒绝无条件写入，严格解码参数的旧 Agent 会拒绝新条件。若无法确认旧版本会拒绝未知参数，升级前保持禁写。
两端一同回滚会重新引入静默覆盖风险。

## 限制客户端权限

**`run_command` 和 `session_*` 以 Agent 账号的系统权限运行，不受文件规则限制。**
不可信任务请使用[隔离的 Linux Agent](../deploy/agent-linux/README.zh-cn.md)和一次性工作副本。

| 配置 | 作用 |
| --- | --- |
| `workspace` | 相对路径的基准目录，也是命令的默认工作目录 |
| `files.allowed_roots` | 为空时，文件和搜索工具只能访问工作目录。设置后仅列表内的目录生效，凭据和 Agent 状态须放在这些目录之外 |
| `deny_names`、`deny_paths`、`readonly_paths` | 按名称或路径排除文件，或限制写入 |
| `local_restrictions` | 由主机在启动时指定 `root_boundaries`、`shells`、`deny_tools` 和 `ask_tools` |

设备所有者可在「设备 → 配置」发布或回滚 `workspace`、`files`、`search` 和 `terminal`。

### 工具策略

内置设备工具默认 `allow`。设备规则覆盖全局规则，但全局 `deny` 和本机 `deny_tools` 优先。
本机 `ask_tools` 会让原本允许的调用转为人工审批。

| 策略 | 效果 |
| --- | --- |
| `allow` | 通过授权范围和主机检查后执行。 |
| `ask` | 在「待审批」中等待人工决定。同步调用可设 1–90 秒，异步作业可设 1–86,400 秒。 |
| `auto` | 把脱敏后的参数副本发给调用者在「账户设置 → 审批上游」启用的模型服务。判断不明、服务报错或输入超过 64 KiB 时转人工。`session_send` 不支持此模式。 |
| `deny` | 拒绝调用。 |

审批上游支持 OpenAI Responses、OpenAI Chat Completions 和 Anthropic Messages。
脱敏可能遗漏敏感信息，请使用可信的 HTTPS 服务。
建议保留超时拒绝。开启超时放行后，无人回复也可能执行。标记为破坏性操作、疑似注入、影响不明或输入受限的请求超时仍会被拒绝。

在设备的 `capabilities` 中声明[自定义能力](capabilities.zh-cn.md)，默认需人工审批。
`run_capability` 校验参数后直接执行指定程序，无须 Shell。
PAT 只需一项能力时选 `cap.<name>`。选择 `run_capability` 会开放所选设备上现有和未来新增的全部能力。

### 后台作业与输出

用 `submit_job` 提交的作业可在 HTTP 断开后继续执行。
保存作业 ID，用原授权调用 `get_job`、`list_jobs` 或 `cancel_job`。
增量读取进度用 `wait_seconds`、`since_seq` 和 `stream_generation`。
断线或 Hub 重启后先查原作业，避免重复执行。

在「实例管理 → 实例设置」或「设备 → 输出脱敏」开启 MCP 输出脱敏，可遮盖凭据、手机号、IP 地址和自定义 Go 正则匹配的内容。
读取、编辑和搜索已识别的源码文件时，跳过内置的敏感键名匹配。
原文件和数据库里的作业结果不变，请妥善保管备份。

## Hub 密钥与轮换

通过 Hub 进程环境传入密钥，不要写进 `hub.json`。
每把 Base64 密钥都单独执行一次 `openssl rand -base64 32` 生成。主密钥不能设为空字符串。

| 环境变量 | 用途 |
| --- | --- |
| `REMOTE_MCP_DATABASE_URL` | PostgreSQL 18 连接地址。 |
| `REMOTE_MCP_ADMIN_TOKEN` | 内部管理接口令牌，须为 32–4096 字节的可打印 ASCII，不含空格。可用 `openssl rand -hex 32` 生成。 |
| `REMOTE_MCP_CONSOLE_SESSION_KEY` | 内置登录的会话密钥。更换后已有 Cookie 失效。 |
| `REMOTE_MCP_OAUTH_KEY` | `oauth_and_pat` 模式下用于签发访问令牌和轮换刷新令牌。 |
| `REMOTE_MCP_SECRET_ENCRYPTION_KEY` | 加密设备配置、OIDC 客户端密钥和审批上游 API 密钥。读取已有密文或保存包含字面值的托管 `terminal.env` 时必须提供。 |

OAuth 和存储加密密钥各可保留最多四把不同的旧密钥，用英文逗号分隔，不加空格。
Compose 默认不传递旧密钥。将以下配置合入 `deploy/compose` 下的 `docker-compose.override.yml`，密钥值只放在私有的 `.env` 中。

```yaml
services:
  hub:
    environment:
      REMOTE_MCP_OAUTH_KEY_PREVIOUS: "${REMOTE_MCP_OAUTH_KEY_PREVIOUS:-}"
      REMOTE_MCP_SECRET_ENCRYPTION_KEY_PREVIOUS: "${REMOTE_MCP_SECRET_ENCRYPTION_KEY_PREVIOUS:-}"
```

备份数据库及对应密钥，将旧主密钥移入 `_PREVIOUS` 列表，同时设置新主密钥。
使用本地构建的镜像时，执行 `docker compose up -d --no-deps --force-recreate --pull never hub`。
Helm 部署则更新 Secret 并重启 Deployment。

| 密钥 | 何时可从运行环境移除旧密钥 |
| --- | --- |
| 存储加密 | Hub 启动时在同一事务中检查受保护列并重新加密旧数据。确认日志显示 `database secrets rewrapped` 且 `/readyz` 就绪 |
| OAuth | 等旧密钥签发的访问令牌全部过期且刷新重试窗口结束。访问令牌默认有效 30 分钟（可设 15–60 分钟），重试窗口为 180 秒 |

移除旧密钥后再次重建 Hub。妥善保存历史备份所需的旧密钥。

## 备份、恢复与排错

### 备份和恢复

备份 PostgreSQL、`hub.json`、部署设置和版本信息。单独保管恢复密钥，另行备份 Agent 的工作目录和本机设置。
在 `deploy/compose` 下生成仅当前用户可读写的数据库归档，检查归档目录。

```sh
umask 077
dump=$(mktemp "$HOME/remote-mcp.XXXXXXXX") &&
docker compose exec -T postgres pg_dump -U remote_mcp -d remote_mcp -Fc > "$dump" &&
docker compose exec -T postgres pg_restore --list < "$dump" >/dev/null &&
printf 'Archive: %s\n' "$dump"
```

在隔离环境中演练恢复，避免生产 Agent 和客户端连入。

1. 新建空的 PostgreSQL 18 数据库。以目标数据库角色执行 `pg_restore --exit-on-error --no-owner -d remote_mcp_restore`，从标准输入传入归档。
2. 用恢复后的数据库地址和密钥启动对应版本的 Hub。
3. 核对就绪状态、管理员登录、配置解密和待处理作业。检查备份后撤销的授权是否重新生效。
4. 正式切换前先停止旧 Hub。

### 排错

按 Compose 默认端口和 Unix 默认安装路径，前两条在 Hub 主机执行，后两条在 Agent 设备执行。

```sh
curl -fsS http://127.0.0.1:8082/healthz
curl -fsS http://127.0.0.1:8082/readyz
"$HOME/.local/bin/agent" config check -config "$HOME/.config/ha1bara-remote-mcp/agent.json" -skip-token -json
"$HOME/.local/bin/agent" status -config "$HOME/.config/ha1bara-remote-mcp/agent.json"
```

| 现象 | 检查方法 |
| --- | --- |
| Hub 未就绪 | 查看 `docker compose logs hub`，核对数据库连接、单实例租约和解密密钥。`hub.json` 须归 root 或 Hub 进程的 UID 所有，组和其他用户不可写。 |
| 内置管理员无法登录 | 在 Hub 环境运行 `/hub -config /etc/remote-mcp/hub.json -recover-admin -user-id USER_ID`，从标准输入传入新密码。仅限已启用的管理员。无本地用户名时加 `-username`。 |
| Agent 离线 | 本地配置检查不校验令牌，也不连接 Hub。检查服务、WSS 地址、代理升级、设备 ID 和启用状态。轮换令牌后用 `--set-token` 或 `-SetToken` 更新。 |
| 找不到设备凭据 | Linux、Termux 和 macOS 默认用 `~/.config/ha1bara-remote-mcp/agent.env`（`0600`）。Windows 默认用绑定安装用户的 `%LOCALAPPDATA%\ha1bara-remote-mcp\agent.token.dpapi`。前台运行可从环境变量读取令牌。 |
| MCP 返回 401 或 403 | 401 检查 Bearer 令牌和授权。403 检查请求来源和浏览器的 Fetch Metadata 请求头。 |
| 找不到设备或工具被拒 | 检查设备可见性、授权范围、PAT 工具列表和生效的设备策略。 |

### 紧急处置

向私有管理端口的 `/admin/pause`、`/admin/resume` 或 `/admin/revoke-all` 发送空请求体的 POST 请求，用管理令牌做 Bearer 认证。
全部撤销会使实例上所有 OAuth 授权和 PAT 失效。受影响的设备令牌需另行轮换。
