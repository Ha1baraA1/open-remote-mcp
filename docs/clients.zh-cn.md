# 连接 MCP 客户端

[English](clients.md) · 简体中文

[首页](../README.zh-cn.md) · [快速上手](quickstart.zh-cn.md) · [部署与运维](operations.zh-cn.md)

客户端统一使用 **Streamable HTTP**。示例中的 `https://mcp.example.com/mcp` 换成 Hub 的 `public_url` 加 `/mcp`。
客户端与 [Compose 试用环境](quickstart.zh-cn.md)同机时，地址为 `http://127.0.0.1:8080/mcp`。

| 认证方式 | 配置示例 | 授权范围 |
| --- | --- | --- |
| OAuth | [Codex CLI](#codex-cli)、[Claude Code](#claude-code)、[ChatGPT](#chatgpt) | 在浏览器核对 Hub 和客户端名称，选择设备 |
| 个人访问令牌（PAT） | [Codex CLI](#codex-cli)、[Cursor](#cursor) | 在控制台指定设备和工具 |

默认的 `oauth_and_pat` 允许每个连接任选一种方式。`pat_only` 只接受 PAT。
命令行客户端使用本机 HTTP 回调时，需在 Hub 上启用 `oauth.allow_loopback_redirects`。

**PAT 默认允许全部工具。** 试用时，在「访问令牌」里只选一台设备，将「允许工具范围」改成「仅只读文件与搜索」，再创建短期 PAT。
通过环境变量 `REMOTE_MCP_TOKEN` 传给客户端，勿写入对话、命令历史或项目文件。设备令牌只给 Agent 用。

## Codex CLI

**OAuth**　添加服务器，在浏览器中授权。

```bash
codex mcp add open-remote --url https://mcp.example.com/mcp
```

若仍需登录，运行 `codex mcp login open-remote`。

**PAT**　改用以下命令。每次启动 [Codex CLI](https://developers.openai.com/codex/mcp/) 时都要传入环境变量 `REMOTE_MCP_TOKEN`。

```bash
codex mcp add open-remote --url https://mcp.example.com/mcp --bearer-token-env-var REMOTE_MCP_TOKEN
```

## Claude Code

在项目目录中运行以下命令。

```bash
claude mcp add --transport http open-remote https://mcp.example.com/mcp
```

在 [Claude Code](https://code.claude.com/docs/en/mcp) 中输入 `/mcp`，选择 `open-remote`，在浏览器里完成 OAuth 授权。

## Cursor

将以下条目合并到 [Cursor 配置](https://cursor.com/docs/context/mcp) `~/.cursor/mcp.json`。
保留变量引用，启动编辑器时传入 `REMOTE_MCP_TOKEN`。

```json
{
  "mcpServers": {
    "open-remote": {
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${env:REMOTE_MCP_TOKEN}"
      }
    }
  }
}
```

## ChatGPT

ChatGPT 需要可访问的[公网 HTTPS 地址](operations.zh-cn.md#通过-https-接入-hub)，账号和工作区均须允许[添加自定义 MCP 服务器](https://developers.openai.com/plugins/deploy/connect-chatgpt)。

1. 打开 [ChatGPT Plugins](https://chatgpt.com/plugins)，选择 **+** → **Add custom MCP server**。填写名称、说明和以 `/mcp` 结尾的完整 HTTPS 地址。
2. 选择 OAuth，核对 ChatGPT 显示的[回调地址](https://developers.openai.com/plugins/build/auth)。
   如果是 `https://chatgpt.com/…`，在 `hub.json` 的 `oauth.allowed_redirect_hosts` 中加入 `chatgpt.com`，然后重启 Hub。
3. 阅读风险提示，创建插件，授权后核对工具列表。在新对话中输入 `@` 选择插件。

## 验证连接

用 `list_devices` 确认设备在线，再用设备 ID 调用 `get_device_context` 核对工作目录。
验证通过后再读文件。PAT 也可[用 curl 验证](quickstart.zh-cn.md#连接-mcp-客户端)。

## 多个窗口修改同一文件

**新建文件用 `if_absent=true`。修改已有文件时，把所依据的 `read_file` 结果里的 `file_revision` 原样传给 `if_revision`。**
只读几行也能取得整文件版本。搜索命中后，先读目标片段再改。

| 操作 | 文件工具参数 |
| --- | --- |
| 新建 | `write_file` 传 `{"device":"workbench","path":"a.txt","content":"x=1","if_absent":true}`。缺失的父目录会自动创建 |
| 整文件替换 | `write_file` 传 `path`、完整的 `content` 和 `if_revision`。两种条件只能选一个 |
| 局部修改 | `edit_file` 的 `if_revision` 与 `path` 同级。替换文本、按行修改或一次提交多项 `edits` 都只传一个版本 |

例如，用 `submit_job` 提交修改时，将下列示例版本换成读取 `a.txt` 时的实际值，并生成新的幂等键。

```json
{
  "device": "workbench",
  "tool": "edit_file",
  "arguments": {
    "path": "a.txt",
    "if_revision": "r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "old_text": "x=1",
    "new_text": "x=2"
  },
  "idempotency_key": "b0184f90-ccf0-4a7a-8e34-3c56d26f5bce"
}
```

若另一个窗口在审批期间把 `x=1` 改成了 `x=10`，这次修改会收到 `file_changed`。同一文件只改了其他行也会冲突。
争建同名文件时，后提交者会收到 `file_exists`。
同步调用检查 `isError` 和 `structuredContent.status`。冲突的作业会进入 `failed`，即使 `get_job` 设置了 `include_result=false`，也能从 `job.error_code` 看到原因。
**冲突后先重读、比较并调整改动。** 只在重试同一份作业请求时复用幂等键。改了版本就要换键，可能需要重新审批。
冲突本身不会触发人工审批。若能保留对方的修改，调用方可以基于新版本重新提交，仍按当前策略审批。
双方修改意图有冲突时，请用户决定如何取舍。遇到 `file_exists` 时不要直接改成覆盖。

写入成功后，可用返回的 `file_revision` 继续修改。后台作业用 `get_job` 传 `include_result=true`，从 `job.result.value.file_revision` 取值。
Agent 的回执缓冲空间不足时，成功的文件写入作业可能只返回版本和 `truncated=true`。需要核对改动时重读文件，不要重放写入。
拼接多页时只用同一版本。不要用局部、截断或脱敏的正文覆盖整个文件。
若缺少版本，关闭 `allow_lossy`、缩小范围重读。仍拿不到版本时停止覆盖。

`file_published_unsynced` 表示文件已替换或创建，但目录同步失败，持久性未确认。
写请求入队后丢失回执时，`execution_outcome_unknown` 表示改动可能已经落盘。先核对原作业和实际文件，不要直接重放。
没有执行回执的作业即使 `job.is_error` 为假，也要检查 `job.status` 和 `job.error_code`。
保护范围见[主机文件访问](architecture.zh-cn.md#文件访问)。

## 排查登录与续期问题

OAuth 访问令牌默认有效期为 30 分钟。
刷新令牌自签发或续期起有效 30 天，最迟在首次授权后 90 天到期。到期后需重新授权。

- **授权页打不开**　确认代理将 `/.well-known/*`、`/oauth/*` 和 `/oidc/*` 转发到 Hub 公共端口。
  在 Hub 上登记[客户端 HTTPS 回调主机名](operations.zh-cn.md#控制台登录与-mcp-授权)，在 Google 等身份提供方登记 Hub 的 OIDC 回调地址。
- **每次续期都要登录**　Hub 只为 `grant_types` 包含 `refresh_token` 的客户端签发刷新令牌。客户端须用它续期（公共客户端还须保存轮换后的新令牌）。
- **断网后刷新返回 `invalid_grant`**　公共客户端（`none`）每次刷新都会轮换令牌（机密客户端原地续期）：若刷新响应丢失，且新令牌仍有效、未再次轮换，可在[轮换后的 180 秒内](architecture.zh-cn.md#mcp-与-oauth)用上一枚刷新令牌重试。
  超时或再次轮换后重用旧令牌会撤销授权。检查 Hub 日志中的 `oauth.revoke` 事件（`reason=refresh_replay` 且 `outcome=ok`），停止共用旧凭据的实例后重新授权。
- **PAT 返回 HTTP 401**　检查客户端能否读取环境变量。若 PAT 已到期或被吊销，重新创建令牌，更新环境变量并重启客户端。
