# 在 Linux 上从源码启动

[返回首页](../README.zh-cn.md) · [English](quickstart.md) · 简体中文

在同一台 Linux 主机上运行 Hub、Agent 和 MCP 客户端，用只读令牌读取 `Taskfile.yml`。
接入其他设备前请看[使用风险](safety.zh-cn.md)和[部署与运维](operations.zh-cn.md)。

## 启动 Hub

- **环境**　Bash、Docker Compose、Go 1.26（测试版本 1.26.10）、OpenSSL、curl 7.71+。首次构建需要联网。
- **资源**　确认端口 8080–8083、Compose 项目名 `mcp-demo` 和镜像标签 `open-remote-mcp:local` 均未占用。

用普通用户在干净、完整的仓库根目录执行以下命令。
妥善保管 `init.sh` 生成的 `deploy/compose/.env`，其中包含数据库密码和 Hub 密钥。

```bash
(
  cd deploy/compose || exit 1
  export HUB_IMAGE=open-remote-mcp:local
  bash init.sh &&
    docker compose -p mcp-demo build hub &&
    docker compose -p mcp-demo up -d --no-build
) &&
curl -fsS --retry 15 --retry-delay 1 --retry-all-errors http://127.0.0.1:8082/readyz
```

启动期间连接可能重置，curl 会自动重试。
看到 `ready` 后，在[本机控制台](http://127.0.0.1:8083)创建管理员，打开「设备」并添加 `workbench`。
设备令牌只显示一次，先别关闭页面。

## 接入第一台设备

在同一终端编译 Agent。工作目录里只放一份 `Taskfile.yml`，设备配置留在目录外。

```bash
demo=$(mktemp -d)
mkdir "$demo/work"
cp Taskfile.yml "$demo/work/"
go build -o "$demo/agent" ./cmd/agent
printf '%s\n' "$demo/agent.json" "$demo/work"
```

1. 将控制台提供的 `agent.json` 保存到第一个输出路径。
2. 将 `workspace` 设为第二个输出路径，`files.allowed_roots` 和 `local_restrictions.root_boundaries` 都设为只含该路径的数组。
3. 保留 `ws://127.0.0.1:8081/agent/connect`。运行以下命令，按提示输入**设备令牌**，保持终端运行。

```bash
chmod 600 "$demo/agent.json"
(
  read -rs -p 'Device token ' REMOTE_MCP_AGENT_TOKEN
  printf '\n'
  export REMOTE_MCP_AGENT_TOKEN
  "$demo/agent" -config "$demo/agent.json"
)
```

## 连接 MCP 客户端

> [!WARNING]
> 个人访问令牌（PAT）默认允许全部工具。即使只读，客户端也可能把文件内容发给模型提供方。

等 `workbench` 上线，打开「访问令牌」。
「允许设备范围」选「指定设备」，只勾选 `workbench`。「允许工具范围」选「仅只读文件与搜索」，再创建短期 PAT。
设备令牌只给 Agent 用。两种令牌都不要粘贴到对话里。

**[本机客户端](clients.zh-cn.md)**　选择 Streamable HTTP，地址填 `http://127.0.0.1:8080/mcp`，用 PAT 做 Bearer 认证。
用 `list_devices` 和 `get_device_context` 核对设备与工作目录，再用 `read_file` 读取 `workbench` 上的 `Taskfile.yml`。

<details>
<summary>不用 MCP 客户端，直接用 curl 验证 PAT</summary>

另开 Bash 终端列出可访问的设备。

```bash
(
  read -rs -p 'Personal access token ' REMOTE_MCP_TOKEN
  printf '\n'
  printf 'Authorization: Bearer %s\n' "$REMOTE_MCP_TOKEN" |
    curl -fsS http://127.0.0.1:8080/mcp -H @- \
      -H 'Content-Type: application/json' \
      -H 'Accept: application/json, text/event-stream' \
      -H 'MCP-Protocol-Version: 2025-06-18' \
      -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}'
)
```

确认 `structuredContent.devices` 里只有 `workbench` 且在线。事件流响应看 `data:` 行。
将 `-d` 后单引号内的 JSON 换成以下内容，再运行一次即可读取文件。

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"device":"workbench","path":"Taskfile.yml","start_line":16,"end_line":33}}}
```

</details>

## 读到的是哪份文件

| 工具 | 预期结果 |
| --- | --- |
| `list_devices` | 只有 `workbench`，且 `online` 为 `true` |
| `get_device_context`（客户端） | 工作目录是刚才打印的第二个路径 |
| `read_file` | 第 16–33 行的 `web` 任务包含 `npm test` 和 `npm run build` |

内容不符时，先核对工作目录和相对路径。
`task web` 不安装依赖。实际构建前，先在完整仓库的 `web/` 下执行 `npm ci`，详见[开发指南](../CONTRIBUTING.zh-cn.md)。

## 审批一条命令（可选）

只读文件可直接[清理试用环境](#清理试用环境)。只运行固定程序并限制参数，请看[自定义能力](capabilities.zh-cn.md)。

**Shell 拥有 Agent 系统账号的权限，文件目录限制对 Shell 无效。** 请使用专门的低权限账号或[隔离环境](../deploy/agent-linux/README.zh-cn.md)。

1. 打开「工具策略」，在 `workbench` 旁点「查看策略」，编辑 `run_command`。
2. 将「设备设置」改为「人工审批」（`ask`）。保留默认期限，确认预览显示「到期不执行」。
3. 依次点「暂存更改」「复核并保存」和「保存更改」。确认生效的策略是「人工审批」。
4. 另签发一枚 PAT，设备只选 `workbench`，在「自定义工具」中只选 `run_command`。

客户端切换到新 PAT，用 `submit_job` 提交 `pwd`。

```json
{"device":"workbench","tool":"run_command","arguments":{"command":"pwd"},"wait_seconds":0}
```

确认 `job.status` 为 `pending_approval`。如果作业已经执行，先停下来检查设备策略。
在「待审批」里核对设备、工作目录和命令，只对这次 `pwd` 点「批准本次调用」。

预期退出码为 `0`，标准输出是设备的工作目录。

- **控制台**　在「执行记录」中打开该作业。
- **MCP**　用同一枚 PAT 调用 `get_job`，传入 `submit_job` 返回的 `job.job_id` 作为 `job_id`，设置 `include_result: true`。
  若仍为 `running`，稍后再查。状态变为 `succeeded` 后核对 `job.exit_code` 和 `job.result.value.stdout`。

## 清理试用环境

1. 在「访问令牌」→「详情」中逐个吊销试用 PAT。用旧令牌再查设备列表，应返回 HTTP 401。
2. 在 Agent 终端按 Ctrl+C。确认 `$demo` 指向本次临时目录后，按需删除其中的二进制、配置和样例。
3. 在仓库根目录执行 `(cd deploy/compose && docker compose -p mcp-demo down)`。

数据库卷和 `.env` 会保留。下次沿用原管理员账号和密钥，设备令牌丢失时在控制台轮换。
