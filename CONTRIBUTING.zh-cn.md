# 参与 open-remote-mcp 开发

[English](CONTRIBUTING.md) · 简体中文

第一次运行可以从[快速上手](docs/quickstart.zh-cn.md)开始。要追踪一次工具调用经过哪些代码，请看[架构与协议](docs/architecture.zh-cn.md)。

## 复现问题

先说清楚你让客户端做了什么，实际发生了什么，以及你预期的结果。
附上 Hub 和 Agent 版本、主机系统与架构、客户端、工具名和能复现问题的最小示例。
遇到权限问题时，说明设备范围、允许的工具和审批模式。用示例替换真实的 ID、路径和数据。

发日志或截图前，去掉令牌、Cookie、私钥、连接串和个人信息。
如果怀疑存在安全漏洞，请按[安全漏洞报告指南](SECURITY.zh-cn.md)私下报告。已经泄露的凭据应立即轮换。
哪些数据可能被保存或转发，见[使用风险与防护建议](docs/safety.zh-cn.md)。

## 在 Linux 上构建和测试

准备 Go 1.26、Node.js 24 及 npm、[Task](https://taskfile.dev/installation/) v3、Bash、`setsid` 和 Go 竞态检测所需的 C 工具链。
完整检查还用到 Docker、Helm、`tmux`、`rg` 和 `zsh`。用普通用户从仓库根目录执行。

```bash
(cd web && npm ci --no-audit --no-fund) &&
  task web &&
  go build -o ./hub ./cmd/hub &&
  go build -o ./agent ./cmd/agent
```

`task web` 会运行 Node 测试并生成 `web/dist`，Hub 编译时会嵌入这个目录。
如果改动依赖新的前端资源，测试 Hub 前请重新构建控制台。
只编译 Agent 时，单独执行 `go build -o ./agent ./cmd/agent` 即可。

| 检查范围 | 命令 |
| --- | --- |
| 不依赖数据库的单个包 | `task test -- -count=1 ./internal/config` |
| 用临时 PostgreSQL 18 测一个包 | `task test:pg -- -race -count=1 ./internal/store` |
| 使用 PostgreSQL 18 和竞态检测跑全部 Go 测试 | `task test:pg` |
| 用旧 Hub 和旧 Agent 分别验证混版文件写入 | `task test:pg -- -race -count=1 -run TestMixedVersionFileWrites ./integration -args -legacy-binaries=/absolute/path/to/old-build` |
| 模块依赖、静态检查和跨平台编译 | `go mod tidy -diff && task vet` |
| Helm 模板与打包测试 | `task chart` |

`task test:pg` 在回环地址的随机端口启动临时数据库，退出时删除容器。
测试请用可丢弃的数据库。另有 `task ci` 和 `task test:docker` 两个任务需要预先构建的 `CI_IMAGE`。
上表中的命令都不依赖这份镜像，覆盖范围见 [Taskfile](Taskfile.yml) 和 [CI 工作流](.github/workflows/ci.yml)。

混版用例只在指定目录时运行。目录内应有引入条件写入前的可信 `hub` 和 `agent` 二进制文件。
测试会将二者分别与当前版本配对。

## 在浏览器里验证控制台改动

在 `web/` 下执行 `npm test`，运行匹配 `tests/node/**/*.test.ts` 的 [Node 测试](web/tests/node/)。
[浏览器脚本](web/tests/browser/)使用模拟数据，需要单独运行。
两组测试都按 `web/src/pages/` 下的页面目录归类，跨页面场景放在 `shared/`。
以执行记录的分页测试为例，在一个终端从仓库根目录启动 Vite。

```bash
cd web
REMOTE_MCP_PREVIEW=0 npm run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

另开一个终端，用 [Playwright CLI](https://github.com/microsoft/playwright-cli) 启动独立浏览器会话。

```bash
cd web
playwright-cli -s=rmcp-pagination open http://127.0.0.1:5173
playwright-cli -s=rmcp-pagination run-code --filename=tests/browser/workflows/execution-pagination.browser.js
playwright-cli -s=rmcp-pagination close
```

单独启动 Vite 时，初始标签页请求 `/api/session` 可能返回 `404`。测试会另开标签页并模拟接口响应。
这个用例检查离开页面再返回后，页码和每页条数是否保留。完成后按 Ctrl+C 停止 Vite。
运行其他脚本前先读文件头的说明。部分脚本需要先构建再启动 Vite preview，或使用不同的 Vite 配置。
验证真实授权和数据持久化时，请另用临时 Hub 和测试账号。

## 提交改动

- 一次解决一个问题。修复缺陷时补一个能复现旧行为的回归测试。新增工具时，覆盖允许和拒绝两条路径。
- 如果用户可见的行为有变化，请同步更新中英文文档。示例使用虚构凭据，命令在干净的工作目录里验证。
- 说明用户能看到的变化、实际执行的检查和仍未覆盖的范围。区分交叉编译和真机运行。macOS 原生检查参数见 `zsh scripts/ci/verify-macos-cloud.sh --help`。

[GitHub Actions](.github/workflows/ci.yml) 会检查推送到 `main` 的提交和拉取请求。
匹配版本规则的标签会触发[发布工作流](.github/workflows/release.yml)，验证普通改动无需打标签。
本地打包和签名步骤见[自建发布源](docs/operations.zh-cn.md#在线安装与自建发布源)。
分发源码或制品前请阅读[许可证](LICENSE)。
