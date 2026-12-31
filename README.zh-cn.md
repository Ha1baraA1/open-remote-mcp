# open-remote-mcp

[English](README.md) · 简体中文

open-remote-mcp 是一个自托管的 MCP 服务。AI 助手只需连接一个地址，就能在多台设备上读写文件、运行命令。
你可以在网页控制台管理设备和客户端权限，审批请求，查看执行记录。

[快速上手](docs/quickstart.zh-cn.md) · [接入客户端](docs/clients.zh-cn.md) · [部署与运维](docs/operations.zh-cn.md) · [使用风险](docs/safety.zh-cn.md)

> [!WARNING]
> AI 误操作或他人盗用令牌，可能导致**敏感信息泄露、数据丢失或服务中断**。
> 建议从只读权限开始。**Shell 命令以 Agent 的系统账号运行，不受文件工具的目录限制。**

## 功能

- **文件与搜索**　浏览目录，按文件名或内容搜索，查看图片，创建和编辑文本文件。
  文件工具会在[保存时检查版本](docs/clients.zh-cn.md#多个窗口修改同一文件)，防止一个窗口用旧内容覆盖另一个窗口的修改。
- **命令与终端**　在指定设备上执行命令，查看输出和退出码。Linux、macOS 和 Termux 还支持通过 `tmux` 保留交互式终端会话。
- **[后台作业](docs/operations.zh-cn.md#后台作业与输出)**　客户端断开后，已提交的作业仍可继续运行。你可以查看进度、取消作业，或稍后在控制台查看结果。
- **[权限与审批](docs/operations.zh-cn.md#限制客户端权限)**　为客户端指定可访问的设备和工具。你可以在每台设备上分别设置工具策略，允许或禁止某项操作，也可以要求先由你或模型审核。
- **[自定义工具](docs/capabilities.zh-cn.md)**　把设备上的程序或脚本配置成工具，限定可用参数。你可以只授权客户端使用指定工具，无需开放 Shell。
- **设备管理**　在控制台查看设备是否在线、更新 Agent、修改或回滚设备配置。

## 部署与接入

1. 在 Linux 上[部署 Hub](docs/operations.zh-cn.md#部署-hub)。Hub 提供 MCP 接口和网页控制台，使用 PostgreSQL 18。支持 Docker Compose 和 Kubernetes。
2. 在每台设备上[安装 Host Agent](docs/operations.zh-cn.md#安装-agent)。Agent 支持 Linux、macOS 13+、Windows 和 Android（Termux）。它主动连接 Hub，设备无需开放入站端口。
3. 将客户端连接到 Hub 的 `/mcp` 地址。使用 OAuth 登录时可以选择设备。要限制客户端可用的工具，请在控制台创建个人访问令牌（PAT）并指定工具范围。

客户端配置见 [Codex CLI](docs/clients.zh-cn.md#codex-cli)、[Claude Code](docs/clients.zh-cn.md#claude-code)、[Cursor](docs/clients.zh-cn.md#cursor) 和 [ChatGPT](docs/clients.zh-cn.md#chatgpt)。

## 安全声明

请仅在合法授权的设备和环境中使用本项目，并自行承担使用风险。

软件按现状提供，不保证操作安全或数据不会丢失。
在适用法律允许的范围内，作者和版权持有人不对使用或误用本软件造成的损失承担责任。

[架构与协议](docs/architecture.zh-cn.md) · [参与开发](CONTRIBUTING.zh-cn.md) · [使用风险与防护建议](docs/safety.zh-cn.md) · [报告安全漏洞](SECURITY.zh-cn.md) · [MIT 许可证](LICENSE)
