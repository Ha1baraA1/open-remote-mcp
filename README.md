# open-remote-mcp

English · [简体中文](README.zh-cn.md)

open-remote-mcp is a self-hosted MCP server. AI assistants connect to a single URL to read and edit files and run commands across multiple devices.
Use the web console to manage devices and client permissions, approve requests, and review past activity.

[Quickstart](docs/quickstart.md) · [Connect a client](docs/clients.md) · [Deployment and operations](docs/operations.md) · [Risks and safeguards](docs/safety.md)

> [!WARNING]
> A mistaken action or a stolen access token can **expose sensitive information, destroy data, or disrupt services**.
> Start with read-only access. **Shell commands run with the permissions of the Agent's user account. File access rules don't restrict them.**

## Features

- **Files and search.** Browse directories, search by name or content, view images, and create or edit text files.
  The file tools [check the version before saving](docs/clients.md#editing-a-file-in-multiple-windows) so a stale edit in one window can't overwrite changes saved in another.
- **Commands and terminals.** Run commands on a device and check the output and exit code. Linux, macOS, and Termux also support persistent interactive terminals through `tmux`.
- **[Background jobs](docs/operations.md#background-jobs-and-output).** Jobs can keep running after the client disconnects. Check progress, cancel a job, or come back later to view its results in the console.
- **[Permissions and approvals](docs/operations.md#limit-what-clients-can-do).** Choose which devices and tools each client can use. For each device, decide which operations to allow, block, send to a model for review, or approve yourself.
- **[Custom tools](docs/capabilities.md).** Expose a program or script as a tool and define the arguments it accepts. Grant access to individual tools without granting shell access.
- **Device management.** See which devices are online, update Agents, and change or roll back device settings from the console.

## Setup

1. [Deploy the Hub](docs/operations.md#deploy-the-hub) on Linux with PostgreSQL 18, using Docker Compose or Kubernetes. The Hub provides the MCP endpoint and web console.
2. [Install a Host Agent](docs/operations.md#install-an-agent) on each device. The Agent runs on Linux, macOS 13+, Windows, and Android (Termux). It connects to the Hub, so you don't need to open inbound ports on the device.
3. Connect your client to the Hub's `/mcp` endpoint. Choose devices when you sign in with OAuth. To restrict the tools a client can use, create a personal access token (PAT) in the console and select the allowed tools.

See the setup instructions for [Codex CLI](docs/clients.md#codex-cli), [Claude Code](docs/clients.md#claude-code), [Cursor](docs/clients.md#cursor), and [ChatGPT](docs/clients.md#chatgpt).

## Safety notice

Use this software at your own risk and only on devices and in environments you're authorized to access.

The software is provided as is, with no guarantee of safe execution or protection against data loss.
To the extent permitted by applicable law, the authors and copyright holders disclaim liability for losses arising from use or misuse of the software.

[Architecture](docs/architecture.md) · [Contributing](CONTRIBUTING.md) · [Risks and safeguards](docs/safety.md) · [Report a vulnerability](SECURITY.md) · [MIT License](LICENSE)
