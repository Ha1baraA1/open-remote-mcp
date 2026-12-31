# Contributing to open-remote-mcp

English · [简体中文](CONTRIBUTING.zh-cn.md)

For a first run, follow the [quickstart](docs/quickstart.md). To find the code behind a tool call, see [Architecture and protocol](docs/architecture.md).

## Reproduce the problem

Start with what you asked the client to do, what it actually did and what you expected.
Include the Hub and Agent versions, host OS and architecture, client, tool name and a minimal example that reproduces the behavior.
For permission issues, include the device scope, allowed tools and approval mode. Replace real IDs, paths and data with examples.

Remove tokens, cookies, private keys, connection strings and personal data from reports and screenshots.
For suspected vulnerabilities, follow the [security reporting instructions](SECURITY.md). Rotate exposed credentials immediately.
[Multi-device risks and safeguards](docs/safety.md) explains what may be stored or forwarded.

## Build and test on Linux

Use Go 1.26, Node.js 24 with npm, [Task](https://taskfile.dev/installation/) v3, Bash, `setsid` and a C toolchain for Go’s race detector.
The full checks also use Docker, Helm, `tmux`, `rg` and `zsh`. Run as a regular user from the repository root.

```bash
(cd web && npm ci --no-audit --no-fund) &&
  task web &&
  go build -o ./hub ./cmd/hub &&
  go build -o ./agent ./cmd/agent
```

`task web` runs the Node tests and builds `web/dist`. The Hub embeds that directory at compile time.
Rebuild the Console before testing a Hub change that depends on new frontend assets.
An Agent-only build needs just `go build -o ./agent ./cmd/agent`.

| Check | Command |
| --- | --- |
| One package, without a database | `task test -- -count=1 ./internal/config` |
| One package with a temporary PostgreSQL 18 instance | `task test:pg -- -race -count=1 ./internal/store` |
| All Go tests with PostgreSQL 18 and the race detector | `task test:pg` |
| Mixed file writes with an older Hub and Agent | `task test:pg -- -race -count=1 -run TestMixedVersionFileWrites ./integration -args -legacy-binaries=/absolute/path/to/old-build` |
| Module metadata, static checks and cross-compilation | `go mod tidy -diff && task vet` |
| Helm templates and packaging tests | `task chart` |

`task test:pg` starts a temporary database on a random loopback port and removes the container on exit.
Use a disposable database for tests. The separate `task ci` and `task test:docker` targets expect a prebuilt `CI_IMAGE`.
The commands above work without that image. See the [Taskfile](Taskfile.yml) and [CI workflow](.github/workflows/ci.yml) for exact coverage.

The mixed-version test runs only when you supply a directory containing trusted `hub` and `agent` binaries built before conditional writes.
It pairs each with its current counterpart.

## Check a Console change in a browser

In `web/`, `npm test` runs the [Node tests](web/tests/node/) matching `tests/node/**/*.test.ts`.
The [browser scripts](web/tests/browser/) run separately with fixture data.
Both suites follow the page directories under `web/src/pages/`, with cross-page scenarios in `shared/`.
For example, start Vite in one terminal from the repository root.

```bash
cd web
REMOTE_MCP_PREVIEW=0 npm run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

In another terminal, use [Playwright CLI](https://github.com/microsoft/playwright-cli) with a fresh browser session.

```bash
cd web
playwright-cli -s=rmcp-pagination open http://127.0.0.1:5173
playwright-cli -s=rmcp-pagination run-code --filename=tests/browser/workflows/execution-pagination.browser.js
playwright-cli -s=rmcp-pagination close
```

Vite alone may return `404` for `/api/session` in the initial tab. The script opens a separate tab with mocked API responses.
It checks the page number and page size after navigating away and back. Stop Vite with Ctrl+C.
Read the header of each script before running it. Some expect a production build served by Vite preview or a different Vite configuration.
Use a disposable Hub and test account to check real authorization and persistence.

## Send a change

- Keep the change focused. For a bug, include a regression test that fails on the old behavior. For a new tool, cover both permitted and denied requests.
- If behavior changes, update the corresponding English and Simplified Chinese docs. Keep example credentials fictional and verify commands from a clean checkout.
- Describe the user-visible result, the commands you ran and what remains untested. Distinguish cross-compilation from a native run. On macOS, see `zsh scripts/ci/verify-macos-cloud.sh --help` for native checks.

[GitHub Actions](.github/workflows/ci.yml) runs on pushes to `main` and on pull requests.
The [release workflow](.github/workflows/release.yml) publishes on matching version tags. You don’t need a release tag to test a change.
For local Agent packaging and signing, see [self-hosted releases](docs/operations.md#online-installation-and-self-hosted-releases).
Review the [license](LICENSE) before redistributing the code or build artifacts.
