# Deployment and operations

English · [简体中文](operations.zh-cn.md)

[Home](../README.md) · [Quickstart](quickstart.md) · [Configuration examples](../deploy/examples/README.md) · [Architecture](architecture.md)

[Deployment](#deploy-the-hub) · [HTTPS](#expose-the-hub-over-https) · [Login and grants](#console-login-and-mcp-grants) · [Install](#install-an-agent) · [Updates](#online-installation-and-self-hosted-releases) · [Permissions](#limit-what-clients-can-do) · [Keys](#hub-secrets-and-rotation) · [Backups and troubleshooting](#back-up-restore-and-troubleshoot)

## Deploy the Hub

The Hub runs on Linux. A database lease limits each PostgreSQL 18 schema to one active Hub.

- With **Docker Compose**, follow the [quickstart](quickstart.md#start-the-hub) to start the Hub and PostgreSQL. The [default configuration](../deploy/compose/docker-compose.yml) binds all four ports to host loopback.
- On **Kubernetes**, prepare PostgreSQL, a Secret and a Hub image the cluster can pull, then follow the [Helm guide](../deploy/charts/ha1bara-remote-mcp/README.md).

Run Compose commands from `deploy/compose` with the project name and image used at startup.
For the quickstart environment, first run `export COMPOSE_PROJECT_NAME=mcp-demo HUB_IMAGE=open-remote-mcp:local`.
Check the target with `docker compose ps` before making changes.

## Expose the Hub over HTTPS

Arrows point from the initiator to the listener. Labels show the Hub's default ports. External proxy ports may differ.

![Clients, browsers, health checks and Agents connect to Hub ports 8080, 8083, 8082 and 8081 respectively. The Hub connects to PostgreSQL.](images/hub-connections.svg)

Create the first administrator on a private network before exposing the Console.
Host proxies can use the ports below. Containerized proxies need the Hub service address on a private network.

| Listener | Routes | Proxy configuration |
| --- | --- | --- |
| Public · 8080 | `/mcp` and, with OAuth, `/.well-known/*`, `/oauth/*` and `/oidc/*` | Allow 64 MiB requests, disable SSE buffering and set read/write timeouts of at least 180 seconds for synchronous calls. |
| Agent · 8081 | `/agent/connect` | Forward WebSocket upgrades and the `Authorization` and `X-Device-Id` headers. Use WSS across networks. |
| Admin · 8082 | `/healthz`, `/readyz`, `/metrics` and `/admin/*` | Keep private. Probes and metrics have no bearer check. |
| Console · 8083 | Web UI, `/auth/*`, `/api/*` and SSE at `/api/events` | Preserve the browser's host and origin. Disable SSE buffering. |

Update these fields in [`hub.json`](../deploy/compose/hub.json) and keep the existing listener addresses.
Use only the scheme, host and optional port for `public_url` and `console_origin`, without a trailing slash.

```json
{
  "allow_insecure_loopback": false,
  "public_url": "https://mcp.example.com",
  "console_origin": "https://console.example.com",
  "agent_ws_url": "wss://agent.example.com/agent/connect"
}
```

This Caddyfile terminates TLS on the Compose host. Caddy handles WebSocket upgrades and flushes `text/event-stream` responses immediately.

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

Restart the Hub after editing `hub.json`.

- **MCP clients** connect to `https://mcp.example.com/mcp`.
- **Agents** open outbound connections to the Hub. Devices need no inbound port.
  New `agent.json` downloads copy `agent_ws_url` into `hub_ws_url`. On existing devices, update that address and restart the Agent.

On a remote device, `127.0.0.1` points to the device itself.
Plaintext `ws://` accepts only `localhost`, loopback or a literal private IP. Anyone monitoring that connection can read the device token.

## Console login and MCP grants

### Console login

- **Built-in login** is the default. With an empty database, create the first administrator in the Console or set `REMOTE_MCP_BOOTSTRAP_ADMIN_USERNAME` and `REMOTE_MCP_BOOTSTRAP_ADMIN_PASSWORD` before startup.
  Remove both variables after setup. Changing them leaves existing accounts untouched.
- Enable **OIDC** for Console login, MCP OAuth login or both in **Administration → OIDC providers**.
  Register the exact callback URLs shown. The Console uses `/auth/oidc/{provider_id}/callback` on its own origin. MCP uses `/oidc/{provider_id}/callback` on the public origin.
- To use a **trusted identity header**, set `console_auth.mode` to `proxy_header`, remove `console_auth.builtin` and list the direct proxy ranges the Hub sees in top-level `trusted_proxy_cidrs`.
  The gateway must strip incoming identity headers, authenticate the user, set `Remote-User` or the header in `console_auth.proxy_header.header` and block direct Console access.
  The Caddyfile above only handles TLS and forwarding. To pass `REMOTE_MCP_BOOTSTRAP_PROXY_USERNAME` at first boot with Compose, add it to `services.hub.environment`.

### MCP clients

`mcp_auth_mode` defaults to `oauth_and_pat`, which accepts personal access tokens (PATs) and OAuth 2.1.
OAuth supports client ID metadata documents (CIMD), dynamic registration (RFC 7591) and static configuration.
For PATs alone, choose `pat_only` and remove the entire `oauth` object.

| Client request | Hub configuration |
| --- | --- |
| Includes `Origin` | Add the full origin to `allowed_origins` |
| HTTPS OAuth callback | Add the callback **hostname** to `oauth.allowed_redirect_hosts` |
| Local HTTP OAuth callback | Enable `oauth.allow_loopback_redirects` |

OAuth grants and PATs can cover all devices or a selected set.
Choose devices and tools under **Access Tokens** when creating a PAT. **Both the default selection and an empty allowlist permit all tools.**
Devices hidden from `list_devices` remain accessible by ID.
Omit `device` only if the account and grant allow exactly one enabled device, counting hidden and offline devices.

See the [client guide](clients.md) for setup, callback and token refresh troubleshooting.

## Install an Agent

In **Devices**, save `agent.json` and the device token separately when adding a device. The token appears only once.
The file references `REMOTE_MCP_AGENT_TOKEN` without storing its value. Keep the PAT on the MCP client.

Use a dedicated, unprivileged account and an absolute workspace outside the installation and state directories.
You can enter the workspace and `hub_ws_url` at the installer prompts.
If the Console has no installer, use the [offline instructions](#offline-installation).

Linux and Termux need `jq`, `sha256sum`, `realpath`, `flock` and `timeout`, plus `curl` and `gzip` for online installation.
The first online install uses OpenSSL 3 for signature verification.

| [Platform](../cmd/agent-release/build.go) | Run next to the installer and `agent.json` | Service and prerequisites |
| --- | --- | --- |
| Linux · amd64, arm64 | `bash install.sh` | `systemd --user`. For boot without login, enable lingering for the Agent user with `loginctl enable-linger "$(id -un)"`. |
| macOS 13+ · Intel, Apple silicon | `zsh install.sh` | A `launchd` user LaunchAgent needs a `gui/$UID` session. |
| Android · arm64, Termux | `bash install.sh --service termux-services` | Install `termux-services` and reopen Termux first. The default is unmanaged. |
| Windows · amd64, arm64 | `pwsh -File .\Install-AgentTask.ps1` | PowerShell 7, current-user Scheduled Task and DPAPI CurrentUser. |

Test startup, logout and reconnection on the target device. Cross-compilation skips service managers.
Unix `session_*` tools need `tmux`. Windows uses PowerShell 7 for `run_command`.
File and search tools are built in. A trusted `rg` can speed up searches.

### Offline installation

Use a trusted local package or build from the repository root on Linux, macOS or Termux with Go 1.26 and dependencies available.

```sh
go build -o ./agent ./cmd/agent
```

Unix installers run the program passed to `--binary` to check build information. Verify its source first.
Run the installer for your platform. Enter the device ID, WebSocket URL, workspace and token when prompted.

- On **Linux or Termux**, run `bash deploy/installer/linux/install.sh --binary ./agent`. For systemd, keep [the service unit](../deploy/installer/linux/ha1bara-remote-mcp-agent.service) next to the script.
- On **macOS**, run `zsh deploy/installer/darwin/install.sh --binary ./agent`.
- On **Windows**, use the release builder's five-file ZIP for your architecture. Set `$trustedSha256` from an independently trusted record of its digest.
  Run this example from the repository root with the amd64 package from [the build below](#online-installation-and-self-hosted-releases).

```powershell
pwsh -File .\deploy\installer\windows\Install-AgentTask.ps1 -PackagePath .\release\windows\amd64\agent.zip -ExpectedSha256 $trustedSha256 -InstallDir "$env:LOCALAPPDATA\ha1bara-remote-mcp"
```

On Unix, add `--service none` to skip service installation.
With the default paths, start the Agent in the foreground in a fresh Bash or Zsh shell.

```sh
(
    set -a
    . "$HOME/.config/ha1bara-remote-mcp/agent.env" || exit 1
    set +a
    exec "$HOME/.local/bin/agent" -config "$HOME/.config/ha1bara-remote-mcp/agent.json"
)
```

### Online installation and self-hosted releases

The Hub's `agent_release_base_url` defaults to `https://ha1baraa1.github.io/open-remote-mcp/releases`.
Check for a compatible release and obtain verification keys from a trusted source.
The Console needs a release source and at least one verification key to generate installers. Regular source builds embed no keys.
Set `"agent_release_base_url": "none"` to disable the catalog and installer downloads.

For **self-hosted releases**, run `go run ./cmd/agent-release keygen` in a private terminal. It prints both keys.
In the build environment only, export `signing_key` as `AGENT_RELEASE_SIGNING_KEYS` and `verify_key` as `AGENT_RELEASE_VERIFY_KEYS`.
From the repository root, build and publish to a local directory.

```sh
go run ./cmd/agent-release build --version v1.0.0 --out release
unset AGENT_RELEASE_SIGNING_KEYS
go run ./cmd/agent-release publish --version v1.0.0 --dir release \
  --store dir --store-dir ./public-releases
```

Serve `public-releases/` over HTTPS. Both `index.json` and `v1.0.0/release.json` must be available without redirects.

| Where | Setting |
| --- | --- |
| Hub | Set `agent_release_base_url` to the directory URL. Check for an override in **Administration → Instance settings** |
| Verification keys | Set `agent_release_verify_keys` in `hub.json` and `release_verify_keys` in `agent.json` to arrays of trusted `ed25519:<base64url>` keys. Nonempty arrays replace embedded keys |
| Current installation only | Pass `--release-base-url` and `--verify-key`, or `-ReleaseBaseUrl` and `-VerifyKey` on Windows |
| Agent downloads | Restrict origins with `"allowed_release_origins": ["https://releases.example.com"]`. An empty list accepts any valid HTTPS origin |

**Check the Hub and Agent verification keys before updating.**
Either side skips verification if it has neither configured nor embedded keys. The Agent logs a warning.
A matching SHA-256 digest alone cannot identify the publisher.

Self-updates need a release build, a writable installation directory, a compatible tunnel protocol and a WSS or loopback connection.
Choose the version in the Console, wait for active work to finish and verify the version after reconnection.
Replace `dev` builds from `go build` manually. Reinstall a compatible build locally if protocols differ.

### Upgrading to conditional file writes

The [file tool arguments](clients.md#editing-a-file-in-multiple-windows) changed within Tunnel v1. A working connection alone cannot establish support.

1. Pause new `edit_file` and `write_file` requests, including jobs. Account for in-flight writes before switching versions.
2. Upgrade the Hub. Before dispatch resumes, it fails legacy unconditional file writes in `pending_approval` or `queued` with `dispatch_invalid` and closes any pending approvals.
   The Hub also checks the original arguments of each claimed file write before queuing it for the Agent. This catches jobs committed after the startup scan.
   If cleanup cannot be confirmed, startup stops. The Hub reconciles `running` and `orphaned` jobs through the existing receipt and reconnect flow.
3. Upgrade the Agents, refresh the clients' `tools/list` and update scripts. Check both versions and the grant's read permissions before reopening writes.
   A write-only client can create a file, but needs a valid revision to replace one.

New Agents reject unconditional writes. Older Agents that strictly decode arguments reject the new conditions. Keep writes disabled on unverified builds that might ignore unknown arguments.
Rolling back both ends restores the risk of silent overwrites.

## Limit what clients can do

**`run_command` and `session_*` use the Agent account's OS permissions. File restrictions do not apply.**
For untrusted work, use an [isolated Linux Agent](../deploy/agent-linux/README.md) with a disposable working copy.

| Setting | Effect |
| --- | --- |
| `workspace` | Base for relative paths and default working directory for commands |
| `files.allowed_roots` | File and search tools use only the workspace if empty, or only the listed directories otherwise. Keep credentials and Agent state outside these roots |
| `deny_names`, `deny_paths` and `readonly_paths` | Exclude names or paths, or restrict writes |
| `local_restrictions` | Host startup settings control `root_boundaries`, `shells`, `deny_tools` and `ask_tools` |

Owners can publish or roll back `workspace`, `files`, `search` and `terminal` under **Devices → Configuration**.

### Tool policies

Built-in device tools default to `allow`. Device rules override global rules, except that global `deny` and local `deny_tools` always block execution.
Local `ask_tools` requires human review for otherwise permitted calls.

| Policy | What happens |
| --- | --- |
| `allow` | Dispatch after scope and host checks. |
| `ask` | Wait in **Approvals** for a human decision. Time limits are 1–90 seconds for synchronous calls and 1–86,400 seconds for jobs. |
| `auto` | Send a masked copy of arguments to the caller's active provider in **Account settings → Review providers**. Uncertainty, provider failure or input over 64 KiB sends the decision to a human. Unavailable for `session_send`. |
| `deny` | Reject the call. |

Review providers support OpenAI Responses, OpenAI Chat Completions and Anthropic Messages.
Masking can miss secrets. Use a trusted HTTPS service.
Keep the timeout policy set to deny. Allowing on timeout can run a request without a response.
Requests flagged for destructive actions, suspected injection, ambiguous effects or restricted input are always denied on timeout.

[Custom capabilities](capabilities.md) in the host's `capabilities` list require human review by default.
`run_capability` validates arguments and invokes the configured program without a shell.
To grant one capability on a PAT, choose `cap.<name>`. Selecting `run_capability` covers all current and future capabilities on the selected devices.

### Background jobs and output

Use `submit_job` for work that must outlive an HTTP request.
Save the job ID and use the same grant with `get_job`, `list_jobs` or `cancel_job`.
Read incremental progress with `wait_seconds`, `since_seq` and `stream_generation`.
After a disconnect or Hub restart, check the original job before resubmitting.

Enable MCP output redaction under **Administration → Instance settings** or **Devices → Output redaction** to mask credentials, phone numbers, IP addresses and custom Go regex matches.
Reads, edits and searches of recognized source files skip built-in key-name matching.
Original files and stored job results remain unchanged. Protect database backups accordingly.

## Hub secrets and rotation

Keep secrets out of `hub.json`. Supply them through the Hub environment.
Generate each Base64 key independently with `openssl rand -base64 32`. An empty string is invalid for a primary key.

| Variable | Required for |
| --- | --- |
| `REMOTE_MCP_DATABASE_URL` | PostgreSQL 18 connection URL. |
| `REMOTE_MCP_ADMIN_TOKEN` | Private admin requests. Use 32–4096 printable ASCII bytes without spaces, for example `openssl rand -hex 32`. |
| `REMOTE_MCP_CONSOLE_SESSION_KEY` | Built-in Console sessions. Replacing it invalidates existing cookies. |
| `REMOTE_MCP_OAUTH_KEY` | Signing access tokens and rotating refresh tokens in `oauth_and_pat` mode. |
| `REMOTE_MCP_SECRET_ENCRYPTION_KEY` | Encrypting device configuration, OIDC client secrets and review API keys. Required for stored ciphertext and literal managed `terminal.env` values. |

OAuth and storage encryption each support up to four distinct previous keys, comma-separated without spaces.
Compose omits these by default. In `deploy/compose`, merge this into `docker-compose.override.yml` and keep key values in your private `.env`.

```yaml
services:
  hub:
    environment:
      REMOTE_MCP_OAUTH_KEY_PREVIOUS: "${REMOTE_MCP_OAUTH_KEY_PREVIOUS:-}"
      REMOTE_MCP_SECRET_ENCRYPTION_KEY_PREVIOUS: "${REMOTE_MCP_SECRET_ENCRYPTION_KEY_PREVIOUS:-}"
```

Back up the database and matching keys. Move the old primary to the corresponding `_PREVIOUS` list and set its replacement in the same change.
With a locally built image, run `docker compose up -d --no-deps --force-recreate --pull never hub`.
For Helm, update the Secret and restart the Deployment.

| Key | When to remove the old key from the runtime environment |
| --- | --- |
| Storage encryption | At startup, the Hub verifies protected columns and re-encrypts old values in one transaction. Check for `database secrets rewrapped` and a successful `/readyz` response |
| OAuth | Wait until all access tokens signed with the old key expire and the refresh retry window closes. Tokens default to 30 minutes (configurable from 15 to 60) and the retry window is 180 seconds |

Recreate the Hub after removing the old key. Store old keys securely for backup recovery.

## Back up, restore and troubleshoot

### Backup and restore

Back up PostgreSQL, `hub.json`, deployment settings and version identifiers. Store recovery keys separately and back up Agent workspaces and local settings on each device.
From `deploy/compose`, create a user-only database archive and check its table of contents.

```sh
umask 077
dump=$(mktemp "$HOME/remote-mcp.XXXXXXXX") &&
docker compose exec -T postgres pg_dump -U remote_mcp -d remote_mcp -Fc > "$dump" &&
docker compose exec -T postgres pg_restore --list < "$dump" >/dev/null &&
printf 'Archive: %s\n' "$dump"
```

Test restores in isolation, with production Agents and clients disconnected.

1. Create an empty PostgreSQL 18 database. Run `pg_restore --exit-on-error --no-owner -d remote_mcp_restore` as the target database role with the archive on stdin.
2. Start a matching Hub version with the restored database URL and keys.
3. Check readiness, administrator login, decrypted configuration and pending jobs. Look for grants revoked since the backup that the restore may have reactivated.
4. Stop the old Hub before cutover.

### Troubleshooting

With default Compose ports and Unix paths, run the first two commands on the Hub host and the last two on the Agent host.

```sh
curl -fsS http://127.0.0.1:8082/healthz
curl -fsS http://127.0.0.1:8082/readyz
"$HOME/.local/bin/agent" config check -config "$HOME/.config/ha1bara-remote-mcp/agent.json" -skip-token -json
"$HOME/.local/bin/agent" status -config "$HOME/.config/ha1bara-remote-mcp/agent.json"
```

| Symptom | Check |
| --- | --- |
| Hub not ready | Check `docker compose logs hub`, the database connection, lease and decryption keys. Root or the Hub UID must own `hub.json`. Remove group and other write permissions. |
| Built-in administrator locked out | In the Hub environment, pass the new password on stdin to `/hub -config /etc/remote-mcp/hub.json -recover-admin -user-id USER_ID`. Only active administrators qualify. Add `-username` if the account lacks a local username. |
| Agent offline | Local config checks skip the token and Hub connection. Check the service, WSS URL, proxy upgrades, device ID and enabled status. After token rotation, use `--set-token` or `-SetToken`. |
| Missing device credentials | Linux, Termux and macOS use `~/.config/ha1bara-remote-mcp/agent.env` (`0600`). Windows defaults to `%LOCALAPPDATA%\ha1bara-remote-mcp\agent.token.dpapi`, bound to the installing user. Foreground runs can read the token from the environment. |
| MCP returns 401 or 403 | For 401, check the bearer token and grant. For 403, check the request origin and browser fetch metadata. |
| Device missing or tool denied | Check device visibility, grant scope, PAT tool list and effective device policy. |

### Emergency controls

Send an empty POST with the admin bearer token to `/admin/pause`, `/admin/resume` or `/admin/revoke-all` on the private listener.
Revoking all invalidates OAuth grants and PATs instance-wide. Rotate affected device credentials separately.
