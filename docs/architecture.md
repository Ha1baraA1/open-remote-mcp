# Architecture and protocol

English · [简体中文](architecture.zh-cn.md)

[Home](../README.md) · [Quickstart](quickstart.md) · [Operations](operations.md)

[Ports](#2-listeners-and-lifecycle) · [Authentication](#3-authentication-and-console-api) · [Storage](#4-storage-locks-and-encryption) · [Approvals and jobs](#5-routing-approvals-and-jobs) · [Agent updates](#6-tunnel-and-agent-updates) · [Host permissions](#7-host-security-boundaries) · [Audit](#8-audit-traces-and-metrics) · [Source tree](#9-repository-layout)

## 1. Deployment and request flow

MCP clients send tool calls to the Hub's `/mcp` endpoint. The Hub authenticates each request and checks its arguments and scope.
The Hub handles device discovery, job queries and cancellation. The Agent on the target device reads files, runs commands and executes other device tools.

![After any required approval, jobs queue while synchronous calls proceed directly to dispatch checks. The Hub rechecks the grant and action before dispatching to the Agent.](images/tool-dispatch.svg)

The **Host Agent** (`cmd/agent`) runs under a regular user account on Linux, macOS 13+, Windows or Android (Termux).
It opens a WebSocket to the Hub, applies managed settings locally and runs tools with its OS account's permissions.
The Hub dispatches calls over that connection and retains grants after the Agent disconnects.

The **Hub** (`cmd/hub`) runs on Linux and stores accounts, grants, device configuration versions, approvals and job state in PostgreSQL 18.
An advisory lock limits each schema to one active Hub. Startup fails if the lock is unavailable.
Losing the lock cancels in-flight work and shuts down the Hub.

The [Helm chart](../deploy/charts/ha1bara-remote-mcp/README.md) runs one replica with the `Recreate` strategy and restarts it when `hub.config` changes.
Supply PostgreSQL, the Kubernetes Secret, Gateways and any external identity providers separately.

[Hub startup](../internal/app/hub) · [Lease guard](../internal/app/hub/lease_linux.go) · [Agent startup](../internal/app/agent)

## 2. Listeners and lifecycle

All four HTTP listeners default to loopback addresses under `listen`.
[Terminate TLS at the gateway](operations.md#expose-the-hub-over-https) for external access. Keep the Agent and Admin listeners private.
Loopback HTTP for `public_url` and `console_origin` requires `allow_insecure_loopback`.

| Listener | Default | Routes |
| --- | --- | --- |
| Public | `127.0.0.1:8080` | `/mcp` and, when enabled, OAuth, OIDC and discovery endpoints |
| Agent | `127.0.0.1:8081` | `/agent/connect` WebSocket with a per-device Bearer token and `X-Device-Id` |
| Admin | `127.0.0.1:8082` | `/healthz`, `/readyz`, `/metrics` and token-protected `/admin/{pause,resume,revoke-all}` |
| Console | `127.0.0.1:8083` | Embedded React app, JSON `/api/*` and user-scoped server-sent events (SSE) at `/api/events` |

Public routes have separate deadlines for body uploads, synchronous execution and streaming writes, plus limits on request size.
Admin writes reject requests with an `Origin` header or a nonempty `Sec-Fetch-Site`.
Use the Console to manage devices and client access. The Admin listener returns `404` for `/admin/devices` and `/admin/clients`.

On shutdown the Hub clears readiness, closes SSE streams, ends approval and job waits, stops the listeners and drains call history writes.
It closes Agent sessions (`manager_closed`), stops the job service, flushes telemetry and closes storage before releasing the lease.
If draining stalls, the Hub holds the lease until exit.

[Listeners](../internal/app/hub/listeners.go) · [Deadlines](../internal/mcpserver/cancellation.go) · [Admin](../internal/app/hub/admin.go) · [Lifecycle](../internal/app/hub/lifecycle.go)

## 3. Authentication and Console API

### MCP and OAuth

`/mcp` uses stateless Streamable HTTP.
The Hub checks the Bearer token on every request and returns a Bearer challenge if authentication fails.
`pat_only` accepts Console-issued personal access tokens (`rmcp_pat_...`).
The Hub stores their SHA-256 hashes in `access_tokens` and uses `pat:` grant IDs.
`oauth_and_pat` also accepts Ed25519-signed OAuth access tokens (JWTs).

The OAuth 2.1 server supports discovery, Client ID Metadata Documents (CIMD), dynamic client registration (RFC 7591), PKCE S256, strict redirect matching, consent, refresh tokens and revocation.
Confidential clients (`client_secret_basic`, `client_secret_post`) renew their client-bound random refresh token in place across a sliding window without single-use rotation.
Public clients (`none`) rotate refresh tokens on each use: for 180 seconds after rotation, retrying the previous token returns the same successor while it remains current, and reusing it after that window or after another rotation revokes the grant.
`REMOTE_MCP_OAUTH_KEY` supplies the root for the signing key and the public-client refresh-chain key. `REMOTE_MCP_OAUTH_KEY_PREVIOUS` supplies previous roots during rotation.
Upstream OIDC providers can handle OAuth login, Console login or both.

[MCP server](../internal/mcpserver) · [OAuth](../internal/oauth) · [OIDC](../internal/oidc)

### Console access and writes

`builtin` supports passwords and OIDC, signs an `HttpOnly` cookie and stores session hashes in `console_sessions`.
`proxy_header` accepts identity from a trusted direct proxy, which must overwrite any client-supplied identity header.

Console API writes check `Origin` and Fetch Metadata.

| Level | Requirement |
| --- | --- |
| L3 | An authenticated session |
| L2 | Recheck identity and permissions in the write transaction |
| L1 | Also require recent credential verification (`builtin`) or `X-Console-Reauth-Confirm: 1` (`proxy_header`) |

Relaxing a policy or expanding access can also require confirmation.
A missing confirmation returns `403 reauth_required`. API errors use RFC 9457 `application/problem+json`.

Edits to an existing device use `If-Match: "<generation>"`.
A generation mismatch under the device row lock returns `412 device_changed`, protecting a new registration that reuses an ID.
Batch updates carry the generations for all selected devices.
`POST /api/{device,token}-secrets/{key}/claim` reveals a device token or PAT. Each claim key works once.

[Routes](../internal/console/resource_routes.go) · [Guards](../internal/console/guard.go) · [Secrets](../internal/console/secrets)

### Execution history and live data

| Endpoint | Response |
| --- | --- |
| `GET /api/jobs` | The signed-in user's records. Set `mode` to `sync`, `async` or `all` |
| `GET /api/jobs/calls/{id}` | Synchronous call details and any retained result |
| `GET /api/jobs/{id}` | Background job details and any retained result |
| `GET /api/admin/audit/jobs` | Cross-account metadata for administrators. Lists and searches exclude target summaries |

Owners can see a [target summary](../internal/targetsummary) of up to 16 KiB.
It can include the redacted command and working directory for `run_command`. It omits the input text for `session_send`.

`GET /api/admin/dashboard` combines live device and process data with either counters since startup or retained execution records for `24h` or `7d`.
Historical windows group synchronous calls by start time and asynchronous jobs by finish time.
Historical device filters bind the owner, device ID and registration generation.
A bucket without retained samples has no measured value.

`GET /api/events` sends user-scoped invalidations. Clients refetch the affected resources and resynchronize on `resync` after an overflow.
Background reads send `X-Console-Passive: 1` to avoid extending the idle timeout.

[Execution records](../internal/console/jobs.go) · [Dashboard](../internal/console/dashboard.go) · [Events](../internal/console/events.go) · [Broker](../internal/console/eventstream/broker.go)

## 4. Storage, locks and encryption

At startup the Hub verifies the version and name of every recorded migration, then applies pending migrations under the migration lock.
Writes use `READ COMMITTED` and acquire the authorization lock, domain locks and row locks in that order where required.
Dispatch and result commits take a shared authorization lock. Pause and revocation take it exclusively.

With `REMOTE_MCP_SECRET_ENCRYPTION_KEY` configured, `secretbox.Keyring` uses AES-GCM envelopes (`enc:v1:<kid>:<payload>`), HKDF-derived domain keys and associated data identifying the record and field.
Startup fails if an encrypted record cannot be opened with the available keys.
The protected columns are listed below.

| Table | Columns |
| --- | --- |
| `device_config_versions` | `content`, `content_hash`, `env_origins_json`, `change_summary_json` |
| `device_config_state` | `reported_hash`, `desired_base_hash`, `reported_config`, `startup_config` |
| `oidc_providers` | `client_secret_enc` |
| `approval_upstream` | `api_key_enc` |

[Schema baseline](../internal/store/schema/initial.go) · [Migrations](../internal/store/schema/migrations.go) · [Lock registry](../internal/store/locks.go) · [Store](../internal/store) · [Column registry](../internal/store/device_config_encryption.go) · [Keyring](../internal/secretbox)

## 5. Routing, approvals and jobs

### Discovery and routing

`tools/list` publishes a static catalog with `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint` for each built-in tool.
`list_devices` reports visible devices and their availability.
Omit `device` only when it returns `default_device`. The resolver counts all enabled devices allowed by the account and grant, including hidden and offline devices.
A synchronous device call requires a live connection. A job can queue while the device is offline.

`get_device_context` returns runtime facts, device instructions in Markdown and a capability directory.
Pass `capabilities` to request only the selected input schemas.
Both discovery calls accept `include_global` to refresh account instructions, which also appear in `initialize` and `server/discover` with private cache scope.
Request capability schemas separately from global instructions.

The optional `activity` field in `get_device_context` covers only the current device connection and grant, including the caller's own requests.
The Hub updates `last_file_dispatch_at` or `last_execution_dispatch_at` when a file mutation or execution request enters the device's outbound queue.
Execution includes commands, custom capabilities and terminal operations that can execute input. Reads, job submission alone, approval and polling leave these times unchanged.
Each connection holds up to 128 grants. Timestamps expire after two minutes and may disappear on eviction, reconnection or Hub restart.
These hints cannot establish that an operation ran, another window is active or the device is idle.

[Context](../internal/mcpserver/context.go) · [Resolver](../internal/device/resolver.go)

### Policy and approval

- **Built-in tools.** Global `deny` and Agent `deny_tools` take precedence. Otherwise the device rule overrides the global rule, which defaults to `allow`.
  Agent `ask_tools` requires human approval for an otherwise permitted operation.
- **[Custom capabilities.](capabilities.md)** Policy, jobs and audit identify each `run_capability` action as `cap.<name>`. Only device rules apply. The default is `ask`.

Discovery marks only operations whose effective mode is `ask`.
A policy refusal returns `approval_source: "policy"` without creating an approval.
Resolved decisions identify `auto`, `human` or `timeout` and keep internal reason codes private.

**Timeouts.** The synchronous queue serializes human decisions and expiry. For jobs, the Hub locks the job and updates the approval in one transaction.
`EffectiveOnTimeout` forces denial for `destructive_action`, `injection_suspected`, `ambiguous_effect` and `input_restricted`.
Pending views, history and expiry use this effective action. Dispatch checks use the original `on_timeout`.

**Dispatch.** The Hub rechecks authorization and the approved action. The Agent verifies the fingerprint of the workspace, allowed roots and platform.
`GET /api/approvals/history` pages through the owner's decisions by `(resolved_at, id)`.
Links to execution details match the owner, device, tool and client plus the synchronous request ID or asynchronous job ID.

[Policy composition](../internal/store/policy_defaults.go) · [Router and queue](../internal/toolpolicy) · [Job decisions](../internal/store/job_approvals.go)

### Model review

`auto` sends at most one request per operation. Inconclusive reviews go to a human. `session_send` does not support model review.

- **Visibility.** For `run_command`, the model sees pipes, redirects and expansions in the command text. It cannot read local scripts the command references.
- **Redaction.** The Hub masks credentials in a review copy using built-in keys, `redaction.extra_keys` and `redaction.extra_patterns`. This covers sensitive `env` values for `run_command` and `session_start`. The dispatch fingerprint and Agent arguments use the original input.
  For file writes, the review copy identifies the condition and omits the revision value. Both synchronous approvals and jobs retain the original write condition.
- **Skipped requests.** The Hub skips the model request if the input is malformed, rule instructions contain sensitive data or the payload exceeds 64 KiB before or after filtering.

`GET` and `PATCH /api/account/approval-upstreams` share a revision across providers and rule sets. Each provider can reference one rule set from the same account.
Global policies also use the caller's active provider. The Hub rechecks the revision when sending the request and receiving the result.
Switching providers and switching back, or editing a referenced rule, changes the revision.

`POST /api/account/approval-upstreams/test` requires reauthentication and the same list revision.
It uses a server-defined sample, a draft provider and either a saved rule set or draft instructions.
Tests use the live input filter, fixed prompt, output contract, timeout and sanitized errors. They bypass the approval queue, history and device dispatch.

HTTPS uses the official SDKs. Explicit private HTTP uses the same transport restrictions and output checks but sends data in plaintext.
For authenticated OpenAI requests over private HTTP outside loopback, the adapter uses the SDK's request types with a direct HTTP POST.

[Review input and prompt](../internal/toolpolicy/approval_gate.go) · [Adapters](../internal/autoreview)

### Persistent jobs and progress

An HTTP disconnect cancels a synchronous call. A persisted job outlives the submitting request.
`timeout_seconds` bounds execution. `wait_seconds` limits how long the current request waits.
`submit_job`, `get_job`, `list_jobs` and `cancel_job` operate within the current grant.

The [`pwd` job in the quickstart](quickstart.md#approve-a-command-optional) requires human review. If the deadline passes without approval, the job does not run.

![Approval moves a job from pending_approval to queued, then running, then succeeded or failed. Rejection ends in denied and expiry in approval_timeout.](images/job-approval.svg)

- **Pending approval.** In `pending_approval`, `approval_expires_at` indicates a pending human decision. Without it, model review is in progress.
- **Other nonterminal states.** Jobs in `queued`, `running` or `orphaned` have no final result yet.
- **Terminal states.** `succeeded`, `failed`, `cancelled`, `denied` and `approval_timeout`. Cancellation can precede cleanup and leaves earlier side effects in place.

| Operation | Parameters |
| --- | --- |
| Retry a submission | Reuse `idempotency_key` while the record exists. `job_submission_keys` stores digests per owner and grant |
| Page through jobs | `list_jobs` uses a cursor based on `(created_at, job_id)` |
| Replay events | Call `get_job` with `include_result=false` and omit `since_seq` |
| Read new events | Pass the previous `last_seq` as `since_seq` with `stream_generation` and a positive `wait_seconds`. Check `events_truncated` for gaps |

When `submit_job` returns a complete, untruncated `run_command` or `run_capability` result, output appears once in `job.result` with `events=[]`, even for a nonzero exit.
Running jobs and incomplete or truncated results can still include progress.

Each persisted `job_id` executes at most once. The Hub rechecks the grant at result commit and acknowledges the Agent's result only after confirming a terminal state.
After an uncertain write, `confirmTerminal` compares the stored job identity, status, error code, revision and finish time.
The Hub clears arguments on completion and retains metadata, including the target summary.

[Jobs](../internal/jobs) · [MCP job tools](../internal/mcpserver/jobs.go)

### Output redaction

The Hub applies enabled global and device rules to MCP text output. Files, image bytes and stored job results remain unchanged.
For recognized source file extensions, `read_file.content`, `edit_file.diff` and `search_content` hits and context skip built-in key-name checks.
The Hub scans individual lines and the full search window, sharing masks across overlapping hits by original path and line number.
Commands, progress and unknown or missing paths keep key-name checks.
Built-in credential formats, custom regular expressions and enabled phone/IP rules still apply. IP rules exempt documentation ranges and three standard IPv6 prefix literals.
Diagnostic logs have separate `redaction.extra_keys` and `redaction.extra_patterns` settings.

[Projection](../internal/mcpserver/redaction.go) · [Rules](../internal/config/output_redaction.go)

## 6. Tunnel and Agent updates

Each WebSocket text frame carries one typed `Envelope`.
The Hub distinguishes connection generations by `conn_id`. Heartbeat and inactivity deadlines detect stalled connections.
An authentication rejection, device revocation, disabled account or takeover by another Agent instance cancels outstanding jobs on the Agent.
On reconnect, the Agent reports active jobs and results awaiting acknowledgment.
`config.set` carries `base_version` and `base_hash`. The Agent reports the outcome in `config.ack`.
Separate handlers manage runtime settings (`runtime.set` and `runtime.ack`) and updates.

[Envelope](../internal/tunnel/proto/envelope.go) · [24 reference frames](../internal/tunnel/proto/testdata/frames) · [Control plane](../internal/tunnel/hub)

| Identifier | Version | Where to check |
| --- | --- | --- |
| Database schema | `3` | `initial`, `002_execution_target_summary`, `003_sync_call_result` |
| Release index and manifest | `1` | `schema` in `index.json` and `<version>/release.json` |
| Hub–Agent tunnel | `1` | `tunnel_proto` in `-build-info`, the index entry and the manifest |

### Release artifacts and trust

Tags matching `v*.*.*` trigger separate release jobs.

- **Hub.** GHCR hosts the Linux images (`amd64` and `arm64`) and Helm chart.
- **Agent.** Targets include Linux, macOS and Windows on `amd64` and `arm64`, and Android on `arm64`.
  The job runs only when `AGENT_RELEASE_VERIFY_KEYS` is set and requires `AGENT_RELEASE_SIGNING_KEYS` for signing.
  GitHub Pages hosts the catalog. GitHub Releases contain binaries, Windows ZIPs, a manifest and checksums.

`agent_release_base_url` defaults to `https://ha1baraa1.github.io/open-remote-mcp/releases` and supports [self-hosted HTTPS sources](operations.md#online-installation-and-self-hosted-releases).
Set it to `"none"` to disable discovery and Console installer downloads. The Console needs a source and verification keys to generate scripts.
The Hub rechecks the selected source, version and manifest SHA-256 against a refreshed index.

Ed25519 signatures cover asset and installer claims (`ha1bara-remote-mcp-asset-v1` and `ha1bara-remote-mcp-installer-v1`).
The Hub uses `agent_release_verify_keys` and the Agent uses `release_verify_keys`. Both default to keys embedded at build time.
**Each side skips signature verification if it has neither configured nor embedded keys.**

**Agent self-update** requires a release build, a writable installation and a WSS or loopback connection.
The Agent checks `allowed_release_origins`, target platform, file size and SHA-256 before staging the update.
Once active work finishes and `update.commit` arrives, it replaces the binary atomically and confirms the update on registration.
The five-file Windows ZIP includes `cmd/agent-recovery` for interrupted replacements and `SupervisorJob.cs` for process-tree cleanup.
A tunnel protocol mismatch requires a compatible Agent installed manually or through the installer.

[Release format](../internal/agentrelease) · [Agent update](../internal/agentupdate) · [Installers](../deploy/installer) · [Release workflows](../.github/workflows)

## 7. Host security boundaries

`workspace` is the base for relative paths and the default working directory for commands.
**`files.allowed_roots` only limits file and search tools.** Shells and custom capabilities run with the Agent account's OS permissions.
For isolation, see the [disposable Linux Agent example](../deploy/agent-linux/README.md).

### File access

For each dispatch, `fspolicy` takes a fixed view of allowed roots, denied names and paths, read-only subtrees and isolated configuration and state paths.
Both ends account for case folding on macOS and Windows. `ManagedConfig` hashes remain platform-independent.

Linux, Android and macOS use `hostfs` to pin directory and file handles.
Darwin uses `O_EVTONLY | O_SYMLINK | O_NONBLOCK`, `F_GETPATH` and `RenameatxNp(RENAME_EXCL)`.
New files are published atomically without overwriting an existing path. An explicit `mode` is applied to the staged file and checked before publication.
Replacements preserve owner, group, mode and extended ACLs (`system.posix_acl_access` on Linux and Android, `com.apple.system.Security` on macOS).
An explicit replacement mode requires a matching existing mode and no extended ACL.
Windows rejects `mode` and uses `winsec` for NT handles, reparse point checks and ACL verification.

**[Conditional file writes](clients.md#editing-a-file-in-multiple-windows)** use a whole-file revision. By default, each `read_file` call streams the entire file through one handle, even for a single page. Each page is read independently. Use `include_total_lines` to require an exact line count.
The Agent uses a random per-process key to compute HMAC-SHA256 over the grant ID, canonical path, file identity and all raw bytes. Restarting the Agent invalidates revisions. Reconnecting alone preserves them.
`allow_lossy=true` omits the revision. Content takes priority when space is tight, so the revision is either complete or absent. If redaction would change it, the Hub removes it and sets `revision_unavailable=true`.

The Agent checks the revision and commits under the same process-local path lock, returning the revision of the staged file it published. Writes to different files can proceed independently.
A match verifies the current baseline only. It cannot rule out intervening changes, grant access or make changes to multiple files atomic.
`move_file` still refuses to overwrite a destination and does not check the source revision. Other Agent processes, editors, commands and generators operate outside the lock.

### Commands and sessions

`run_capability` runs a host-defined executable and argument template directly, without shell expansion.
Put multiline scripts in `command` when the program needs `stdin` for data.
`procgroup` cleans up the process group when a command exits. Detached descendants may survive.
If the Agent reports `command_timeout` or `timeout` for `run_command`, check background services, processes, locks and output files before retrying.
Work handed off to another service can continue after the timeout.

| Platform | Process management | Terminal |
| --- | --- | --- |
| Linux, Android | `pidfd`, `Wait4` | `session_*` uses isolated `tmux` sessions |
| macOS | `kqueue`, `EVFILT_PROC`, `KERN_PROC_PGRP` | `session_*` uses isolated `tmux` sessions |
| Windows | Job Object | `run_command` uses PowerShell 7. `session_*` is disabled |

On Windows, the Agent sets `$ProgressPreference = 'SilentlyContinue'` before loading PowerShell profiles to suppress progress records on `stderr` by default.
A later successful command can leave `exit_code=0` after an earlier error. Check `stderr`, use `-ErrorAction Stop` on critical cmdlets and check `$LASTEXITCODE` after native programs.

Per-call `env` overrides apply to the target shell only.
Windows passes them through a bootstrap pipe after profiles load.
Unix sessions use a peer-authenticated socket (`SO_PEERCRED` on Linux and Android, `LOCAL_PEERCRED` and `LOCAL_PEERPID` on macOS).
The Agent reserves its token variable and the `REMOTE_MCP_` and `AGENT_RELEASE_SIGNING_` prefixes.

[hostfs](../internal/hostfs) · [winsec](../internal/winsec) · [fspolicy](../internal/executor/fspolicy) · [procgroup](../internal/procgroup) · [terminal](../internal/terminal)

## 8. Audit, traces and metrics

The Hub classifies synchronous outcomes once at the MCP boundary, outside policy and routing locks.
Structured audit logs (`event="audit"`, `audit_type`, `outcome`) include correlation IDs, argument shapes and sizes. They omit raw paths, commands, file contents and credentials.
Execution history is separate and can retain results.
`telemetry.otlp_endpoint` enables Hub trace export. Only the Hub links OpenTelemetry and Protobuf.
The Admin listener exposes Prometheus metrics at `/metrics`.

[MCP audit](../internal/mcpserver/audit.go) · [Telemetry](../internal/telemetry) · [Metrics](../internal/app/hub/metrics_linux.go) · [Alerts](../deploy/examples/prometheus-monitoring.yaml)

## 9. Repository layout

```text
cmd/
  hub/                   # Linux Hub and administrator CLI
  agent/                 # Agent service, diagnostics, status, and reset commands
  agent-recovery/        # Windows interrupted-update recovery helper
  agent-release/         # Build, sign, publish, and index Agent releases
  chart-release/         # Pin the Hub image digest and package the Helm chart
internal/
  app/{agent,hub}/       # Runtime wiring, listeners, lease, and lifecycle
  config/                # HubConfig, AgentConfig, and redaction policies
  agentconfig/           # Private local state, receipts, and runtime lock
  agentrelease/          # Release catalog, artifact format and signature checks
  agentupdate/           # Verified staging, atomic activation, and Windows recovery
  console/               # Console HTTP routes, auth, guards, and SSE (+ apitest, eventstream, secrets)
  store/                 # PostgreSQL store, locks, and encryption (+ schema, storetest)
  targetsummary/         # Redaction and formatting of execution targets
  oauth/                 # OAuth 2.1 authorization server, CIMD, DCR, and tokens
  oidc/                  # Upstream OIDC providers and login flows
  mcpserver/             # Streamable HTTP MCP server, audit, redaction, and job tools
  toolpolicy/            # Policy evaluation and single-resolution sync approvals
  jobs/                  # Persistent job scheduler, dispatch, and strict recovery
  tunnel/{agent,hub,proto,tunneltest}/
                         # Outbound WebSocket sessions, wire contract, and handlers
  device/                # Shared device, tool, policy, and execution contracts
  executor/              # File, image, and command backends
    fspolicy/            # Allowed roots, path restrictions, and isolation
    search/              # File listing and content search
  hostfs/ winsec/ procgroup/ terminal/
                         # Host filesystem, ACL, process-tree, and tmux boundaries
  telemetry/             # Hub tracing, logging, and outcome classification
web/                     # React Console and embedded HTTP assets
  tests/{node,browser}/  # Node and browser checks grouped by feature
deploy/                  # Hub Dockerfile, Compose, and configuration examples
  agent-linux/           # Isolated Linux Agent container example
  charts/                # Helm chart and its rendering tests
  installer/             # Embedded Agent installers and platform assets
    {darwin,linux,windows}/
scripts/ci/              # Helm installation and macOS verification scripts
integration/             # End-to-end Hub + Agent tests on PostgreSQL
```
