# Build and run locally on Linux

[README](../README.md) · English · [简体中文](quickstart.zh-cn.md)

Run the Hub, Agent and MCP client on one Linux machine and read `Taskfile.yml` with a read-only token.
Before connecting other devices, read [Risks and safeguards](safety.md) and the [deployment guide](operations.md).

## Start the Hub

- **Requirements.** Bash, Docker with Compose, Go 1.26 (tested with 1.26.10), OpenSSL and curl 7.71+. The first build needs internet access.
- **Availability.** Check that ports 8080–8083, Compose project name `mcp-demo` and image tag `open-remote-mcp:local` are free.

Run the commands as a regular user from the root of a fresh checkout.
Keep `deploy/compose/.env` private. The `init.sh` script writes the database password and Hub keys there.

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

curl retries if the connection resets during startup.
Once it prints `ready`, create an administrator in the [local Console](http://127.0.0.1:8083) and add `workbench` under **Devices**.
Leave the page open. It shows the device token only once.

## Connect your first device

Build the Agent in the same terminal. Put only `Taskfile.yml` in its workspace and keep the configuration outside it.

```bash
demo=$(mktemp -d)
mkdir "$demo/work"
cp Taskfile.yml "$demo/work/"
go build -o "$demo/agent" ./cmd/agent
printf '%s\n' "$demo/agent.json" "$demo/work"
```

1. Save the Console's `agent.json` at the first path printed above.
2. Set `workspace` to the second path. Set `files.allowed_roots` and `local_restrictions.root_boundaries` to arrays containing only that path.
3. Keep the URL `ws://127.0.0.1:8081/agent/connect`. Run the command below, enter the **device token** when prompted and leave the Agent running.

```bash
chmod 600 "$demo/agent.json"
(
  read -rs -p 'Device token ' REMOTE_MCP_AGENT_TOKEN
  printf '\n'
  export REMOTE_MCP_AGENT_TOKEN
  "$demo/agent" -config "$demo/agent.json"
)
```

## Connect your MCP client

> [!WARNING]
> Personal access tokens (PATs) allow all tools by default. Even read-only clients may send file contents to a model provider.

Once `workbench` is online, open **Access Tokens**.
Under **Allowed devices**, choose **Selected devices** and select only `workbench`. Set **Allowed tools** to **Read-only files & search**, then create a short-lived PAT.
The device token stays with the Agent. Keep both tokens out of chat.

**[Local client.](clients.md)** Connect to `http://127.0.0.1:8080/mcp` over Streamable HTTP using the PAT as a bearer token.
Verify the device and workspace with `list_devices` and `get_device_context`, then use `read_file` to read `Taskfile.yml` on `workbench`.

<details>
<summary>Test the PAT with curl without configuring an MCP client</summary>

In another Bash terminal, list the devices the PAT can access.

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

Check that `structuredContent.devices` lists only `workbench` and that it's online. For an event stream, look on the `data:` line.
To read the file, replace the JSON in single quotes after `-d` with this request and run the command again.

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"device":"workbench","path":"Taskfile.yml","start_line":16,"end_line":33}}}
```

</details>

## Did it read the right file?

| Tool | Expected result |
| --- | --- |
| `list_devices` | Only `workbench` with `online` set to `true` |
| `get_device_context` (client) | The workspace matches the second path printed above |
| `read_file` | The `web` task on lines 16–33 contains `npm test` and `npm run build` |

If the contents differ, check the workspace and relative path first.
`task web` doesn't install dependencies. For a real build, run `npm ci` in the full checkout's `web/` directory. See the [development guide](../CONTRIBUTING.md).

## Approve a command (optional)

For file access only, skip to [cleanup](#clean-up). To run one fixed program with restricted arguments, see [Custom capabilities](capabilities.md).

**A shell has the Agent account’s permissions, even outside the file roots.** Use a dedicated low-privilege account or [an isolated environment](../deploy/agent-linux/README.md).

1. Open **Policies**, click **View policies** for `workbench` and edit `run_command`.
2. Change **Device setting** to **Human review** (`ask`). Keep the default deadlines and check that the preview says **No execution on expiry**.
3. Click **Stage changes**, **Review changes**, then **Save changes**. Check that the effective policy is **Human review**.
4. Create a separate PAT for `workbench` alone. Under **Custom tools**, select only `run_command`.

Switch the client to the new PAT and submit `pwd` with `submit_job`.

```json
{"device":"workbench","tool":"run_command","arguments":{"command":"pwd"},"wait_seconds":0}
```

Expect `job.status` to be `pending_approval`. If the job has already run, stop and check the effective device policy.
Under **Approvals**, verify the device, working directory and command. Click **Approve once** only for this `pwd` request.

Expect exit code `0` and the Agent's working directory on standard output.

- **Console.** Open the job under **Executions**.
- **MCP.** Call `get_job` with the same PAT. Pass `job.job_id` from `submit_job` as `job_id` and set `include_result: true`.
  If the status is `running`, check again later. Once it reaches `succeeded`, check `job.exit_code` and `job.result.value.stdout`.

## Clean up

1. Under **Access Tokens**, open each demo PAT's details and revoke it. Listing devices with a revoked token should return HTTP 401.
2. Press Ctrl+C in the Agent terminal. Verify that `$demo` points to this demo's temporary directory before removing the binary, configuration and sample files.
3. From the repository root run `(cd deploy/compose && docker compose -p mcp-demo down)`.

The database volume and `.env` persist. Reuse the administrator account and keys next time. Rotate a lost device token in the Console.
