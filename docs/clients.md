# Connect an MCP client

English · [简体中文](clients.zh-cn.md)

[Home](../README.md) · [Quickstart](quickstart.md) · [Deployment](operations.md)

Use **Streamable HTTP**. Replace `https://mcp.example.com/mcp` with your Hub's `public_url` followed by `/mcp`.
On the machine running the [Compose demo](quickstart.md), use `http://127.0.0.1:8080/mcp`.

| Sign-in method | Examples | Scope |
| --- | --- | --- |
| OAuth | [Codex CLI](#codex-cli), [Claude Code](#claude-code), [ChatGPT](#chatgpt) | Verify the Hub and client in the browser, then select devices |
| Personal access token (PAT) | [Codex CLI](#codex-cli), [Cursor](#cursor) | Select devices and tools in the Console |

The default `oauth_and_pat` accepts either method per connection. A `pat_only` Hub accepts only PATs.
For a CLI with a local HTTP callback, enable `oauth.allow_loopback_redirects` on the Hub.

**PATs allow all tools by default.** Under **Access Tokens**, select one test device and set **Allowed tools** to **Read-only files & search** before creating a short-lived PAT.
Pass it to the client through `REMOTE_MCP_TOKEN`. Keep it out of chat, shell history and project files. Only the Agent uses the device token.

## Codex CLI

**OAuth.** Add the server and authorize access in your browser.

```bash
codex mcp add open-remote --url https://mcp.example.com/mcp
```

If you still need to sign in, run `codex mcp login open-remote`.

**PAT.** Use this command instead. Pass `REMOTE_MCP_TOKEN` to [Codex CLI](https://developers.openai.com/codex/mcp/) each time it starts.

```bash
codex mcp add open-remote --url https://mcp.example.com/mcp --bearer-token-env-var REMOTE_MCP_TOKEN
```

## Claude Code

Run this command in your project directory.

```bash
claude mcp add --transport http open-remote https://mcp.example.com/mcp
```

In [Claude Code](https://code.claude.com/docs/en/mcp), enter `/mcp`, select `open-remote` and complete OAuth in your browser.

## Cursor

Merge this entry into [Cursor's MCP configuration](https://cursor.com/docs/context/mcp) in `~/.cursor/mcp.json`.
Keep the variable reference and start Cursor with `REMOTE_MCP_TOKEN` in its environment.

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

ChatGPT needs a reachable [public HTTPS endpoint](operations.md#expose-the-hub-over-https).
Your account and workspace must allow [custom MCP servers](https://developers.openai.com/plugins/deploy/connect-chatgpt).

1. In [ChatGPT Plugins](https://chatgpt.com/plugins), select **+** → **Add custom MCP server**. Enter a name, description and the full HTTPS URL ending in `/mcp`.
2. Choose OAuth. Check the [callback URL](https://developers.openai.com/plugins/build/auth) shown by ChatGPT.
   For `https://chatgpt.com/…`, add `chatgpt.com` to `oauth.allowed_redirect_hosts` in `hub.json` and restart the Hub.
3. Review the warning, create the plugin, authorize access and verify the tools. Select the plugin with `@` in a new chat.

## Verify the connection

Use `list_devices` to check that the device is online, then call `get_device_context` with its ID to verify the workspace before reading files.
You can also [test a PAT with curl](quickstart.md#connect-your-mcp-client).

## Editing a file in multiple windows

**Create files with `if_absent=true`. To change an existing file, copy `file_revision` from the `read_file` result you worked from into `if_revision`.**
Reading a few lines gives you a revision for the whole file. After a search, read the matching section before editing.

| Operation | File tool arguments |
| --- | --- |
| Create | Call `write_file` with `{"device":"workbench","path":"a.txt","content":"x=1","if_absent":true}`. Missing parent directories are created automatically |
| Replace | Call `write_file` with `path`, the complete `content` and `if_revision`. Supply exactly one of the two conditions |
| Edit | Put `if_revision` alongside `path` in `edit_file`. Supply one revision for a text replacement, a line range or an entire batch of `edits` |

For example, to submit an edit with `submit_job`, replace the sample revision below with the value returned when you read `a.txt` and generate a fresh idempotency key.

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

If another window changes `x=1` to `x=10` while the job awaits approval, the edit fails with `file_changed`. A change on another line also conflicts.
If two windows create the same file, the second gets `file_exists`.
Check `isError` and `structuredContent.status` for synchronous calls. A conflicting job ends in `failed`. Check `job.error_code` even when using `get_job` with `include_result=false`.
**After a conflict, reread the file, compare changes and revise the edit.** Reuse the idempotency key only for an identical job submission. Changing the revision requires a new key and may require fresh approval.
A conflict alone does not trigger human approval. If the client can preserve the other changes, it can submit a revised edit under the current approval policy.
Ask the user to resolve incompatible changes. Never switch from `file_exists` to an overwrite automatically.

For a follow-up edit, use the `file_revision` returned by the successful write. For jobs, call `get_job` with `include_result=true` and use `job.result.value.file_revision`.
When the Agent has little space left for pending results, a successful file write job may return only the revision and `truncated=true`. Reread the file to verify the change. Do not replay the write.
Combine pages only if their revisions match. Never overwrite a whole file with partial, truncated or redacted text.
If the revision is missing, disable `allow_lossy` and read a smaller range. Stop if the revision is still missing.

`file_published_unsynced` means the file was created or replaced, but directory sync failed and durability is uncertain.
If a queued write loses its reply, `execution_outcome_unknown` means the change may already be on disk. Check the original job and the file before making further changes.
For jobs terminated without an execution receipt, check `job.status` and `job.error_code` even when `job.is_error` is false.
See [file access](architecture.md#file-access) for the scope of this protection.

## Troubleshoot sign-in and renewal

OAuth access tokens last 30 minutes by default.
Refresh tokens expire 30 days after issue or renewal, at most 90 days after the initial grant. Authorize the client again on expiry.

- **OAuth fails before consent.** Check that the proxy forwards `/.well-known/*`, `/oauth/*` and `/oidc/*` to the Hub's public listener.
  Register the [client's HTTPS callback host](operations.md#console-login-and-mcp-grants) on the Hub and the Hub's OIDC callback with the identity provider, such as Google.
- **Each renewal prompts for sign-in.** The Hub issues refresh tokens only if `grant_types` includes `refresh_token`. The client must use the token (and, for public clients, save its rotated replacement).
- **Refresh returns `invalid_grant` after a disconnect.** Public clients (`none`) rotate refresh tokens on each use (confidential clients renew in place): if the response was lost, retry with the previous refresh token within [180 seconds of rotation](architecture.md#mcp-and-oauth) only while its replacement is still current.
  Reusing the old token after that window or another rotation revokes the grant.
  Check the Hub logs for `oauth.revoke` with `reason=refresh_replay` and `outcome=ok`. Stop clients sharing stale credentials and sign in again.
- **A PAT returns HTTP 401.** Check the client's environment. Replace an expired or revoked PAT in the Console and restart the client with the new value.
