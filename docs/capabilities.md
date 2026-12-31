# Custom capabilities

English · [简体中文](capabilities.zh-cn.md)

[Home](../README.md) · [Quickstart](quickstart.md) · [Operations](operations.md) · [Safety](safety.md)

`device_time` lets a client check a device’s clock without shell access.
The Agent runs `/usr/bin/date`. The client can only choose between UTC and local time.

## Define the capability on the device

On the Linux device `workbench` from the [quickstart](quickstart.md), check that `/usr/bin/date` is GNU `date`.
Press Ctrl+C to stop the Agent. Keep the terminal open to preserve `$demo`.
Add `capabilities` to the top level of `$demo/agent.json`, keeping the existing settings. If the array exists, append just the new entry.

```json
{
  "capabilities": [
    {
      "name": "device_time",
      "summary": "Show the device clock in UTC or local time.",
      "executable": "/usr/bin/date",
      "params": {
        "utc": {"type": "boolean", "default": true}
      },
      "argv": [
        {"flag": "--utc", "param": "utc"},
        {"lit": "+%Y-%m-%d %H:%M:%S %z"}
      ],
      "max_timeout_seconds": 5,
      "require_approval": true
    }
  ]
}
```

With `utc: true` (the default), the Agent runs `date --utc`. With `utc: false`, it omits `--utc`.
The format string, including spaces, stays a single argument.

Check the local configuration without a device token.

```bash
"$demo/agent" config check -config "$demo/agent.json" -skip-token -json
```

Once the check passes, [restart the Agent](quickstart.md#connect-your-first-device) with the original device token.
The Agent loads capabilities at startup. The Console can’t edit them.

## Grant access and verify the result

When `workbench` is online, create a short-lived personal access token (PAT) under **Access Tokens**.
Select only `workbench` and, under **Custom tools**, only **`cap.device_time`**.
Selecting `run_capability` grants all current and future capabilities on the selected devices.

Call `list_devices` with the new PAT.
Check for `device_time` in `capabilities` and `cap.device_time` in `ask`.
Call `get_device_context` to inspect the input schema.

```json
{"device":"workbench","capabilities":["device_time"]}
```

Use `submit_job` so the request can wait for approval after the client disconnects.
Set `tool` to `run_capability` and `capability` to the bare name `device_time`.

```json
{
  "device": "workbench",
  "tool": "run_capability",
  "arguments": {
    "capability": "device_time",
    "arguments": {"utc": true}
  },
  "timeout_seconds": 5,
  "wait_seconds": 0
}
```

1. Check that `job.status` is `pending_approval`. Save `job.job_id`.
2. Under **Approvals**, verify the device, capability and `utc` value, then click **Approve once**.
3. Use the same PAT to call `get_job` with `job_id` and `include_result: true`.
   Once `job.status` is `succeeded`, `job.result.value.stdout` should show the current UTC time and offset `+0000`.

Revoke the test PAT. To remove the capability, delete its entry from `agent.json` and restart the Agent.

## Adapt the example

The Agent passes `argv` directly to the program without shell expansion.
The program runs with the Agent account’s permissions. `files.allowed_roots` does not restrict it.
Keep the executable and all files in `protected_paths` outside the workspace and allowed file roots.

| Input | Declaration | Example `argv` entry |
| --- | --- | --- |
| Fixed argument | No parameter | `{"lit":"status"}` |
| Positional string | Restrict values with `enum` or `pattern` | `{"param":"profile"}` |
| Integer option | Set both `min` and `max` | `{"flag":"--lines","param":"lines","join":"="}` |
| Boolean switch | Emit the flag only when true | `{"flag":"--utc","param":"utc"}` |

Choose either `required: true` or `default`. Omit both for an optional parameter.
Capabilities use only the device policy, which defaults to `ask`. With `require_approval: true`, a human must approve even if the policy allows automatic execution.

On `approval_context_changed`, check the definition, executable and protected files for changes. Restart the Agent, fetch the new schema and request fresh approval.
