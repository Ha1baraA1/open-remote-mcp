# Risks and safeguards

English · [简体中文](safety.zh-cn.md)

[README](../README.md) · [Quickstart](quickstart.md) · [Deployment](operations.md)

## Start with a copy

1. Run the Agent under a dedicated, unprivileged account. Copy only test files into an empty directory. Exclude keys, personal data, production settings, cloud credentials and browser profiles.
2. Create a short-lived personal access token (PAT). Under **Selected devices**, choose only the test machine. **All tools are allowed by default.** Select **Read-only files & search** for this test.
3. Read a known file. Check the device ID, working directory and contents.
4. Revoke the PAT, review the execution history and remove the copy. Test a restore before connecting important data.

## Permissions and approvals

An AI assistant may choose the wrong device or follow instructions embedded in logs, code or tool output.
Asking it to “only read” leaves the token’s permissions unchanged.

| Action | Risk | Recommendation |
| --- | --- | --- |
| Hide a device | Clients can still access it by ID | Remove the device from the grant or revoke the grant |
| Limit tools | One PAT’s tool list applies to all selected devices. `allowedTools: []` allows all tools | Use per-device policies or separate PATs |
| Share a script | `run_capability` grants access to all current and future capabilities on the selected devices | Inspect the script, restrict its arguments and grant one [custom capability](capabilities.md) by its `cap.<name>` identifier, such as `cap.test` |
| Approve commands | A review model may make mistakes. Allowing on timeout can run commands without confirmation | Grant shell access separately. Require human review for commands, writes and deployments. Check for **No execution on expiry** |

Before approving, verify the device, working directory, full arguments and script source. Reject requests you can’t verify.

## Where the data goes

- **Model provider.** Clients may send file contents, search results, images and command output. Even read-only access can disclose file contents.
- **Review provider.** With `auto` enabled, the Hub also sends masked arguments to the review model. The providers may differ. Check sharing permissions and retention policies for both.
- **Hub database.** After the Hub clears job arguments, each execution record can still hold up to 16 KiB of target details, including redacted commands and paths.
  New `session_send` summaries omit the input text. Older records, approvals and terminal output may still contain it.

Output redaction can miss credentials. It leaves source files, original results in the database and previously shared data untouched.
Keep secrets out of command lines. Restrict access to records and backups, set retention periods and check logs, screenshots and bug reports before sharing.

## Commands and background jobs

`workspace` sets the default working directory. `files.allowed_roots` limits file and search tools only.
**Shell commands run with the Agent account’s OS permissions.** `run_command` and `session_*` can reach other directories, network services, existing sessions and processes owned by that account.

- Builds and tests can run repository scripts, exhaust disk space, incur charges or change external services.
  Run unfamiliar code in a disposable copy with [isolated accounts, mounts and networking](../deploy/agent-linux/README.md) and resource limits.
  Keep host Docker sockets, SSH agents and personal home directories out of that environment.
- Physical equipment can cause injury. Test in isolation and keep travel limits, power cutoffs and emergency stops under independent control.
- Jobs can keep running after you disconnect. Use the job ID to check progress and verify the device state before retrying.
  Cancelling a job or revoking access cannot recall a request, restore an overwritten file or take back data already shared.

## Protect the Hub and devices

- Create the first administrator on a restricted network. Use HTTPS and WSS across machines. Keep the Admin listener on port `8082` private.
- Restrict access to administrator accounts, the database, keys and backups. Limit who can change grants and policies.
- Give device tokens only to Agents. Keep PATs out of chat.
- Check the download source and verification keys before updating. Some custom builds skip signature verification when keys are missing. See the [deployment guide](operations.md).

## If something runs unexpectedly or a credential leaks

1. Revoke the affected PAT or OAuth grant. If necessary, disable the device, stop the Agent or isolate the network. Check for active processes and external tasks.
2. Preserve execution records. Check the device, time, arguments and impact. Rotate exposed device tokens and other credentials. Changing the Console password leaves client grants intact.
3. Restore data from trusted backups and check external services. Test a narrower grant on a copy before reconnecting.

If you suspect a vulnerability, follow the [security reporting guidelines](../SECURITY.md).
Keep vulnerability details out of public issues.

Operators and users must obtain authorization, comply with applicable law and assume the risks of use.
The software is provided as is. See the [MIT License](../LICENSE) for the disclaimer and limitation of liability. Any liability that applicable law prohibits excluding or limiting remains in effect.
