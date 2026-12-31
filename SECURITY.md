# Reporting a security vulnerability

English · [简体中文](SECURITY.zh-cn.md)

If a client reaches a device outside its grant, an operation bypasses approval, or a response exposes another account’s data, report it privately.
If a credential may already have leaked, [contain the incident](docs/safety.md#if-something-runs-unexpectedly-or-a-credential-leaks) first.

## Where to report

1. Open the [repository’s Security tab](https://github.com/Ha1baraA1/open-remote-mcp/security) and click **Report a vulnerability** to submit a private report.
2. If the button is missing, you can open an issue to ask how to contact a maintainer.
   Keep vulnerability details, logs and attachments out of public issues, pull requests and discussions.

## What to include

- The affected Hub and Agent versions or commit IDs, operating system and client.
- The access needed, relevant device and tool scopes, approval policy and expected behavior.
- Minimal steps using test data on a system you control, what happened and who could be affected.

Replace real accounts, hosts, paths and device IDs with examples.
Omit credentials, cookies, private keys, connection strings and raw tool output.
Please coordinate disclosure with the maintainers before publishing details or a fix.
