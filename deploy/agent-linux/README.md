# Disposable Linux Agent

English · [简体中文](README.zh-cn.md)

Use a Rootless Docker container or a KVM guest to run reviewed jobs on a disposable copy of your files.
You create and tear down the environment.
Both examples build the Linux Agent from the same source as the Hub and work without published Agent binaries.
For a local trial, see the [quickstart](../../docs/quickstart.md). For a long-lived installation, see [Install an Agent](../../docs/operations.md#install-an-agent).

Use a different device ID and device token for each environment.
In the Console, set the device scope of the MCP client's PAT or OAuth grant to `selected` and choose only that device.
Hiding another device from the device list still permits calls to it by ID if the grant covers it.

[agent.json](agent.json) confines file and search tools to `/work`, requires approval for `run_command` and disables all five session tools.
The shell has the Agent user's system permissions.
It can still write managed state and run locks, signal the Agent and access any session socket owned by that user.
Keep approval enabled and separate different trust domains even in a VM.
Do not use this setup for unattended execution of untrusted code.

## Rootless Docker

Use a local Rootless Docker daemon with a delegated cgroup v2 CPU, memory and PID controller, swap accounting and support for isolated bridge gateways.
The commands below use Bash, Go 1.26, jq and a dedicated WSS endpoint serving only the Hub's Agent listener.
Run them from the repository root.
Replace `agent.example.com` with the certificate hostname and register `sandbox-linux` in the Console.

```sh
docker info --format '{{.SecurityOptions}} {{.CgroupDriver}} {{.CgroupVersion}}'
build=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux go build -mod=readonly -trimpath -buildvcs=false -o "$build/agent" ./cmd/agent
sha256sum "$build/agent"
host=agent.example.com
jq --arg host "$host" '.hub_ws_url = "wss://\($host)/agent/connect"' \
  deploy/agent-linux/agent.json > "$build/agent.json"
docker build -f deploy/agent-linux/Dockerfile -t local/agent:base "$build"
docker run --rm --network none local/agent:base \
  agent config check -config /var/lib/agent/agent.json --json --skip-token
```

Only the binary and non-secret configuration belong in the build directory.
The image includes a real account, a shell, CA certificates and tmux.
A host user's bind-mounted file usually appears as UID 0 in Rootless Docker.
The image sets the configuration owner to the Agent UID and the live container mounts the root filesystem read-only.
The offline check returns `ok`, `state_dir`, `can_update` and diagnostics.
Expect `ok: true` and `can_update: false` for this development build.
It does not start a shell, acquire the lock or contact the Hub.

### Restrict egress

Use a dedicated internal IPv4 bridge with **only** the Agent and a fixed-destination forwarder.
Peers on the bridge can reach each other.
The following example uses `socat` on the Docker host and in the forwarder, plus a systemd user session on the host.
Only the forwarder gets the Unix socket.
TLS runs end to end from the Agent to the WSS endpoint.
Any process in the Agent container can connect to this destination, so do not point the relay at a shared ingress with other virtual hosts or management services.

```sh
docker network create --internal \
  -o com.docker.network.bridge.gateway_mode_ipv4=isolated agent-only
printf 'FROM alpine:3.25\nRUN apk add --no-cache socat\nENTRYPOINT ["socat"]\n' |
  docker build -t local/agent-forward -
gateway=$(mktemp -d)
systemd-run --user --collect -p SuccessExitStatus=143 --unit=rmcp-agent-forward "$(command -v socat)" \
  "UNIX-LISTEN:$gateway/upstream,mode=0600,fork" "TCP4:$host:443"
docker run -d --rm --name agent-forward --network agent-only --network-alias "$host" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,src=$gateway,dst=/gateway,readonly" \
  local/agent-forward TCP4-LISTEN:443,reuseaddr,fork UNIX-CONNECT:/gateway/upstream
```

The transient unit runs the host relay only.
An existing dedicated Agent gateway on the isolated network can replace both relay processes.
Use the hostname as its network alias and install the issuing CA in the image if it is private.
Do not disable certificate verification.

### Start, inspect and replace

Store the new device token outside the build context in a private file with one newline-terminated line, or pipe it from a secret store.
The image reads it once after `docker-init` starts, exports `REMOTE_MCP_AGENT_TOKEN` and immediately executes the Agent.
Do not use `docker run -e`, a shared `agent.env`, a token in argv or a host home mount.

```sh
bash deploy/agent-linux/run.sh local/agent:base agent-only < /private/path/device-token
```

[run.sh](run.sh) probes the local image without networking, then mounts the reported state directory, home, workspace and temporary directory as separate bounded tmpfs filesystems.
The live container runs in the foreground with no published ports, no added capabilities and no Docker socket.
Check from a second terminal and confirm the device is online through MCP.

```sh
docker exec rmcp-sandbox-linux agent status -config /var/lib/agent/agent.json
docker exec rmcp-sandbox-linux sh -c \
  'id; cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max /sys/fs/cgroup/pids.max; df -h /work; ip route'
```

Expect UID 1000, one CPU, 384 MiB RAM, zero swap, 96 tasks, a 128 MiB workspace and no default route.
Copy reviewed inputs through file tools and export any wanted changes before stopping.
For the optional session check, stop the first container and build a separate image with `deny_tools: []` and `ask_tools: ["run_command", "session_start", "session_send"]` under `local_restrictions`.
Use only a disposable test device for this profile.

Stop the entire environment to remove live sessions and scratch data.
Rebuild the image for binary or startup configuration changes.
Revoke the test grant and revoke or rotate the device token before reuse.
Recreating local storage does not erase Hub jobs or desired configuration.
Use a fresh device for a new trust domain.

```sh
docker stop rmcp-sandbox-linux
docker stop agent-forward
docker network rm agent-only
systemctl --user stop rmcp-agent-forward
```

## Linux KVM guest

Use the `agent` binary from the build step above on a guest of the same architecture.
You can skip the Docker steps when using KVM.
Give the VM its own device (for example `sandbox-kvm`), selected client grant and token.
Copy [agent.json](agent.json) with the new ID and the WSS hostname.
Verify the binary's SHA-256 against the host build before starting it.

This example uses a Debian 13 genericcloud amd64 image verified against Debian's `SHA512SUMS`, a fresh 3 GiB virtual disk per run and a NoCloud seed containing only provisioning settings and a temporary operator **public** key.
Use a locked, non-admin `agent` account with its own home and group, disable SSH login for that account, and install CA certificates and tmux in the guest.
Keep secrets, host shares and the operator's private key off the disk and seed.

The following host example assumes an existing `seed.img`, a compatible CPU model and a dedicated TLS Agent endpoint reachable by the host.
Use a host-local `nc` and map `agent.example.com` to `10.0.2.100` in the guest so TLS still checks the hostname.
The SSH forward is loopback-only for provisioning.
Run `query-kvm` on the private QMP socket to check that acceleration is enabled.

```sh
vm=$(mktemp -d)
qemu-img create -f qcow2 -F qcow2 -b "$PWD/debian-13-genericcloud-amd64.qcow2" "$vm/disk.qcow2"
qemu-system-x86_64 -machine q35,accel=kvm -cpu EPYC-Milan -m 1024M -smp 1 \
  -display none -serial "file:$vm/serial.log" -qmp "unix:$vm/qmp,server=on,wait=off" \
  -drive "if=virtio,format=qcow2,file=$vm/disk.qcow2" \
  -drive if=virtio,format=raw,file=seed.img,readonly=on \
  -nic 'user,model=virtio-net-pci,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:23285-:22,guestfwd=tcp:10.0.2.100:443-cmd:/usr/bin/nc agent.example.com 443'
```

Copy the binary and the guest's `agent.json` into a staging directory in the **fresh guest**.
Run the following commands from that directory as the guest administrator.
Read `state_dir` from the offline check before locking down the parent.
The example uses Bash and jq.
You can also parse the JSON on the provisioning host.

```sh
set -euo pipefail
install -o root -g root -m 0555 agent /usr/local/bin/agent
install -d -o agent -g agent -m 0700 /work /var/lib/agent
install -o agent -g agent -m 0400 agent.json /var/lib/agent/agent.json
cd /
state=$(runuser -u agent -- /usr/local/bin/agent config check \
  -config /var/lib/agent/agent.json --json --skip-token | jq -er 'select(.ok) | .state_dir')
install -d -o agent -g agent -m 0700 "$state"
chown root:root /var/lib/agent
chmod 0755 /var/lib/agent
```

Run the next command with the same `state` variable, feeding just the newline-terminated device token on standard input over a protected non-PTY channel.
The transient guest unit supplies limits and a read-only mount namespace.
The trusted launcher checks the config with the token before replacing itself with the Agent.

```sh
systemd-run --wait --pipe --collect --unit=rmcp-agent --uid=agent --gid=agent \
  --setenv=HOME=/home/agent -p NoNewPrivileges=yes -p ProtectSystem=strict -p PrivateTmp=yes \
  -p "ReadWritePaths=/home/agent /work $state" \
  -p TasksMax=96 -p MemoryMax=384M -p MemorySwapMax=0 -p CPUQuota=100% \
  /bin/sh -ec '
    IFS= read -r REMOTE_MCP_AGENT_TOKEN
    export REMOTE_MCP_AGENT_TOKEN
    /usr/local/bin/agent config check -config /var/lib/agent/agent.json --json
    exec /usr/local/bin/agent -config /var/lib/agent/agent.json </dev/null
  '
```

Verify the service limits in `/sys/fs/cgroup/system.slice/rmcp-agent.service/`.
Test that the guest cannot access host loopback services or arbitrary external addresses.
Both the work copy and local Agent state persist on the overlay across a guest restart.
After exporting reviewed outputs, power off the guest, verify QEMU has exited, discard its overlay and rotate the token.
Use a new overlay for the session profile and for the final clean-start check.

## Acceptance checks

| Check | Pass condition |
| --- | --- |
| Identity and routing | `list_devices` lists just the selected ID. `get_device_context` reports Linux, the expected architecture, `/work`, shell and restrictions. A `read_file` targeting a second online host on the same account returns `denied`. |
| Files | Create and replace `a.txt` with `write_file`. Verify `search_files`, `search_content`, `read_file` and `move_file` to `moved.txt`. Moving onto an existing file fails and preserves both contents. Reading `/etc/passwd` through the file tool fails. |
| Approval and isolation | `submit_job` for `run_command` with `pwd; cat moved.txt` waits for approval. Approve that job in the Console. Check `approval_source=human`, exit code 0 and matching content. A unique unmounted host marker and the token source must be absent. Verify the binary and startup config resist writes and check egress and quotas. |
| Jobs | Run `sleep 85 & echo "$$ $!" > pids; echo ready; wait`. After observing both processes, call `cancel_job`. Check `cancelled` and disappearance of the actual process group. Repeat with a short command timeout and a longer job timeout, expecting `command_timeout`. |
| Reconnect | Interrupt the Agent route with the host online. Synchronous `read_file` returns `offline` both with and without the device ID. Restore the route and verify a fresh connection, unchanged running instance and intact file. |
| Sessions and disposal | Base policy rejects sessions. In the test profile, use `session_start`, two approved `session_send` calls with `enter: true` to set and print a variable, then `session_read`, `session_list` and `session_kill`. Leave a second session running at teardown. Verify all its processes exit, a fresh instance has no sessions or files and the old token gets HTTP 401 after rotation. |
