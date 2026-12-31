# 一次性 Linux Agent 环境

[English](README.md) · 简体中文

在 Rootless Docker 容器或 KVM 虚拟机中创建一份临时工作副本，用它执行经过审批的作业。
环境由你创建和销毁。
两种方式都可以用构建 Hub 的同一份源码编译 Linux Agent，无需等待二进制包发布。
本机试用请参阅[快速上手](../../docs/quickstart.zh-cn.md)，长期安装请参阅[安装 Agent](../../docs/operations.zh-cn.md#安装-agent)。

每个环境都应使用独立的设备 ID 和设备令牌。
在控制台中，将 MCP 客户端所用 PAT 或 OAuth 授权的设备范围设为 `selected`，只勾选这台设备。
如果授权范围仍包含其他设备，即使从列表中隐藏它们，客户端也能按 ID 调用。

[agent.json](agent.json) 将文件和搜索工具限制在 `/work` 内，要求 `run_command` 经过审批，并禁用全部五个会话工具。
Shell 拥有 Agent 运行账户的系统权限，仍能写入托管状态和运行锁、向 Agent 发送信号，也能访问该账户的会话套接字。
即使使用虚拟机，也要保留审批并隔离不同信任域。
请勿用这套配置无人值守地运行不受信任的代码。

## Rootless Docker

使用本机的 Rootless Docker 守护进程。
宿主机需要委派 cgroup v2 的 CPU、内存和 PID 控制器，支持交换空间用量统计，并允许桥接网络使用隔离网关模式。
以下命令需要 Bash、Go 1.26、jq，以及一个只转发到 Hub 的 Agent 监听端口的专用 WSS 入口。
在仓库根目录执行命令。
将 `agent.example.com` 替换为证书覆盖的主机名，并在控制台注册 `sandbox-linux`。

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

构建目录里只放二进制文件和不含凭据的配置。
镜像包含独立的系统账户、Shell、CA 证书和 tmux。
在 Rootless Docker 中，直接绑定挂载宿主机用户的文件时，容器内看到的文件属主通常是 UID 0。
因此，镜像在构建时将配置文件的属主设为 Agent 的 UID，正式运行时再将根文件系统挂载为只读。
离线检查返回 `ok`、`state_dir`、`can_update` 和诊断信息。
这个开发版本的预期结果为 `ok: true` 和 `can_update: false`。
它不会启动 Shell、获取运行锁或连接 Hub。

### 限制出站流量

创建专用的内部 IPv4 桥接网络，**只接入 Agent 和目标地址固定的转发器**。
同一网桥上的容器可以互相访问。
下例在 Docker 宿主机和转发容器中使用 `socat`，宿主机还需要 systemd 用户会话。
只有转发容器挂载 Unix 套接字。
Agent 与 WSS 入口之间全程使用 TLS。
Agent 容器内的任意进程都能连接这一目标，因此请勿将转发器指向同时承载其他虚拟主机或管理服务的共享入口。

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

这个临时 systemd 单元只负责宿主机上的转发。
如果隔离网络已有专用的 Agent 网关，可以用它替代两端的转发进程。
将证书主机名设为网关的网络别名。
使用私有 CA 时，将签发证书的 CA 安装到镜像中，保持证书校验开启。

### 启动、检查和更换环境

将新设备令牌保存到构建目录以外、仅自己可读的文件中，文件只含一行令牌并以换行符结束。
也可以通过管道从凭据存储中传入令牌。
`docker-init` 启动后，容器只读取一次令牌，导出 `REMOTE_MCP_AGENT_TOKEN`，随即执行 Agent。
请勿通过 `docker run -e`、共享的 `agent.env` 或命令行参数传递令牌，也不要挂载宿主机用户的主目录。

```sh
bash deploy/agent-linux/run.sh local/agent:base agent-only < /private/path/device-token
```

[run.sh](run.sh) 先在断网状态下检查本地镜像，再将检查结果中的状态目录、用户主目录、工作区和临时目录分别挂载为有容量上限的 tmpfs。
容器在前台运行，不发布端口，不授予额外的 Linux 权能，也不挂载 Docker 套接字。
在另一个终端执行以下检查，并通过 MCP 确认设备在线。

```sh
docker exec rmcp-sandbox-linux agent status -config /var/lib/agent/agent.json
docker exec rmcp-sandbox-linux sh -c \
  'id; cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max /sys/fs/cgroup/pids.max; df -h /work; ip route'
```

预期结果为 UID 1000、1 个 CPU、384 MiB 内存、零交换空间、最多 96 个任务、128 MiB 工作区，且无默认路由。
通过文件工具复制已审核的输入，停止容器前导出需要保留的改动。
如需测试会话，先停止第一个容器，再单独构建一个镜像，将 `local_restrictions` 下的两项改为 `deny_tools: []` 和 `ask_tools: ["run_command", "session_start", "session_send"]`。
此配置只用于一次性测试设备。

停止整个环境以清除活动会话和临时数据。
更换二进制文件或启动配置时需要重新构建镜像。
复用设备前先撤销测试用的客户端授权，再撤销或轮换设备令牌。
重建本地存储不会删除 Hub 上的作业和期望配置。
切换到新的信任域时，请注册新设备。

```sh
docker stop rmcp-sandbox-linux
docker stop agent-forward
docker network rm agent-only
systemctl --user stop rmcp-agent-forward
```

## Linux KVM 虚拟机

使用前面编译出的 `agent` 二进制文件，虚拟机的架构须与它一致。
使用 KVM 时可以跳过 Docker 相关步骤。
为虚拟机分配独立的设备 ID（如 `sandbox-kvm`）、只包含该设备的客户端授权和设备令牌。
复制 [agent.json](agent.json)，填入新的设备 ID 和 WSS 主机名。
启动前，核对虚拟机中的二进制文件与宿主机构建产物的 SHA-256 是否一致。

本例使用 Debian 13 genericcloud amd64 镜像，依据 Debian 发布的 `SHA512SUMS` 校验镜像，每次运行都使用新的 3 GiB 虚拟磁盘。
NoCloud 初始化镜像中只放初始化参数和运维人员的临时**公钥**。
创建一个锁定密码、没有管理权限的 `agent` 账户，为其分配独立的主目录和用户组，禁用该账户的 SSH 登录，并在虚拟机中安装 CA 证书和 tmux。
不要挂载宿主机共享目录，也不要将凭据或运维人员的私钥写入虚拟磁盘和初始化镜像。

以下宿主机示例要求已准备好 `seed.img`，宿主机支持所选 CPU 型号，且可访问专用的 Agent TLS 入口。
在宿主机上安装 `nc`，并在虚拟机中把 `agent.example.com` 解析到 `10.0.2.100`，以便 TLS 继续校验主机名。
用于初始化的 SSH 端口只转发到宿主机回环地址。
通过私有 QMP 套接字执行 `query-kvm`，确认已启用 KVM 加速。

```sh
vm=$(mktemp -d)
qemu-img create -f qcow2 -F qcow2 -b "$PWD/debian-13-genericcloud-amd64.qcow2" "$vm/disk.qcow2"
qemu-system-x86_64 -machine q35,accel=kvm -cpu EPYC-Milan -m 1024M -smp 1 \
  -display none -serial "file:$vm/serial.log" -qmp "unix:$vm/qmp,server=on,wait=off" \
  -drive "if=virtio,format=qcow2,file=$vm/disk.qcow2" \
  -drive if=virtio,format=raw,file=seed.img,readonly=on \
  -nic 'user,model=virtio-net-pci,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:23285-:22,guestfwd=tcp:10.0.2.100:443-cmd:/usr/bin/nc agent.example.com 443'
```

将二进制文件和虚拟机专用的 `agent.json` 复制到**新建虚拟机**的临时目录中。
以虚拟机管理员身份进入该目录，执行以下命令。
先通过离线检查读取 `state_dir`，再收紧其父目录权限。
示例使用 Bash 和 jq，也可在负责初始化的宿主机上解析 JSON。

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

保留上一步的 `state` 变量，通过受保护且不分配伪终端的通道向下一条命令的标准输入传入一行设备令牌，末尾带换行符。
虚拟机中的临时 systemd 单元负责限制资源并设置只读挂载命名空间。
启动脚本先带令牌检查配置，再通过 `exec` 启动 Agent。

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

在 `/sys/fs/cgroup/system.slice/rmcp-agent.service/` 中核对服务资源上限。
确认虚拟机无法访问宿主机的回环服务，也不能任意连接外部地址。
重启虚拟机后，工作副本和 Agent 本地状态仍保留在磁盘覆盖层中。
导出已审核的结果后关闭虚拟机，确认 QEMU 进程已退出，再丢弃磁盘覆盖层并轮换令牌。
会话测试和最后的全新启动检查应各用一个新的覆盖层。

## 验收检查

| 检查项 | 通过条件 |
| --- | --- |
| 身份与路由 | `list_devices` 只列出所选设备 ID。`get_device_context` 报告 Linux、预期架构、`/work`、Shell 和限制条件。将 `read_file` 指向同一账户下未获授权的另一台在线主机，返回 `denied`。 |
| 文件操作 | 用 `write_file` 创建并替换 `a.txt`，检查 `search_files`、`search_content` 和 `read_file`，再用 `move_file` 将其改名为 `moved.txt`。移到已存在的目标文件时应失败，两个文件的内容都应保留。通过文件工具读取 `/etc/passwd` 应失败。 |
| 审批与隔离 | 用 `submit_job` 提交执行 `pwd; cat moved.txt` 的 `run_command`，作业进入待审批状态。在控制台批准后，确认 `approval_source=human`、退出码为 0，文件内容符合预期。确认看不到宿主机上未挂载的唯一标记文件和令牌来源文件，无法写入二进制文件和启动配置，并核对出站限制及资源配额。 |
| 作业 | 执行 `sleep 85 & echo "$$ $!" > pids; echo ready; wait`。确认两个进程均已启动后调用 `cancel_job`，检查状态为 `cancelled`，且实际进程组已退出。再用较短的命令超时和更长的作业超时重复测试，预期得到 `command_timeout`。 |
| 重连 | 保持主机在线，中断 Agent 的连接。同步调用 `read_file` 时，无论是否指定设备 ID，都应返回 `offline`。恢复连接后，确认由原 Agent 实例建立了新连接，文件完好。 |
| 会话与销毁 | 默认策略拒绝会话。改用会话测试配置后，调用 `session_start`，审批两次带 `enter: true` 的 `session_send`，分别设置并打印变量，再检查 `session_read`、`session_list` 和 `session_kill`。销毁环境时保留另一个运行中的会话，确认其所有进程均已退出，新实例没有残留会话或工作区文件，轮换前的旧令牌返回 HTTP 401。 |
