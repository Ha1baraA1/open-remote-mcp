#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || -t 0 ]]; then
    echo "Usage: bash run.sh IMAGE INTERNAL_NETWORK < device-token-file" >&2
    exit 2
fi

docker info --format '{{json .}}' | jq -e '
    (.SecurityOptions | index("name=rootless") != null) and .CgroupVersion == "2"
    and .CpuCfsQuota and .CpuCfsPeriod and .MemoryLimit and .SwapLimit and .PidsLimit' >/dev/null || {
    echo "Select Rootless Docker with cgroup v2 CPU, memory, swap and PID limits" >&2
    exit 1
}
network=$(docker network inspect "$2" | jq -er '.[0] | select(.Internal and .EnableIPv6 == false and .Driver == "bridge"
    and .Options["com.docker.network.bridge.gateway_mode_ipv4"] == "isolated") | .Id') || {
    echo "Use a dedicated IPv4-only internal bridge with isolated gateway mode" >&2
    exit 1
}

# Use the same local image for the offline probe and the live process.
image=$(docker image inspect --format '{{.Id}}' "$1")
check=$(docker run --pull=never --rm --network none "$image" agent config check \
    -config /var/lib/agent/agent.json --json --skip-token) || {
    echo "$check" >&2
    exit 1
}
state=$(jq -er '.state_dir' <<<"$check")
device=$(jq -er '.device_id' <<<"$check")

exec docker run --pull=never --rm -i --init --name "rmcp-$device" --network "$network" \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --cpus 1 --memory 384m --memory-swap 384m --pids-limit 96 \
    --log-driver local --log-opt max-size=4m --log-opt max-file=2 \
    --tmpfs "$state:uid=1000,gid=1000,mode=0700,size=16m" \
    --tmpfs /home/agent:uid=1000,gid=1000,mode=0700,size=16m \
    --tmpfs /work:uid=1000,gid=1000,mode=0700,size=128m,exec \
    --tmpfs /tmp:mode=1777,size=16m "$image"
