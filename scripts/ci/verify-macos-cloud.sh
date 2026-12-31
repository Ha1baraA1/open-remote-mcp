#!/bin/zsh
emulate -L zsh
setopt errexit nounset pipefail no_xtrace
umask 077

# Cloud macOS One-Command Verification Suite for ha1bara-remote-mcp Agent
#
# Usage:
#   zsh scripts/ci/verify-macos-cloud.sh [options]
#
# Options:
#   --skip-race             Skip CGO_ENABLED=1 -race pass even if clang is available
#   --test-launchd          Also exercise live gui/$UID launchd bootstrap in Stage 3
#                           (refuses to run if ~/Library/LaunchAgents/com.ha1bara.remote-mcp.agent.plist exists)
#   --auto-launchd          Automatically enable --test-launchd when gui/$UID is active and no install exists
#   --hub-ws-url URL        Optional Stage 4 live Hub WebSocket URL (wss://.../agent/connect)
#   --device-id ID          Optional Stage 4 device ID
#   --token-stdin           Read Stage 4 device token from stdin (or pass REMOTE_MCP_AGENT_TOKEN)

die() { printf '\n[FAIL] %s\n' "$*" >&2; exit 1; }
section() { printf '\n============================================================\n%s\n============================================================\n' "$*"; }

skip_race=0
test_launchd=0
auto_launchd=0
hub_ws_url=''
device_id=''
token_stdin=0

while (( $# )); do
    arg=$1
    shift
    case $arg in
        --skip-race) skip_race=1 ;;
        --test-launchd) test_launchd=1 ;;
        --auto-launchd) auto_launchd=1 ;;
        --hub-ws-url) (( $# )) || die "Missing value for $arg"; hub_ws_url=$1; shift ;;
        --device-id) (( $# )) || die "Missing value for $arg"; device_id=$1; shift ;;
        --token-stdin) token_stdin=1 ;;
        -h|--help)
            /usr/bin/sed -n '4,18s/^# \{0,1\}//p' "$0"
            exit 0
            ;;
        *) die 'Unknown argument. See --help for usage.' ;;
    esac
done

[[ $(/usr/bin/uname -s) == Darwin ]] || die 'verify-macos-cloud.sh must be executed on macOS (Darwin).'
uid=$(/usr/bin/id -u)
(( uid != 0 )) || die 'Run verify-macos-cloud.sh as a standard non-root macOS user.'
command -v go >/dev/null 2>&1 || die 'Go toolchain (go) is not in PATH.'

repo_root=$(cd -- "${0:A:h}/../.." && pwd -P)
cd -- "$repo_root"

live_token=${REMOTE_MCP_AGENT_TOKEN-}
unset REMOTE_MCP_AGENT_TOKEN
if (( token_stdin )); then
    IFS= read -r live_token || die 'Failed to read token from stdin.'
fi
if [[ -n $hub_ws_url || -n $device_id ]]; then
    [[ -n $hub_ws_url && -n $device_id && -n $live_token ]] ||
        die 'Stage 4 requires --hub-ws-url, --device-id, and a token (--token-stdin or REMOTE_MCP_AGENT_TOKEN).'
fi

export TMPDIR=$(cd -- "${TMPDIR:-/tmp}" && pwd -P)
sandbox=$(/usr/bin/mktemp -d "$TMPDIR/rmcp-macos-verify.XXXXXXXX")
sandbox=$(cd -- "$sandbox" && pwd -P)
created_web_stub=0
cleanup() {
    setopt localoptions no_errexit
    if [[ -n ${live_agent_pid:-} ]]; then
        kill -TERM "$live_agent_pid" 2>/dev/null || true
        wait "$live_agent_pid" 2>/dev/null || true
    fi
    if (( created_web_stub )); then
        rm -rf -- "$repo_root/web/dist" 2>/dev/null || true
    fi
    rm -rf -- "$sandbox" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# Stage 1: Host Environment & Filesystem Probe
# ---------------------------------------------------------------------------
section 'Stage 1/4 · Host Environment & APFS Case-Sensitivity Probe'
sw_vers
printf 'Architecture : %s\n' "$(/usr/bin/uname -m)"
printf 'Go Toolchain : %s\n' "$(go version)"

probe_dir="$sandbox/fs-probe"
mkdir -p "$probe_dir"
printf '1' > "$probe_dir/CaseProbe"
apfs_mode='case-sensitive'
if [[ -f "$probe_dir/caseprobe" ]]; then
    apfs_mode='case-insensitive (default macOS APFS)'
fi
printf 'Filesystem   : %s\n' "$apfs_mode"

gui_session='unavailable (headless SSH)'
if /bin/launchctl print "gui/$uid" >/dev/null 2>&1; then
    gui_session='available'
    if (( auto_launchd )) && [[ ! -e "$HOME/Library/LaunchAgents/com.ha1bara.remote-mcp.agent.plist" && ! -e "$HOME/.config/ha1bara-remote-mcp/install.json" ]]; then
        test_launchd=1
    fi
fi
printf 'launchd GUI  : %s\n' "$gui_session"

for tool in rg tmux jq openssl; do
    if tool_path=$(command -v "$tool" 2>/dev/null); then
        printf 'Tool %-7s : %s\n' "$tool" "$("$tool_path" --version 2>/dev/null | /usr/bin/head -n 1 || "$tool_path" version 2>/dev/null | /usr/bin/head -n 1 || echo ok)"
    else
        printf 'Tool %-7s : not in PATH\n' "$tool"
    fi
done

# ---------------------------------------------------------------------------
# Stage 2: Go Static Gates, CGO_ENABLED=0 Suite & ThreadSanitizer (-race)
# ---------------------------------------------------------------------------
section 'Stage 2/4 · Go Vet, Dependency Boundary, CGO_ENABLED=0 & Race Suite'
if [[ ! -f "$repo_root/web/dist/index.html" ]]; then
    mkdir -p "$repo_root/web/dist/assets"
    printf '<!doctype html><html><head><script type="module" nonce="CONSOLE_CSP_NONCE" src="/assets/stub-00000000.js"></script></head><body><div id="root"></div></body></html>\n' > "$repo_root/web/dist/index.html"
    printf 'export {};\n' > "$repo_root/web/dist/assets/stub-00000000.js"
    created_web_stub=1
fi
CGO_ENABLED=0 GOFLAGS=-buildvcs=false go vet ./cmd/agent ./internal/...

deps=$(CGO_ENABLED=0 GOFLAGS=-buildvcs=false go list -deps ./cmd/agent)
for forbidden in 'encoding/gob' 'go.opentelemetry.io/' 'google.golang.org/protobuf'; do
    if printf '%s\n' "$deps" | /usr/bin/grep -Fq "$forbidden"; then
        die "Forbidden dependency in darwin cmd/agent: $forbidden"
    fi
done
printf '[OK] Dependency boundary clean (zero OTel / Protobuf / gob in cmd/agent)\n'

printf '[RUN] CGO_ENABLED=0 go test -count=1 ./cmd/agent ./internal/...\n'
CGO_ENABLED=0 GOFLAGS=-buildvcs=false go test -count=1 -timeout=15m ./cmd/agent ./internal/...

race_status='skipped'
if (( ! skip_race )) && [[ -x /usr/bin/xcrun ]] && /usr/bin/xcrun --find clang >/dev/null 2>&1; then
    printf '[RUN] CGO_ENABLED=1 go test -race -count=1 ./cmd/agent ./internal/...\n'
    CGO_ENABLED=1 GOFLAGS=-buildvcs=false go test -race -count=1 -timeout=15m ./cmd/agent ./internal/...
    race_status='passed'
else
    printf '[SKIP] Skipping -race (Xcode Command Line Tools not active or --skip-race set; avoids GUI CLT prompt)\n'
fi

# ---------------------------------------------------------------------------
# Stage 3: macOS installer sandbox smoke (jq + JXA)
# ---------------------------------------------------------------------------
section 'Stage 3/4 · macOS Installer Sandbox Smoke'
installer="$repo_root/deploy/installer/darwin/install.sh"
/bin/zsh -n "$installer"

agent_bin="$sandbox/agent"
CGO_ENABLED=0 GOFLAGS=-buildvcs=false go build -trimpath \
    -ldflags="-s -w -X github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo.Version=v0.0.0-cloudsmoke -X github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo.Variant=standard" \
    -o "$agent_bin" ./cmd/agent
printf 'Built Darwin agent binary: %s\n' "$("$agent_bin" -build-info)"

smoke_home="$sandbox/home"
smoke_ws="$sandbox/workspace"
bundle_dir="$sandbox/installer-bundle"
mkdir -p "$smoke_home" "$smoke_ws" "$bundle_dir"
chmod 0700 "$smoke_home" "$smoke_ws" "$bundle_dir"

cp -- "$installer" "$bundle_dir/install.sh"
chmod 0700 "$bundle_dir/install.sh"
cat > "$bundle_dir/agent.json" <<EOF
{
  "device_id": "mac-smoke",
  "hub_ws_url": "wss://mcp.example.test/agent/connect",
  "workspace": "$smoke_ws",
  "token_env": "REMOTE_MCP_AGENT_TOKEN",
  "files": {
    "allowed_roots": ["$smoke_ws"]
  }
}
EOF
chmod 0600 "$bundle_dir/agent.json"

dummy_token_1='rmcp_smoke_token_11111111111111111111111111111111'
dummy_token_2='rmcp_smoke_token_22222222222222222222222222222222'

printf '[RUN] Offline install (--service none, companion agent.json -> standard config path)\n'
printf '%s\n' "$dummy_token_1" | HOME="$smoke_home" /bin/zsh "$bundle_dir/install.sh" \
    --non-interactive --binary "$agent_bin" --service none --token-stdin >/dev/null

[[ -x "$smoke_home/.local/bin/agent" ]] || die 'Expected ~/.local/bin/agent after install'
[[ -f "$smoke_home/.config/ha1bara-remote-mcp/agent.json" ]] || die 'Expected agent.json after install'
[[ -f "$smoke_home/.config/ha1bara-remote-mcp/agent.env" ]] || die 'Expected agent.env after install'
[[ -f "$smoke_home/.config/ha1bara-remote-mcp/install.json" ]] || die 'Expected install.json after install'
[[ -x "$smoke_home/.local/libexec/ha1bara-remote-mcp/run-agent.sh" ]] || die 'Expected run-agent.sh after install'

printf '[RUN] Token rotation + uninstall --purge with RMCP_FORCE_JXA=1 (osascript -l JavaScript)\n'
printf '%s\n' "$dummy_token_2" | HOME="$smoke_home" RMCP_FORCE_JXA=1 /bin/zsh "$bundle_dir/install.sh" \
    --non-interactive --set-token --token-stdin >/dev/null
HOME="$smoke_home" RMCP_FORCE_JXA=1 /bin/zsh "$bundle_dir/install.sh" uninstall --purge

for removed in \
    "$smoke_home/.local/bin/agent" \
    "$smoke_home/.config/ha1bara-remote-mcp/agent.json" \
    "$smoke_home/.config/ha1bara-remote-mcp/agent.env" \
    "$smoke_home/.config/ha1bara-remote-mcp/install.json" \
    "$smoke_home/.local/libexec/ha1bara-remote-mcp/run-agent.sh"; do
    [[ ! -e $removed && ! -L $removed ]] || die "uninstall --purge left residual file: ${removed#$smoke_home/}"
done

printf '[RUN] Custom --config install + uninstall --purge\n'
custom_cfg="$sandbox/custom-agent.json"
cp -- "$bundle_dir/agent.json" "$custom_cfg"
chmod 0600 "$custom_cfg"
printf '%s\n' "$dummy_token_1" | HOME="$smoke_home" /bin/zsh "$installer" \
    --non-interactive --binary "$agent_bin" --config "$custom_cfg" --service none --token-stdin >/dev/null
[[ -f "$custom_cfg" && ! -e "$smoke_home/.config/ha1bara-remote-mcp/agent.json" ]] ||
    die 'Expected custom --config to use custom path without creating standard agent.json'
HOME="$smoke_home" /bin/zsh "$installer" uninstall --purge
[[ ! -e "$custom_cfg" && ! -e "$smoke_home/.config/ha1bara-remote-mcp/install.json" ]] ||
    die 'Custom --config uninstall --purge left residual config or install record'

printf '[OK] Sandbox install (companion + --config), JXA token rotation, and uninstall --purge left zero residual files\n'

launchd_smoke='skipped'
real_plist="$HOME/Library/LaunchAgents/com.ha1bara.remote-mcp.agent.plist"
if (( test_launchd )); then
    [[ ! -e $real_plist && ! -L $real_plist ]] ||
        die 'Refusing --test-launchd while an Agent LaunchAgent is installed.'
    [[ ! -e "$HOME/.config/ha1bara-remote-mcp/install.json" ]] ||
        die 'Refusing --test-launchd while an Agent install record exists.'
    printf '%s\n' "$dummy_token_1" | /bin/zsh "$bundle_dir/install.sh" \
        --non-interactive --binary "$agent_bin" --service launchd --wait-timeout 2s --token-stdin
    /usr/bin/plutil -lint -s "$real_plist"
    /bin/launchctl print "gui/$uid/com.ha1bara.remote-mcp.agent" >/dev/null
    /bin/zsh "$bundle_dir/install.sh" uninstall --purge
    [[ ! -e $real_plist && ! -e "$HOME/.config/ha1bara-remote-mcp/agent.json" ]] ||
        die "launchd uninstall --purge left residual files"
    launchd_smoke='passed'
fi

# ---------------------------------------------------------------------------
# Stage 4: Optional Live Hub End-to-End Smoke
# ---------------------------------------------------------------------------
hub_smoke='skipped (no --hub-ws-url supplied)'
if [[ -n $hub_ws_url ]]; then
    section 'Stage 4/4 · Live Hub Connection Smoke (15s)'
    hub_home="$sandbox/hub-home"
    mkdir -p "$hub_home"
    chmod 0700 "$hub_home"
    hub_cfg="$sandbox/hub-agent.json"
    cat > "$hub_cfg" <<EOF
{
  "device_id": "$device_id",
  "hub_ws_url": "$hub_ws_url",
  "workspace": "$smoke_ws",
  "token_env": "REMOTE_MCP_AGENT_TOKEN",
  "files": {
    "allowed_roots": ["$smoke_ws"]
  }
}
EOF
    chmod 0600 "$hub_cfg"
    # Installer diagnostics and the status receipt contain private device and host details.
    printf '%s\n' "$live_token" | HOME="$hub_home" /bin/zsh "$installer" \
        --non-interactive --binary "$agent_bin" --config "$hub_cfg" --service none --token-stdin >/dev/null 2>&1 ||
        die 'Live Hub installation failed.'
    unset live_token

    HOME="$hub_home" "$hub_home/.local/libexec/ha1bara-remote-mcp/run-agent.sh" >/dev/null 2>&1 &
    live_agent_pid=$!

    connected=0
    deadline=$((SECONDS + 15))
    while (( SECONDS < deadline )); do
        receipt=$("$hub_home/.local/bin/agent" status -config "$hub_cfg" --json 2>/dev/null || true)
        if [[ $receipt == *'"running":true'* && $receipt == *'"state":"connected"'* ]]; then
            connected=1
            break
        fi
        sleep 0.5
    done
    kill -TERM "$live_agent_pid" 2>/dev/null || true
    wait "$live_agent_pid" 2>/dev/null || true
    live_agent_pid=''
    HOME="$hub_home" /bin/zsh "$installer" uninstall --purge >/dev/null 2>&1 ||
        die 'Live Hub uninstall failed.'

    (( connected )) || die 'Live Hub connection was not confirmed within 15s.'
    hub_smoke='passed'
fi

section 'macOS Cloud Verification Summary'
printf '  Host Arch      : %s (%s)\n' "$(/usr/bin/uname -m)" "$apfs_mode"
printf '  Stage 2 CGO=0  : passed\n'
printf '  Stage 2 -race  : %s\n' "$race_status"
printf '  Stage 3 Smoke  : passed (jq + osascript JXA; launchd=%s)\n' "$launchd_smoke"
printf '  Stage 4 Hub    : %s\n' "$hub_smoke"
printf '\nALL REQUESTED MACOS VERIFICATION STAGES PASSED.\n'
