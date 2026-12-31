#!/bin/zsh
emulate -L zsh
setopt errexit nounset pipefail no_xtrace
umask 077

# Keep credentials in this shell until a command actually needs them.
typeset +x environment_token='' token=''
environment_token=${REMOTE_MCP_AGENT_TOKEN-}
for env_name in ${(k)parameters[(I)REMOTE_MCP_*]} ${(k)parameters[(I)AGENT_RELEASE_SIGNING_*]}; do
    unset "$env_name"
done

readonly max_asset_bytes=$((128 * 1024 * 1024))
readonly max_manifest_bytes=$((64 * 1024))
readonly max_index_bytes=$((1024 * 1024))
readonly release_schema=1 # RMCP_INSTALL_RELEASE_SCHEMA
readonly tunnel_proto=1 # RMCP_INSTALL_PROTO
readonly default_release_base64='' # RMCP_INSTALL_SOURCE
readonly default_verify_keys='' # RMCP_INSTALL_KEYS
readonly service_unit='com.ha1bara.remote-mcp.agent' # RMCP_INSTALL_SERVICE_UNIT

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
warn() { printf 'Warning: %s\n' "$*" >&2; }

usage() {
    cat <<'EOF'
Usage: install.sh [options]
       install.sh uninstall [--purge]

  --config PATH                Startup JSON (first install can read agent.json beside the script)
  --interactive                Prompt for missing or placeholder settings and credentials
  --non-interactive            Require complete input without prompting
  --bin-dir DIR                Binary directory (default ~/.local/bin)
  --binary PATH                Install an explicitly trusted local binary
  --release-base-url URL       HTTPS release source
  --version TAG                Override the latest compatible stable release
  --variant VARIANT            Release variant (default standard)
  --verify-key KEY             Trusted Ed25519 public key (ed25519:base64url, repeatable)
  --token-stdin                Read the token from standard input
  --token-file PATH            Read the token from a private file and leave the file intact
  --set-token                  Replace the saved token (also accepts REMOTE_MCP_AGENT_TOKEN)
  --create-workspace           Create the workspace if it does not exist
  --service MODE               launchd or none
  --replace                    Replace the current installation's device, paths, or service
  --wait-timeout DURATION      Wait for the new Agent (seconds with optional s, or m; default 15s)
  --require-connected          Exit 3 when connection cannot be confirmed within the timeout
EOF
}

hash_stream() {
    local output
    output=$(/usr/bin/shasum -a 256) || return 1
    printf '%s\n' "${output%% *}"
}

byte_count() { /usr/bin/stat -Lf '%z' -- "$1"; }

confirm_bytes() {
    [[ $(byte_count "$1") == "$2" && $(hash_stream < "$1") == "$3" ]]
}

decode_b64() {
    if /usr/bin/base64 --help 2>&1 | /usr/bin/grep -q -- '-d'; then
        /usr/bin/base64 -d
    else
        /usr/bin/base64 -D
    fi
}

run_with_timeout() {
    local secs=$1
    shift
    "$@" &
    local cmd_pid=$!
    (
        exec >/dev/null 2>&1 </dev/null
        sleep "$secs" &
        local sleep_pid=$!
        trap 'kill "$sleep_pid" 2>/dev/null || true; exit 0' TERM INT HUP
        wait "$sleep_pid" 2>/dev/null || exit 0
        kill -TERM "$cmd_pid" 2>/dev/null || true
        sleep 1
        kill -KILL "$cmd_pid" 2>/dev/null || true
    ) &
    local dog_pid=$!
    local rc=0
    wait "$cmd_pid" 2>/dev/null || rc=$?
    kill "$dog_pid" 2>/dev/null || true
    wait "$dog_pid" 2>/dev/null || true
    return "$rc"
}

json_engine=''
select_json_engine() {
    if [[ ${RMCP_FORCE_JXA:-0} != 1 ]] && command -v jq >/dev/null 2>&1; then
        json_engine=jq
    elif [[ -x /usr/bin/osascript ]]; then
        json_engine=jxa
    else
        die 'JSON processing requires jq or macOS /usr/bin/osascript.'
    fi
}

run_jxa() {
    local body=$1
    /usr/bin/osascript -l JavaScript -e '
ObjC.import("Foundation");
ObjC.import("stdlib");
function env(name) {
  const v = $.NSProcessInfo.processInfo.environment.objectForKey(name);
  return v.isNil() ? "" : ObjC.unwrap(v);
}
function readUTF8(path) {
  const data = $.NSData.dataWithContentsOfFile(path);
  if (data.isNil()) $.exit(1);
  const s = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding);
  if (s.isNil()) $.exit(1);
  return ObjC.unwrap(s);
}
function canonicalJSON(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJSON).join(",") + "]";
  const keys = Object.keys(v).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canonicalJSON(v[k])).join(",") + "}";
}
' -e "$body"
}

json_require_single_object() {
    local file=$1
    if [[ $json_engine == jq ]]; then
        jq -es 'length == 1 and (.[0] | type == "object")' "$file" >/dev/null
    else
        RMCP_FILE=$file run_jxa '
const v = JSON.parse(readUTF8(env("RMCP_FILE")));
if (!v || typeof v !== "object" || Array.isArray(v)) $.exit(1);
' >/dev/null
    fi
}

json_get_field() {
    local file=$1 expr=$2
    if [[ $json_engine == jq ]]; then
        jq -r "$expr // empty" "$file"
    else
        RMCP_FILE=$file RMCP_EXPR=$expr run_jxa '
const obj = JSON.parse(readUTF8(env("RMCP_FILE")));
const parts = env("RMCP_EXPR").replace(/^\./, "").split(".");
let cur = obj;
for (const p of parts) {
  if (cur === null || cur === undefined || typeof cur !== "object") { cur = ""; break; }
  cur = cur[p];
}
if (cur === null || cur === undefined) cur = "";
String(cur);
'
    fi
}

json_get_field_str() {
    local raw=$1 expr=$2
    local tmp="$scratch/.inline.json"
    printf '%s' "$raw" > "$tmp"
    json_get_field "$tmp" "$expr"
}

json_list_origins() {
    local file=$1
    if [[ $json_engine == jq ]]; then
        jq -e '(.allowed_release_origins // []) | type == "array" and all(.[]; type == "string")' "$file" >/dev/null || return 1
        jq -r '.allowed_release_origins[]?' "$file"
    else
        RMCP_FILE=$file run_jxa '
const obj = JSON.parse(readUTF8(env("RMCP_FILE")));
const arr = obj.allowed_release_origins === undefined || obj.allowed_release_origins === null ? [] : obj.allowed_release_origins;
if (!Array.isArray(arr) || !arr.every(x => typeof x === "string")) $.exit(1);
arr.join("\n");
'
    fi
}

json_list_verify_keys() {
    local file=$1
    if [[ $json_engine == jq ]]; then
        jq -e '(.release_verify_keys // []) | type == "array" and all(.[]; type == "string" and test("^ed25519:[A-Za-z0-9_-]{43}$"))' "$file" >/dev/null || return 1
        jq -r '.release_verify_keys[]?' "$file"
    else
        RMCP_FILE=$file run_jxa '
const obj = JSON.parse(readUTF8(env("RMCP_FILE")));
const arr = obj.release_verify_keys === undefined || obj.release_verify_keys === null ? [] : obj.release_verify_keys;
const re = /^ed25519:[A-Za-z0-9_-]{43}$/;
if (!Array.isArray(arr) || !arr.every(x => typeof x === "string" && re.test(x))) $.exit(1);
arr.join("\n");
'
    fi
}

json_select_index_entry() {
    local index_file=$1 req_version=$2 target=$3
    if [[ $json_engine == jq ]]; then
        jq -es --arg version "$req_version" --arg target "$target" \
            --argjson schema "$release_schema" --argjson proto "$tunnel_proto" --argjson limit "$max_manifest_bytes" '
            def size($max): type == "number" and floor == . and . > 0 and . <= $max;
            def timestamp: type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T");
            def stable: .prerelease == false and (.version | split("+")[0] | contains("-") | not);
            def version_order: .version | split("+")[0][1:] | split(".") | map([length, .]);
            select(length == 1) | .[0] | select(.schema == $schema and (.releases | type == "array") and (.generated_at | timestamp)) |
            .releases |
            select(all(.[]; (.version | type == "string" and length <= 64 and test("^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$")) and
                (.prerelease | type == "boolean") and
                keys == ["manifest_path", "manifest_sha256", "manifest_size", "prerelease", "published_at", "targets", "tunnel_proto", "version"]) and
                (map(.version) | length == (unique | length))) |
            map(select(.tunnel_proto == $proto and (.targets | type == "array" and index($target) != null)) |
                select(if $version == "" then stable else .version == $version end)) |
            select(length > 0) |
            if $version == "" then group_by(version_order) | last | min_by(.version) else .[0] end |
            select(.manifest_path == (.version + "/release.json") and
                (.manifest_sha256 | type == "string" and test("^[0-9a-f]{64}$")) and (.manifest_size | size($limit)) and
                (.published_at | timestamp))
        ' "$index_file"
    else
        RMCP_FILE=$index_file RMCP_VER=$req_version RMCP_TARGET=$target \
        RMCP_SCHEMA=$release_schema RMCP_PROTO=$tunnel_proto RMCP_LIMIT=$max_manifest_bytes run_jxa '
const idx = JSON.parse(readUTF8(env("RMCP_FILE")));
const schema = Number(env("RMCP_SCHEMA")), proto = Number(env("RMCP_PROTO")), limit = Number(env("RMCP_LIMIT"));
const reqVer = env("RMCP_VER"), target = env("RMCP_TARGET");
const tsRe = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T/;
const verRe = /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;
const shaRe = /^[0-9a-f]{64}$/;
const wantKeys = "manifest_path,manifest_sha256,manifest_size,prerelease,published_at,targets,tunnel_proto,version";
if (!idx || idx.schema !== schema || !Array.isArray(idx.releases) || !tsRe.test(String(idx.generated_at))) $.exit(1);
const seen = new Set();
for (const r of idx.releases) {
  if (!r || typeof r !== "object" || Object.keys(r).sort().join(",") !== wantKeys) $.exit(1);
  if (typeof r.version !== "string" || r.version.length > 64 || !verRe.test(r.version) || seen.has(r.version)) $.exit(1);
  if (typeof r.prerelease !== "boolean") $.exit(1);
  seen.add(r.version);
}
const candidates = idx.releases.filter(r => {
  if (r.tunnel_proto !== proto || !Array.isArray(r.targets) || !r.targets.includes(target)) return false;
  if (reqVer !== "") return r.version === reqVer;
  return r.prerelease === false && !r.version.split("+")[0].includes("-");
});
if (candidates.length === 0) $.exit(1);
let chosen = candidates[0];
if (reqVer === "") {
  candidates.sort((a, b) => {
    const pa = a.version.split("+")[0].slice(1).split(".").map(Number);
    const pb = b.version.split("+")[0].slice(1).split(".").map(Number);
    for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pb[i] - pa[i];
    return a.version < b.version ? -1 : (a.version > b.version ? 1 : 0);
  });
  chosen = candidates[0];
}
if (chosen.manifest_path !== chosen.version + "/release.json" ||
    !shaRe.test(String(chosen.manifest_sha256)) ||
    typeof chosen.manifest_size !== "number" || !Number.isInteger(chosen.manifest_size) ||
    chosen.manifest_size <= 0 || chosen.manifest_size > limit || !tsRe.test(String(chosen.published_at))) $.exit(1);
JSON.stringify(chosen);
'
    fi
}

json_select_manifest_asset() {
    local release_file=$1 ver=$2 rel_path=$3 os_name=$4 arch_name=$5 var_name=$6
    if [[ $json_engine == jq ]]; then
        jq -es --arg version "$ver" --arg path "$rel_path" --arg os "$os_name" --arg arch "$arch_name" \
            --arg variant "$var_name" --argjson schema "$release_schema" --argjson proto "$tunnel_proto" --argjson limit "$max_asset_bytes" '
            select(length == 1) | .[0] | select(.schema == $schema and .version == $version and .tunnel_proto == $proto and
                (.commit | type == "string" and test("^[0-9a-f]{40}$")) and
                (.published_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T")) and (.assets | type == "array")) |
            [.assets[] | select(.os == $os and .arch == $arch and .variant == $variant)] | select(length == 1) | .[0] |
            select(.path == $path and (.size | type == "number" and floor == . and . > 0 and . <= $limit) and
                (.sha256 | type == "string" and test("^[0-9a-f]{64}$"))) |
            select((.signatures // []) | type == "array" and length <= 4 and
                (map(.kid) | length == (unique | length)) and all(.[];
                    (.kid | type == "string" and test("^[A-Za-z0-9_-]{8}$")) and
                    (.sig | type == "string" and test("^[A-Za-z0-9_-]{86}$"))))
        ' "$release_file"
    else
        RMCP_FILE=$release_file RMCP_VER=$ver RMCP_PATH=$rel_path RMCP_OS=$os_name RMCP_ARCH=$arch_name \
        RMCP_VAR=$var_name RMCP_SCHEMA=$release_schema RMCP_PROTO=$tunnel_proto RMCP_LIMIT=$max_asset_bytes run_jxa '
const m = JSON.parse(readUTF8(env("RMCP_FILE")));
const schema = Number(env("RMCP_SCHEMA")), proto = Number(env("RMCP_PROTO")), limit = Number(env("RMCP_LIMIT"));
if (!m || m.schema !== schema || m.version !== env("RMCP_VER") || m.tunnel_proto !== proto ||
    !/^[0-9a-f]{40}$/.test(String(m.commit)) || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T/.test(String(m.published_at)) ||
    !Array.isArray(m.assets)) $.exit(1);
const matches = m.assets.filter(a => a && a.os === env("RMCP_OS") && a.arch === env("RMCP_ARCH") && a.variant === env("RMCP_VAR"));
if (matches.length !== 1) $.exit(1);
const a = matches[0];
if (a.path !== env("RMCP_PATH") || typeof a.size !== "number" || !Number.isInteger(a.size) || a.size <= 0 || a.size > limit ||
    !/^[0-9a-f]{64}$/.test(String(a.sha256))) $.exit(1);
const sigs = a.signatures || [];
if (!Array.isArray(sigs) || sigs.length > 4) $.exit(1);
const kids = new Set();
for (const s of sigs) {
  if (!s || !/^[A-Za-z0-9_-]{8}$/.test(String(s.kid)) || !/^[A-Za-z0-9_-]{86}$/.test(String(s.sig)) || kids.has(s.kid)) $.exit(1);
  kids.add(s.kid);
}
JSON.stringify(a);
'
    fi
}

json_get_asset_sig() {
    local asset_file=$1 kid=$2
    if [[ $json_engine == jq ]]; then
        jq -r --arg kid "$kid" '.signatures[]? | select(.kid == $kid) | .sig' "$asset_file"
    else
        RMCP_FILE=$asset_file RMCP_KID=$kid run_jxa '
const a = JSON.parse(readUTF8(env("RMCP_FILE")));
const hit = (a.signatures || []).find(s => s && s.kid === env("RMCP_KID"));
hit ? String(hit.sig) : "";
'
    fi
}

json_get_allowed_roots_compact() {
    local file=$1
    if [[ $json_engine == jq ]]; then
        jq -c '.files.allowed_roots // null' "$file"
    else
        RMCP_FILE=$file run_jxa '
const obj = JSON.parse(readUTF8(env("RMCP_FILE")));
const r = obj.files && obj.files.allowed_roots !== undefined ? obj.files.allowed_roots : null;
JSON.stringify(r);
'
    fi
}

json_validate_string_array() {
    local raw=$1
    if [[ $json_engine == jq ]]; then
        jq -e 'type == "array" and all(.[]; type == "string")' <<< "$raw" >/dev/null
    else
        RMCP_RAW=$raw run_jxa '
const arr = JSON.parse(env("RMCP_RAW"));
if (!Array.isArray(arr) || !arr.every(x => typeof x === "string")) $.exit(1);
' >/dev/null
    fi
}

json_update_startup() {
    local file=$1 ws=$2 dev=$3 url=$4 roots=$5 out=$6
    if [[ $json_engine == jq ]]; then
        jq --arg workspace "$ws" --arg device "$dev" --arg url "$url" --argjson roots "$roots" '
            .device_id=$device | .hub_ws_url=$url | .workspace=$workspace | .files.allowed_roots=$roots
        ' "$file" > "$out"
    else
        RMCP_FILE=$file RMCP_WS=$ws RMCP_DEV=$dev RMCP_URL=$url RMCP_ROOTS=$roots run_jxa '
const obj = JSON.parse(readUTF8(env("RMCP_FILE")));
obj.device_id = env("RMCP_DEV");
obj.hub_ws_url = env("RMCP_URL");
obj.workspace = env("RMCP_WS");
if (!obj.files || typeof obj.files !== "object") obj.files = {};
obj.files.allowed_roots = JSON.parse(env("RMCP_ROOTS"));
JSON.stringify(obj, null, 2);
' > "$out"
    fi
}

json_validate_startup_ready_and_managed() {
    local file=$1
    if [[ $json_engine == jq ]]; then
        jq -e '.token_env == "REMOTE_MCP_AGENT_TOKEN" and ([.. | strings | contains("CHANGE_ME")] | all(. == false))' "$file" >/dev/null || return 1
        jq -cS '{workspace, files, search, terminal}' "$file"
    else
        RMCP_FILE=$file run_jxa '
const obj = JSON.parse(readUTF8(env("RMCP_FILE")));
function hasPlaceholder(v) {
  if (typeof v === "string") return v.includes("CHANGE_ME");
  if (Array.isArray(v)) return v.some(hasPlaceholder);
  if (v && typeof v === "object") return Object.values(v).some(hasPlaceholder);
  return false;
}
if (obj.token_env !== "REMOTE_MCP_AGENT_TOKEN" || hasPlaceholder(obj)) $.exit(1);
const subset = {
  files: obj.files !== undefined ? obj.files : null,
  search: obj.search !== undefined ? obj.search : null,
  terminal: obj.terminal !== undefined ? obj.terminal : null,
  workspace: obj.workspace !== undefined ? obj.workspace : null,
};
canonicalJSON(subset);
'
    fi
}

json_validate_install_record() {
    local file=$1
    if [[ $json_engine == jq ]]; then
        jq -e '.schema == 1 and (.device_id | type == "string" and test("^[a-z][a-z0-9-]{0,31}$")) and
            (.config_path | type == "string" and startswith("/")) and
            (.binary_path | type == "string" and startswith("/")) and
            (.managed_hash | type == "string" and test("^[0-9a-f]{64}$")) and
            (.service == "none" or .service == "launchd")' "$file" >/dev/null
    else
        RMCP_FILE=$file run_jxa '
const r = JSON.parse(readUTF8(env("RMCP_FILE")));
if (!r || r.schema !== 1 || !/^[a-z][a-z0-9-]{0,31}$/.test(String(r.device_id)) ||
    typeof r.config_path !== "string" || !r.config_path.startsWith("/") ||
    typeof r.binary_path !== "string" || !r.binary_path.startsWith("/") ||
    !/^[0-9a-f]{64}$/.test(String(r.managed_hash)) ||
    (r.service !== "none" && r.service !== "launchd")) $.exit(1);
' >/dev/null
    fi
}

json_write_install_record() {
    local dev=$1 cfg=$2 bin=$3 hash=$4 svc=$5 out=$6
    if [[ $json_engine == jq ]]; then
        jq -n --arg device "$dev" --arg config "$cfg" --arg binary "$bin" --arg hash "$hash" --arg service "$svc" \
            '{schema:1, device_id:$device, config_path:$config, binary_path:$binary, managed_hash:$hash, service:$service}' > "$out"
    else
        RMCP_DEV=$dev RMCP_CFG=$cfg RMCP_BIN=$bin RMCP_HASH=$hash RMCP_SVC=$svc run_jxa '
JSON.stringify({
  schema: 1,
  device_id: env("RMCP_DEV"),
  config_path: env("RMCP_CFG"),
  binary_path: env("RMCP_BIN"),
  managed_hash: env("RMCP_HASH"),
  service: env("RMCP_SVC"),
}, null, 2);
' > "$out"
    fi
}

json_validate_build_info() {
    local file=$1 req_ver=$2 req_var=$3 arch_name=$4 expect_var=$5
    if [[ $json_engine == jq ]]; then
        jq -es --arg version "$req_ver" --arg variant "$req_var" --arg arch "$arch_name" \
            --argjson proto "$tunnel_proto" --argjson expect_variant "$expect_var" '
            select(length == 1) | .[0] | keys == ["arch", "os", "tunnel_proto", "variant", "version"] and
            .os == "darwin" and .arch == $arch and .tunnel_proto == $proto and
            (.version | type == "string" and test("^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")) and
            (.variant | type == "string" and test("^[a-z0-9][a-z0-9-]{0,31}$")) and
            ($version == "" or (.version == $version and .variant == $variant)) and
            ($expect_variant == 0 or .variant == $variant)
        ' "$file" >/dev/null
    else
        RMCP_FILE=$file RMCP_VER=$req_ver RMCP_VAR=$req_var RMCP_ARCH=$arch_name \
        RMCP_PROTO=$tunnel_proto RMCP_EXP=$expect_var run_jxa '
const b = JSON.parse(readUTF8(env("RMCP_FILE")));
if (!b || Object.keys(b).sort().join(",") !== "arch,os,tunnel_proto,variant,version") $.exit(1);
if (b.os !== "darwin" || b.arch !== env("RMCP_ARCH") || b.tunnel_proto !== Number(env("RMCP_PROTO"))) $.exit(1);
if (!/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(String(b.version)) || !/^[a-z0-9][a-z0-9-]{0,31}$/.test(String(b.variant))) $.exit(1);
if (env("RMCP_VER") !== "" && (b.version !== env("RMCP_VER") || b.variant !== env("RMCP_VAR"))) $.exit(1);
if (Number(env("RMCP_EXP")) !== 0 && b.variant !== env("RMCP_VAR")) $.exit(1);
' >/dev/null
    fi
}

json_check_config_output() {
    local file=$1 dev=$2 cfg=$3 mode=$4
    if [[ $json_engine == jq ]]; then
        case $mode in
            warnings) jq -r '.warnings[]? | "Warning: " + .' "$file" 2>/dev/null || true ;;
            errors) jq -r '.errors[]? | "Error: " + .' "$file" 2>/dev/null || true ;;
            ok) jq -e --arg device "$dev" --arg config "$cfg" '.ok == true and .device_id == $device and .config_path == $config' "$file" >/dev/null ;;
            managed) jq -e '.has_managed_config == true' "$file" >/dev/null ;;
        esac
    else
        RMCP_FILE=$file RMCP_DEV=$dev RMCP_CFG=$cfg RMCP_MODE=$mode run_jxa '
let c;
try { c = JSON.parse(readUTF8(env("RMCP_FILE"))); } catch (_) { $.exit(1); }
const m = env("RMCP_MODE");
if (m === "warnings") {
  (c.warnings || []).map(w => "Warning: " + w).join("\n");
} else if (m === "errors") {
  (c.errors || []).map(e => "Error: " + e).join("\n");
} else if (m === "ok") {
  if (!(c && c.ok === true && c.device_id === env("RMCP_DEV") && c.config_path === env("RMCP_CFG"))) $.exit(1);
  "";
} else if (m === "managed") {
  if (!(c && c.has_managed_config === true)) $.exit(1);
  "";
}
'
    fi
}

json_receipt_running() {
    local raw=$1
    local tmp="$scratch/.receipt.json"
    printf '%s' "$raw" > "$tmp"
    if [[ $json_engine == jq ]]; then
        jq -e '.running == true' "$tmp" >/dev/null 2>&1
    else
        RMCP_FILE=$tmp run_jxa '
const r = JSON.parse(readUTF8(env("RMCP_FILE")));
if (!r || r.running !== true) $.exit(1);
' >/dev/null 2>&1
    fi
}

json_receipt_state() {
    local raw=$1 prev=$2 hash=$3 dev=$4 url=$5
    local tmp="$scratch/.receipt.json"
    printf '%s' "$raw" > "$tmp"
    if [[ $json_engine == jq ]]; then
        jq -e --arg previous "$prev" --arg hash "$hash" --arg device "$dev" --arg url "$url" '
            .running == true and .status.device_id == $device and .status.hub_ws_url == $url and
            .status.token_hash == $hash and (.status.boot_id | type == "string" and length > 0 and . != $previous)
        ' "$tmp" >/dev/null 2>&1 || return 1
        local st conn err_msg
        st=$(jq -r '.status.state // ""' "$tmp")
        conn=$(jq -r 'if (.status.conn_id | type == "number" and . > 0) then "1" else "0" end' "$tmp")
        err_msg=$(jq -r '.status.last_error // ""' "$tmp")
        printf '%s\t%s\t%s\n' "$st" "$conn" "$err_msg"
    else
        RMCP_FILE=$tmp RMCP_PREV=$prev RMCP_HASH=$hash RMCP_DEV=$dev RMCP_URL=$url run_jxa '
const r = JSON.parse(readUTF8(env("RMCP_FILE")));
if (!r || r.running !== true || !r.status) $.exit(1);
const s = r.status;
if (s.device_id !== env("RMCP_DEV") || s.hub_ws_url !== env("RMCP_URL") || s.token_hash !== env("RMCP_HASH") ||
    typeof s.boot_id !== "string" || s.boot_id.length === 0 || s.boot_id === env("RMCP_PREV")) $.exit(1);
const conn = typeof s.conn_id === "number" && s.conn_id > 0 ? "1" : "0";
[String(s.state || ""), conn, String(s.last_error || "")].join("\t");
'
    fi
}

release_origin() {
    local LC_ALL=C url=$1 host port url_path
    local pattern='^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:([0-9]{1,5}))?(/[^[:space:][:cntrl:]?#%\\]*)?$'
    [[ ${#url} -le 2048 && $url =~ $pattern ]] || return 1
    host=${match[1]:l}
    port=${match[3]-}
    url_path=${match[4]-}
    if [[ -n $port ]]; then
        port=$((10#$port))
        (( port >= 1 && port <= 65535 )) || return 1
        [[ $port != 443 ]] || port=''
    fi
    [[ $url_path != *//* && $url_path/ != */../* && $url_path/ != */./* ]] || return 1
    printf 'https://%s%s\n' "$host" "${port:+:$port}"
}

check_release_origin() {
    local selected candidate origin origins_raw count=0 allowed=0
    selected=$(release_origin "$release_base/") || die 'Release base must be a canonical HTTPS URL.'
    origins_raw=$(json_list_origins "$config_input") || die 'allowed_release_origins must be an array of HTTPS origins.'
    if [[ -n $origins_raw ]]; then
        while IFS= read -r candidate; do
            [[ -n $candidate ]] || continue
            (( count++ ))
            [[ $candidate =~ '^https://[^/]+/?$' ]] || die 'Invalid allowed_release_origins entry.'
            origin=$(release_origin "$candidate") || die 'Invalid allowed_release_origins entry.'
            [[ $origin != "$selected" ]] || allowed=1
        done <<< "$origins_raw"
    fi
    if (( count != 0 && allowed == 0 )); then
        die 'Release source is outside allowed_release_origins.'
    fi
}

download() {
    local url=$1 limit=$2 raw=$3 encoding=$4 headers="$scratch/http.headers" status result=0
    local -a curl_flags=(--disable --silent --show-error --fail --globoff --proto '=https'
        --connect-timeout 10 --max-time 300 --speed-limit 1 --speed-time 30
        --max-filesize "$limit" --dump-header "$headers")
    /usr/bin/curl "${curl_flags[@]}" -H "Accept-Encoding: $encoding" -- "$url" | /usr/bin/head -c "$((limit + 1))" > "$raw" || result=$?
    status=$(/usr/bin/awk '/^HTTP\// {status=$2} END {print status}' "$headers") || die 'Cannot read release response headers.'
    (( result == 0 )) || die "Release download failed or exceeded its transfer limit (HTTP ${status:-unknown})."
    (( $(byte_count "$raw") <= limit )) || die 'Release download exceeded its transfer limit.'
    [[ $status == 200 ]] || die "Release source returned HTTP ${status:-unknown}; redirects are disabled."
    response_encoding=$(/usr/bin/awk '
        /^HTTP\// {value=""; count=0}
        tolower($0) ~ /^content-encoding[[:space:]]*:/ {
            sub(/^[^:]*:[[:space:]]*/, "")
            sub(/[[:space:]]*$/, "")
            value=tolower($0); count++
        }
        END {if (count > 1) print "invalid"; else print value}
    ' "$headers") || die 'Cannot read release response headers.'
}

download_metadata() {
    download "$1" "$2" "$3" identity
    [[ -z $response_encoding || $response_encoding == identity ]] || die 'Unexpected metadata Content-Encoding.'
}

decode_base64url() {
    local value=$1 file=$2 expected=$3
    case $((${#value} % 4)) in
        2) value+='==' ;;
        3) value+='=' ;;
    esac
    printf '%s' "${value//-/+}" | /usr/bin/tr '_' '/' | decode_b64 > "$file" || return 1
    [[ $(byte_count "$file") == "$expected" && $(/usr/bin/base64 < "$file" | /usr/bin/tr '+/' '-_' | /usr/bin/tr -d '=\n') == "$1" ]]
}

find_openssl3() {
    local candidate
    for candidate in \
        "$(command -v openssl 2>/dev/null || true)" \
        /opt/homebrew/opt/openssl@3/bin/openssl \
        /opt/homebrew/bin/openssl \
        /usr/local/opt/openssl@3/bin/openssl \
        /usr/local/bin/openssl \
        /opt/local/bin/openssl; do
        if [[ -n $candidate && -x $candidate && $("$candidate" version 2>/dev/null || true) == 'OpenSSL 3.'* ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

verify_openssl() {
    local openssl_bin
    openssl_bin=$(find_openssl3) ||
        die 'First-time online Ed25519 verification on macOS requires OpenSSL 3.x (brew install openssl@3) or an offline --binary.'
    printf 'ha1bara-remote-mcp-asset-v%s\nversion=%s\ntunnel_proto=%s\nos=%s\narch=%s\nvariant=%s\nsize=%s\nsha256=%s\n' \
        "$release_schema" "$version" "$tunnel_proto" "$agent_os" "$agent_arch" "$variant" "$asset_size" "$asset_sha" > "$scratch/claim"
    local key kid signature matched=0 seen=' '
    for key in "${verify_keys[@]}"; do
        [[ $key =~ '^ed25519:[a-zA-Z0-9_-]{43}$' ]] || die 'Invalid Ed25519 public key.'
        decode_base64url "${key#ed25519:}" "$scratch/pub.raw" 32 || die 'Invalid Ed25519 public key.'
        kid=$("$openssl_bin" dgst -sha256 -binary "$scratch/pub.raw" | /usr/bin/head -c 6 | /usr/bin/base64 | /usr/bin/tr '+/' '-_')
        [[ $seen != *" $kid "* ]] || die 'Duplicate Ed25519 public key.'
        seen+="$kid "
        signature=$(json_get_asset_sig "$scratch/asset.json" "$kid")
        [[ -n $signature ]] || continue
        decode_base64url "$signature" "$scratch/sig" 64 || die 'Invalid Ed25519 signature.'
        { printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; cat "$scratch/pub.raw"; } > "$scratch/pub.der"
        if "$openssl_bin" pkeyutl -verify -rawin -pubin -keyform DER -inkey "$scratch/pub.der" \
            -in "$scratch/claim" -sigfile "$scratch/sig" >/dev/null 2>&1; then
            matched=1
        fi
    done
    (( matched )) || die 'Release asset signature does not match a trusted Ed25519 key.'
}

verify_release() {
    local key keys_raw result=0
    local -a verify_args=()
    if (( ${#verify_keys[@]} == 0 )); then
        keys_raw=$(json_list_verify_keys "$config_input") || die 'Invalid release_verify_keys.'
        if [[ -n $keys_raw ]]; then
            verify_keys=("${(@f)keys_raw}")
        fi
    fi
    (( ${#verify_keys[@]} <= 4 )) || die 'At most four Ed25519 verification keys are supported.'
    if [[ -x $previous_binary ]] && run_with_timeout 8 "$previous_binary" release verify -h >/dev/null 2>&1; then
        for key in "${verify_keys[@]}"; do verify_args+=(-verify-key "$key"); done
        run_with_timeout 8 "$previous_binary" release verify -kind asset -version "$version" -manifest "$scratch/release.json" \
            -arch "$agent_arch" -variant "$variant" "${verify_args[@]}" || result=$?
        if (( result == 0 )); then return; fi
        [[ $result == 4 && ${#verify_keys[@]} == 0 ]] || die 'Trusted Agent rejected the release signature or manifest.'
    elif (( ${#verify_keys[@]} != 0 )); then
        verify_openssl
        return
    fi
    die 'Online installation requires a trusted Ed25519 release verification key.'
}

fetch_release() {
    [[ -x /usr/bin/curl && -x /usr/bin/gzip ]] || die 'Online installation requires /usr/bin/curl and /usr/bin/gzip.'
    local semver_re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
    [[ -z $version || ( ${#version} -le 64 && $version =~ $semver_re ) ]] ||
        die 'Expected a v-prefixed SemVer --version.'
    check_release_origin
    local target="$agent_os/$agent_arch/$variant" name=agent wire_limit manifest_sha manifest_size
    [[ $variant == standard ]] || name+="-$variant"
    local asset_path="$agent_os/$agent_arch/$name"
    download_metadata "$release_base/index.json" "$max_index_bytes" "$scratch/index.json"
    json_select_index_entry "$scratch/index.json" "$version" "$target" > "$scratch/entry.json" ||
        die "Target is missing or incompatible in the v$release_schema release index."
    version=$(json_get_field "$scratch/entry.json" '.version')
    manifest_sha=$(json_get_field "$scratch/entry.json" '.manifest_sha256')
    manifest_size=$(json_get_field "$scratch/entry.json" '.manifest_size')
    download_metadata "$release_base/$version/release.json" "$max_manifest_bytes" "$scratch/release.json"
    confirm_bytes "$scratch/release.json" "$manifest_size" "$manifest_sha" ||
        die 'Release manifest size or SHA-256 does not match the index.'
    json_select_manifest_asset "$scratch/release.json" "$version" "$asset_path" "$agent_os" "$agent_arch" "$variant" > "$scratch/asset.json" ||
        die 'Release does not contain one valid asset for this target.'
    asset_size=$(json_get_field "$scratch/asset.json" '.size')
    asset_sha=$(json_get_field "$scratch/asset.json" '.sha256')
    verify_release
    wire_limit=$((asset_size + asset_size / 10 + 64 * 1024))
    if (( wire_limit > max_asset_bytes )); then wire_limit=$max_asset_bytes; fi
    download "$release_base/$version/$asset_path" "$wire_limit" "$scratch/download" gzip
    case $response_encoding in
        ''|identity) cp -- "$scratch/download" "$candidate" ;;
        gzip) /usr/bin/gzip -dc -- "$scratch/download" | /usr/bin/head -c "$((asset_size + 1))" > "$candidate" ||
            die 'Release gzip stream is corrupt or exceeds the declared size.' ;;
        *) die 'Unexpected asset Content-Encoding.' ;;
    esac
    confirm_bytes "$candidate" "$asset_size" "$asset_sha" || die 'Release asset size or SHA-256 does not match the manifest.'
}

canonical_path() {
    local raw=${1-}
    [[ -n $raw && $raw != *[[:cntrl:]]* ]] || return 1
    [[ $raw == /* ]] || raw="$PWD/$raw"
    local -a parts stack
    local part
    parts=("${(@s:/:)raw}")
    stack=()
    for part in "${parts[@]}"; do
        case $part in
            ''|'.') continue ;;
            '..')
                if (( ${#stack[@]} > 0 )); then
                    stack=("${stack[@]:0:$((${#stack[@]} - 1))}")
                fi
                ;;
            *) stack+=("$part") ;;
        esac
    done
    (( ${#stack[@]} > 0 )) || return 1
    local i=${#stack[@]} prefix resolved suffix=''
    while (( i > 0 )); do
        prefix="/${(j:/:)stack[1,i]}"
        if [[ -d $prefix && ! -L $prefix ]]; then
            resolved=$(cd -- "$prefix" 2>/dev/null && pwd -P) || return 1
            [[ -z $suffix ]] || resolved="${resolved%/}/$suffix"
            [[ $resolved == /* && $resolved != / && $resolved != *[[:cntrl:]]* ]] || return 1
            printf '%s\n' "$resolved"
            return 0
        elif [[ -L $prefix || -e $prefix ]]; then
            if [[ -d $prefix ]]; then
                resolved=$(cd -- "$prefix" 2>/dev/null && pwd -P) || return 1
                [[ -z $suffix ]] || resolved="${resolved%/}/$suffix"
                [[ $resolved == /* && $resolved != / && $resolved != *[[:cntrl:]]* ]] || return 1
                printf '%s\n' "$resolved"
                return 0
            fi
            if (( i == ${#stack[@]} )); then
                local parent_dir="/"
                (( i == 1 )) || parent_dir="/${(j:/:)stack[1,$((i - 1))]}"
                resolved=$(cd -- "$parent_dir" 2>/dev/null && pwd -P) || return 1
                local leaf=${stack[i]}
                if [[ -L "$resolved/$leaf" ]]; then
                    local link_target
                    link_target=$(/usr/bin/readlink "$resolved/$leaf") || return 1
                    if [[ $link_target == /* ]]; then
                        canonical_path "$link_target"
                    else
                        canonical_path "${resolved%/}/$link_target"
                    fi
                    return $?
                fi
                resolved="${resolved%/}/$leaf"
                [[ $resolved == /* && $resolved != / && $resolved != *[[:cntrl:]]* ]] || return 1
                printf '%s\n' "$resolved"
                return 0
            fi
            return 1
        fi
        if [[ -z $suffix ]]; then
            suffix=${stack[i]}
        else
            suffix="${stack[i]}/$suffix"
        fi
        (( i-- ))
    done
    resolved="/$suffix"
    [[ $resolved == /* && $resolved != / && $resolved != *[[:cntrl:]]* ]] || return 1
    printf '%s\n' "$resolved"
}

check_parent_chain() {
    local dir_path=$1 owner group mode
    while [[ -n $dir_path && $dir_path != / ]]; do
        if [[ -e $dir_path || -L $dir_path ]]; then
            [[ -d $dir_path && ! -L $dir_path ]] || die "Installation path is not a regular directory: $dir_path"
            read -r owner group mode < <(/usr/bin/stat -f '%u %g %p' -- "$dir_path") || die "Cannot inspect installation directory: $dir_path"
            if ! (( (owner == uid || owner == 0) &&
                    ((8#$mode & 8#002) == 0 || (owner == 0 && (8#$mode & 8#1000) != 0)) &&
                    ((8#$mode & 8#020) == 0 || group == 0 || group == 80 || (owner == 0 && (8#$mode & 8#1000) != 0)) )); then
                die "Installation directory has an untrusted owner or permissions: $dir_path"
            fi
        fi
        dir_path=${dir_path%/*}
    done
}

own_directory() {
    check_parent_chain "$1"
    mkdir -p -- "$1"
    [[ $(/usr/bin/stat -f '%u' -- "$1") == "$uid" && -w $1 ]] ||
        die 'The installation directory must be writable by and owned by this account.'
}

check_file() {
    local target_path=$1 forbidden_mode=$2 owner mode links
    [[ -f $target_path && ! -L $target_path ]] || die 'Expected a regular file and found a different file type.'
    read -r owner mode links < <(/usr/bin/stat -f '%u %p %l' -- "$target_path") ||
        die 'Cannot inspect file ownership and permissions.'
    (( owner == uid && links == 1 && (8#$mode & 8#$forbidden_mode) == 0 )) ||
        die 'Expected a singly linked file owned by this account with restricted permissions.'
}

token_is_valid() {
    local LC_ALL=C
    [[ ${#token} -ge 32 && ${#token} -le 4096 && $token != *[![:graph:]]* ]]
}

read_token_stream() {
    local raw
    raw=$(/usr/bin/head -c 4099; printf x)
    raw=${raw%x}
    [[ $raw != *$'\0'* ]] || die 'Device token contains a NUL byte.'
    if [[ $raw == *$'\n' ]]; then
        raw=${raw%$'\n'}
        raw=${raw%$'\r'}
    fi
    [[ $raw != *$'\n'* && $raw != *$'\r'* ]] || die 'Expected one single-line device token.'
    token=$raw
    token_is_valid || die 'Expected one printable ASCII device token between 32 and 4096 bytes.'
}

read_source_token() {
    local token_fd identity opened_id
    check_file "$source_token" 0077
    identity=$(/usr/bin/stat -f '%d:%i' -- "$source_token")
    exec {token_fd}< "$source_token"
    if [[ -e "/dev/fd/$token_fd" ]]; then
        opened_id=$(/usr/bin/stat -Lf '%d:%i' -- "/dev/fd/$token_fd")
        [[ $opened_id == "$identity" ]] || die 'Token source changed while opening it.'
    fi
    read_token_stream <& "$token_fd"
    exec {token_fd}<&-
}

read_saved_token() {
    local entry encoded char
    (( $(byte_count "$token_file") <= 8224 )) || return 1
    entry=$(cat -- "$token_file"; printf x) || return 1
    entry=${entry%x}
    [[ $entry != *$'\0'* ]] || return 1
    entry=${entry%$'\n'}
    [[ $entry == REMOTE_MCP_AGENT_TOKEN=* && $entry != *$'\n'* ]] || return 1
    encoded=${entry#REMOTE_MCP_AGENT_TOKEN=}
    if [[ $encoded == \"*\" && ${#encoded} -ge 2 ]]; then
        encoded=${encoded:1:$((${#encoded} - 2))}
        token=''
        while [[ -n $encoded ]]; do
            char=${encoded:0:1}; encoded=${encoded:1}
            if [[ $char == \\ ]]; then
                [[ -n $encoded ]] || return 1
                char=${encoded:0:1}; encoded=${encoded:1}
                [[ $char == [\\\"\$\\\`] ]] || return 1
            fi
            token+=$char
        done
    elif [[ $encoded == \'*\' && ${#encoded} -ge 2 ]]; then
        token=${encoded:1:$((${#encoded} - 2))}
    else
        token=$encoded
    fi
    token_is_valid
}

write_token_file() {
    local escaped=$token
    escaped=${escaped//\\/\\\\}
    escaped=${escaped//\"/\\\"}
    escaped=${escaped//\$/\\\$}
    escaped=${escaped//\`/\\\`}
    printf 'REMOTE_MCP_AGENT_TOKEN="%s"\n' "$escaped" > "$1"
}

select_token() {
    local saved=''
    if [[ -e $token_file || -L $token_file ]]; then
        check_file "$token_file" 0077
        if read_saved_token; then
            saved=$token
        elif (( ! rotate_token )); then
            die 'Saved Agent credential is invalid. Use --set-token with the replacement credential.'
        fi
    fi
    if [[ $token_input == stdin ]]; then
        read_token_stream
    elif [[ $token_input == file ]]; then
        read_source_token
    elif [[ -n $environment_token ]]; then
        token=$environment_token
    elif (( rotate_token || replace_identity )) || [[ -z $saved ]]; then
        (( interactive )) || die 'Supply the device token through --token-stdin, --token-file, or REMOTE_MCP_AGENT_TOKEN.'
        printf 'Device token: ' >&2
        IFS= read -rs -u "$tty_fd" token || die 'Could not read a token from the terminal.'
        printf '\n' >&2
    else
        token=$saved
    fi
    token_is_valid || die 'Expected a printable ASCII device token between 32 and 4096 bytes.'
    if [[ -n $saved && $saved != "$token" ]] && (( ! rotate_token && ! replace_identity )); then
        die 'Use --set-token to replace the saved credential.'
    fi
    if (( replace_identity )) && [[ $token == "$saved" ]]; then
        die 'Provide the credential for the replacement device.'
    fi
    unset environment_token
    token_hash=$(printf '%s' "$token" | hash_stream)
}

prompt() {
    local msg=$1 var_name=$2 reply=''
    printf '%s' "$msg" >&2
    IFS= read -r -u "$tty_fd" reply || die 'Could not read from the terminal.'
    typeset -g "$var_name=$reply"
}

prepare_config() {
    local input_path=$config_path companion_config=0
    if (( ! record_exists && ! rotate_token )) && [[ -z $config_option && ! -e $config_path && ! -L $config_path &&
        ( -e $script_dir/agent.json || -L $script_dir/agent.json ) ]]; then
        check_parent_chain "$script_dir"
        input_path=$script_dir/agent.json
        companion_config=1
    fi
    config_input=$scratch/agent.json
    if [[ -e $input_path || -L $input_path ]]; then
        check_file "$input_path" 0022
        (( $(byte_count "$input_path") <= 1024 * 1024 )) || die 'Agent startup config exceeds 1 MiB.'
        json_require_single_object "$input_path" || die 'Agent startup config must contain one JSON object.'
        cp -- "$input_path" "$config_input"
    elif (( interactive )); then
        printf '%s\n' '{"token_env":"REMOTE_MCP_AGENT_TOKEN"}' > "$config_input"
    else
        die 'Startup config is missing. Provide --config or run in interactive mode.'
    fi
    local workspace supplied_roots roots choice managed_subset
    workspace=$(json_get_field "$config_input" '.workspace')
    device=$(json_get_field "$config_input" '.device_id')
    hub_url=$(json_get_field "$config_input" '.hub_ws_url')
    if (( interactive )); then
        local original_url=$hub_url original_device=$device original_workspace=$workspace
        if [[ -z $hub_url || $hub_url == *CHANGE_ME* ]]; then
            prompt 'Hub WebSocket URL: ' hub_url
        fi
        if [[ -z $device || $device == *CHANGE_ME* ]]; then
            prompt 'Device ID: ' device
        fi
        if [[ -z $workspace || $workspace == *CHANGE_ME* ]]; then
            prompt 'Absolute workspace directory: ' workspace
        fi
        supplied_roots=$(json_get_allowed_roots_compact "$config_input")
        if [[ $supplied_roots == null || $supplied_roots == *CHANGE_ME* ]] ||
            { (( companion_config )) && [[ $supplied_roots == '[]' ]]; }; then
            prompt 'Additional allowed roots as a JSON string array (Enter for []): ' roots
            roots=${roots:-'[]'}
            json_validate_string_array "$roots" || die 'Allowed roots must be a JSON string array.'
        else
            roots=$supplied_roots
        fi
        if [[ $workspace != "$original_workspace" || $device != "$original_device" || $hub_url != "$original_url" || $roots != "$supplied_roots" ]]; then
            json_update_startup "$config_input" "$workspace" "$device" "$hub_url" "$roots" "$scratch/generated.json" ||
                die 'Could not prepare startup config.'
            mv -f -- "$scratch/generated.json" "$config_input"
        fi
    fi
    managed_subset=$(json_validate_startup_ready_and_managed "$config_input") ||
        die 'Replace all CHANGE_ME placeholders and set token_env to REMOTE_MCP_AGENT_TOKEN.'
    [[ $device =~ '^[a-z][a-z0-9-]{0,31}$' && -n $hub_url && $workspace == /* ]] ||
        die 'Provide a device ID, Hub WebSocket URL, and absolute workspace directory.'
    if [[ ! -d $workspace ]]; then
        if (( interactive && ! create_workspace )); then
            prompt 'Workspace does not exist. Create it? [y/N] ' choice
            if [[ $choice == [yY] || $choice == [yY][eE][sS] ]]; then create_workspace=1; fi
        fi
        (( create_workspace )) || die 'Workspace does not exist; use --create-workspace to create it.'
        mkdir -p -- "$workspace"
    fi
    managed_hash=$(printf '%s' "$managed_subset" | hash_stream)
}

launchd_ready() {
    [[ -x /bin/launchctl ]] && /bin/launchctl print "$launchd_domain" >/dev/null 2>&1
}

xml_escape() {
    local v=$1
    v=${v//&/&amp;}
    v=${v//</&lt;}
    v=${v//>/&gt;}
    v=${v//\"/&quot;}
    v=${v//\'/&apos;}
    printf '%s' "$v"
}

run_exec_line() {
    printf 'exec %s -config %s\n' "${(qq)1}" "${(qq)2}"
}

make_run_script() {
    cat <<'EOF'
#!/bin/zsh
emulate -L zsh
setopt errexit nounset pipefail no_xtrace
umask 077
for env_name in ${(k)parameters[(I)REMOTE_MCP_*]} ${(k)parameters[(I)AGENT_RELEASE_SIGNING_*]}; do
    unset "$env_name"
done
EOF
    printf 'set -a\nsource %s\nset +a\n' "${(qq)token_file}"
    run_exec_line "$binary_path" "$config_path"
}

make_launchd_plist() {
    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$(xml_escape "$service_unit")</string>
    <key>ProgramArguments</key>
    <array>
        <string>$(xml_escape "$run_script")</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardOutPath</key>
    <string>$(xml_escape "$launchd_stdout_log")</string>
    <key>StandardErrorPath</key>
    <string>$(xml_escape "$launchd_stderr_log")</string>
</dict>
</plist>
EOF
}

read_installation() {
    previous_device='' previous_hash='' recorded_service='' previous_config=$standard_config previous_binary=$standard_binary
    record_exists=0
    if [[ -e $install_record || -L $install_record ]]; then
        check_file "$install_record" 0077
        json_validate_install_record "$install_record" || die 'Saved installation record is invalid.'
        previous_device=$(json_get_field "$install_record" '.device_id')
        previous_hash=$(json_get_field "$install_record" '.managed_hash')
        previous_config=$(json_get_field "$install_record" '.config_path')
        previous_binary=$(json_get_field "$install_record" '.binary_path')
        recorded_service=$(json_get_field "$install_record" '.service')
        [[ $(canonical_path "$previous_config") == "$previous_config" && $(canonical_path "$previous_binary") == "$previous_binary" &&
            ${previous_binary##*/} == agent ]] || die 'Saved installation paths are invalid.'
        record_exists=1
    fi
    previous_service=none
    if [[ -e $launchd_plist || -L $launchd_plist ]]; then
        check_parent_chain "${launchd_plist%/*}"
        check_file "$launchd_plist" 0022
        previous_service=launchd
        if [[ -e $run_script || -L $run_script ]]; then
            check_parent_chain "${run_script%/*}"
            check_file "$run_script" 0022
            local prior_exec
            prior_exec=$(/usr/bin/sed -n '/^exec /p' "$run_script")
            if [[ $prior_exec != "$(run_exec_line "$previous_binary" "$previous_config")" ]] && (( ! replace )); then
                die 'Existing launchd wrapper uses a different command or config path; use --replace.'
            fi
        fi
    fi
    if [[ -e $previous_binary || -L $previous_binary ]]; then
        check_parent_chain "${previous_binary%/*}"
        check_file "$previous_binary" 0022
    fi
    if [[ -z $previous_device && -f $previous_config && ( $previous_service != none || -x $previous_binary || $command == uninstall ) ]]; then
        check_file "$previous_config" 0022
        previous_device=$(json_get_field "$previous_config" '.device_id') || die 'Existing startup config is invalid.'
        if [[ ! $previous_device =~ '^[a-z][a-z0-9-]{0,31}$' ]]; then previous_device=''; fi
    fi
}

ensure_service_available() {
    if [[ $1 == launchd ]]; then
        launchd_ready || die "launchd GUI session ($launchd_domain) is unavailable (for example, headless SSH without desktop auto-login). Enable automatic desktop login or pass --service none."
        [[ -x /usr/bin/plutil ]] || die 'Required command is unavailable: /usr/bin/plutil.'
    fi
}

select_service() {
    local answer
    if (( interactive && ! explicit_mode && ! record_exists && ! rotate_token )) && [[ $previous_service == none ]]; then
        if ! launchd_ready; then service=none; fi
        prompt "Service mode (launchd/none) [$service]: " answer
        service=${answer:-$service}
    fi
    case $service in
        launchd|none) ;;
        *) die 'The requested service manager is unsupported on macOS (use launchd or none).' ;;
    esac
    ensure_service_available "$service"
}

stop_previous_service() {
    if [[ $previous_service == launchd ]] && launchd_ready; then
        if /bin/launchctl print "$launchd_domain/$service_unit" >/dev/null 2>&1; then
            previous_active=1
            stopped_previous=1
            /bin/launchctl bootout "$launchd_domain" "$launchd_plist" >/dev/null 2>&1 ||
                /bin/launchctl bootout "$launchd_domain/$service_unit" >/dev/null 2>&1 || true
        fi
    fi
}

new_stage() {
    stage=$(/usr/bin/mktemp "$1/.remote-mcp-stage.XXXXXXXX")
    stage_files+=("$stage")
}

save_file() {
    local dst=$1 backup=''
    if [[ -e $dst || -L $dst ]]; then
        check_file "$dst" 0022
        new_stage "${dst%/*}"
        cp -p -- "$dst" "$stage"
        backup=$stage
    fi
    rollback_paths+=("$dst")
    rollback_files+=("$backup")
}

publish_file() {
    local src=$1 dst=$2
    save_file "$dst"
    [[ ! -d $dst ]] || die "Refusing to overwrite directory: $dst"
    mv -f -- "$src" "$dst"
}

remove_owned_file() {
    save_file "$1"
    rm -f -- "$1"
}

unregister_previous_service() {
    if [[ $previous_service == launchd ]]; then
        if launchd_ready; then
            /bin/launchctl bootout "$launchd_domain" "$launchd_plist" >/dev/null 2>&1 ||
                /bin/launchctl bootout "$launchd_domain/$service_unit" >/dev/null 2>&1 || true
        fi
        if [[ -e $launchd_plist || -L $launchd_plist ]]; then
            remove_owned_file "$launchd_plist"
        fi
    fi
}

start_service() {
    own_directory "$libexec_directory"
    new_stage "$libexec_directory"
    make_run_script > "$stage"
    chmod 0700 "$stage"
    publish_file "$stage" "$run_script"

    case $service in
        launchd)
            own_directory "$log_directory"
            chmod 0700 "$log_directory"
            own_directory "${launchd_plist%/*}"
            new_stage "${launchd_plist%/*}"
            make_launchd_plist > "$stage"
            chmod 0644 "$stage"
            /usr/bin/plutil -lint -s "$stage" || die 'Generated LaunchAgent plist failed plutil validation.'
            publish_file "$stage" "$launchd_plist"
            starting_service=1
            /bin/launchctl bootout "$launchd_domain/$service_unit" >/dev/null 2>&1 || true
            /bin/launchctl bootstrap "$launchd_domain" "$launchd_plist"
            /bin/launchctl kickstart -k "$launchd_domain/$service_unit"
            ;;
        none)
            printf 'Foreground command: %s\n' "${(qq)run_script}"
            ;;
    esac
}

release_installer_lock() {
    if [[ -n ${install_lock_held:-} && -d $install_lock ]]; then
        rm -rf -- "$install_lock" 2>/dev/null || true
        install_lock_held=''
    fi
}

acquire_installer_lock() {
    if mkdir "$install_lock" 2>/dev/null; then
        printf '%s\n' "$$" > "$install_lock/pid"
        install_lock_held=1
        return 0
    fi
    local owner_pid=''
    if [[ -f "$install_lock/pid" && ! -L "$install_lock/pid" ]]; then
        owner_pid=$(cat "$install_lock/pid" 2>/dev/null || true)
    fi
    if [[ $owner_pid =~ '^[0-9]+$' ]] && ! kill -0 "$owner_pid" 2>/dev/null; then
        rm -rf -- "$install_lock" 2>/dev/null || true
        if mkdir "$install_lock" 2>/dev/null; then
            printf '%s\n' "$$" > "$install_lock/pid"
            install_lock_held=1
            return 0
        fi
    fi
    die 'Another Agent installer is already running for this user.'
}

cleanup() {
    local result=$? i j
    setopt localoptions no_errexit
    if (( ! committed )); then
        if (( starting_service )) && [[ $service == launchd ]] && launchd_ready; then
            /bin/launchctl bootout "$launchd_domain" "$launchd_plist" >/dev/null 2>&1 ||
                /bin/launchctl bootout "$launchd_domain/$service_unit" >/dev/null 2>&1 || true
        fi
        for (( i=${#rollback_paths[@]}; i>=1; i-- )); do
            if [[ -n ${rollback_files[i]} ]]; then
                if ! mv -f -- "${rollback_files[i]}" "${rollback_paths[i]}"; then
                    for (( j=1; j<=${#stage_files[@]}; j++ )); do
                        if [[ ${stage_files[j]} == "${rollback_files[i]}" ]]; then
                            stage_files[j]=''
                            break
                        fi
                    done
                    warn "Could not restore ${rollback_paths[i]}. Backup retained at ${rollback_files[i]}."
                fi
            else
                rm -f -- "${rollback_paths[i]}" || warn 'Could not remove a newly written installation file.'
            fi
        done
        if (( stopped_previous || starting_service )) && (( previous_active )) && [[ $previous_service == launchd ]] && launchd_ready; then
            /bin/launchctl bootstrap "$launchd_domain" "$launchd_plist" >/dev/null 2>&1 || true
            /bin/launchctl kickstart -k "$launchd_domain/$service_unit" >/dev/null 2>&1 || warn 'Could not restart the prior launchd service.'
        fi
    fi
    for stage_path in "${stage_files[@]}"; do
        [[ -z $stage_path ]] || rm -f -- "$stage_path" 2>/dev/null || true
    done
    [[ -z ${scratch:-} ]] || rm -rf -- "$scratch" 2>/dev/null || true
    release_installer_lock
    exit "$result"
}

strip_quarantine() {
    if [[ -x /usr/bin/xattr ]]; then
        /usr/bin/xattr -d com.apple.quarantine "$1" 2>/dev/null || true
    fi
}

check_build_info() {
    if ! run_with_timeout 8 /usr/bin/env -i "$candidate" -build-info | /usr/bin/head -c 513 > "$scratch/build-info.json" ||
        (( $(byte_count "$scratch/build-info.json") > 512 )); then
        die 'Candidate did not return valid Agent build information.'
    fi
    json_validate_build_info "$scratch/build-info.json" "$version" "$variant" "$agent_arch" "$explicit_variant" ||
        die 'Agent build information does not match the requested version, platform, variant, or tunnel protocol.'
}

config_check() {
    local result=0 msg
    REMOTE_MCP_AGENT_TOKEN=$token run_with_timeout 15 "$binary_path" config check -config "$config_path" --json > "$scratch/check.json" || result=$?
    msg=$(json_check_config_output "$scratch/check.json" "$device" "$config_path" warnings 2>/dev/null || true)
    [[ -z $msg ]] || printf '%s\n' "$msg" >&2
    if (( result != 0 )) || ! json_check_config_output "$scratch/check.json" "$device" "$config_path" ok >/dev/null 2>&1; then
        msg=$(json_check_config_output "$scratch/check.json" "$device" "$config_path" errors 2>/dev/null || true)
        [[ -z $msg ]] || printf '%s\n' "$msg" >&2
        die 'Agent startup config check failed.'
    fi
    printf 'Config check passed for %s.\n' "$device"
    if [[ $config_path == "$previous_config" && $device == "$previous_device" && $managed_hash != "$previous_hash" ]] &&
        json_check_config_output "$scratch/check.json" "$device" "$config_path" managed >/dev/null 2>&1; then
        warn 'The Hub manages this Agent. Local changes to workspace, files, search or terminal are reported as startup_config drift. Publish the desired configuration in Console or use agent config reset.'
    fi
}

boot_receipt() {
    run_with_timeout 2 "$1" status -config "$2" --json 2>/dev/null
}

wait_connected() {
    (( wait_seconds )) || return 0
    if [[ $service == none ]] && (( ! require_connected )); then
        printf '%s\n' 'Local installation is ready. Start the Agent in the foreground or through its existing supervisor to verify the connection.'
        return 0
    fi
    local previous_boot=$1 receipt parsed state conn_ok last_error='' deadline=$((SECONDS + wait_seconds))
    while (( SECONDS < deadline )); do
        receipt=$(boot_receipt "$binary_path" "$config_path") || receipt=''
        if [[ -n $receipt ]] && parsed=$(json_receipt_state "$receipt" "$previous_boot" "$token_hash" "$device" "$hub_url"); then
            IFS=$'\t' read -r state conn_ok last_error <<< "$parsed"
            case $state in
                connected)
                    if [[ $conn_ok == 1 ]]; then
                        printf '%s\n' 'The new Agent connected to the Hub.'
                        return 0
                    fi
                    ;;
                auth_rejected) die 'Hub rejected the new Agent. Check the token and whether the device is enabled or its token was rotated.' ;;
                proto_mismatch) die 'Agent and Hub tunnel protocols differ. Install an Agent release compatible with this Hub.' ;;
            esac
        fi
        sleep 0.25
    done
    warn "Agent is installed, but its connection was not confirmed within ${wait_seconds}s.${last_error:+ Last error: $last_error}"
    if (( require_connected )); then return 3; fi
}

resolve_account_home() {
    local user_name dscl_home
    user_name=$(/usr/bin/id -un "$uid" 2>/dev/null) || return 1
    dscl_home=$(/usr/bin/dscl . -read "/Users/$user_name" NFSHomeDirectory 2>/dev/null | /usr/bin/sed -n 's/^NFSHomeDirectory:[[:space:]]*//p' | /usr/bin/head -n 1)
    if [[ -n $dscl_home && -d $dscl_home ]]; then
        canonical_path "$dscl_home"
        return $?
    fi
    printf '%s\n' "$home_directory"
}

compute_state_paths() {
    local config=${1:l} device_id=$2 account_home digest
    state_directory='' primary_lock=''
    [[ -n $device_id ]] || return 0
    account_home=$(resolve_account_home) || die 'Cannot resolve the Agent account home for run-lock cleanup.'
    digest=$(printf '%s\0%s' "$config" "$device_id" | hash_stream)
    state_directory="${1%/*}/.remote-mcp-state-$digest"
    local state_cfg="${state_directory}/config.json"
    digest=$(printf '%s' "${state_cfg:l}" | hash_stream)
    primary_lock="$account_home/.remote-mcp-run/$digest.lock"
}

assert_agent_stopped() {
    local probe_bin=$1 cfg=$2 dev=$3
    [[ -n $dev && -f $cfg && -x $probe_bin ]] || return 0
    local deadline=$((SECONDS + 5)) receipt=''
    while (( SECONDS < deadline )); do
        receipt=$(boot_receipt "$probe_bin" "$cfg") || receipt=''
        if [[ -z $receipt ]] || ! json_receipt_running "$receipt"; then
            return 0
        fi
        sleep 0.25
    done
    die 'The Agent is still running. Stop it through launchd or its current supervisor and retry.'
}

install_agent() {
    prepare_config
    select_service
    replace_identity=0
    if [[ -n $previous_device && $device != "$previous_device" ]]; then replace_identity=1; fi
    if { (( record_exists )) || [[ -n $previous_device || $previous_service != none ]]; } &&
        { (( replace_identity )) || [[ $previous_config != "$config_path" || $previous_binary != "$binary_path" ||
            ( $previous_service != none && $previous_service != "$service" ) ]]; } && (( ! replace )); then
        die 'An Agent is already installed with a different device, path, or service; use --replace to migrate it.'
    fi
    select_token
    own_directory "${binary_path%/*}"
    own_directory "${config_path%/*}"
    new_stage "${binary_path%/*}"
    candidate=$stage
    local publish_binary=1 previous_boot='' previous_output=''
    if [[ -n $local_binary ]]; then
        [[ -f $local_binary && -r $local_binary ]] || die 'Offline binary must be a readable regular file.'
        (( $(byte_count "$local_binary") <= max_asset_bytes )) || die 'Offline Agent exceeds the asset size limit.'
        cp -- "$local_binary" "$candidate"
    elif [[ -n $release_base ]]; then
        fetch_release
    elif [[ -x $binary_path ]]; then
        check_file "$binary_path" 0022
        candidate=$binary_path
        publish_binary=0
    else
        die 'Use the Console installer, or supply a trusted --binary or signed --release-base-url.'
    fi
    if (( publish_binary )); then
        strip_quarantine "$candidate"
        chmod 0700 "$candidate"
    fi
    check_build_info

    if [[ -f $previous_config ]]; then
        previous_output=$(boot_receipt "$candidate" "$previous_config") || previous_output=''
    fi
    if [[ $previous_service != none ]]; then
        stop_previous_service
    elif [[ -n $previous_output ]] && json_receipt_running "$previous_output"; then
        die 'Stop the running Agent through its current supervisor before modifying the installation.'
    fi
    assert_agent_stopped "$candidate" "$previous_config" "$previous_device"
    if [[ $config_path != "$previous_config" || $device != "$previous_device" ]]; then
        assert_agent_stopped "$candidate" "$config_path" "$device"
    fi
    if [[ ! -f $config_path ]] || ! /usr/bin/cmp -s -- "$config_input" "$config_path"; then
        new_stage "${config_path%/*}"
        cp -- "$config_input" "$stage"
        chmod 0600 "$stage"
        publish_file "$stage" "$config_path"
    fi
    if (( publish_binary )); then publish_file "$candidate" "$binary_path"; fi
    config_check
    if previous_output=$(boot_receipt "$binary_path" "$config_path"); then
        previous_boot=$(json_get_field_str "$previous_output" '.status.boot_id')
    fi
    new_stage "$config_directory"
    write_token_file "$stage"
    chmod 0600 "$stage"
    if [[ ! -f $token_file ]] || ! /usr/bin/cmp -s -- "$stage" "$token_file"; then
        publish_file "$stage" "$token_file"
    fi
    new_stage "$config_directory"
    json_write_install_record "$device" "$config_path" "$binary_path" "$managed_hash" "$service" "$stage"
    chmod 0600 "$stage"
    publish_file "$stage" "$install_record"
    if [[ $previous_service != "$service" ]]; then unregister_previous_service; fi
    start_service
    committed=1
    unset token
    if [[ $service != none ]]; then printf 'Started Agent using %s.\n' "$service"; fi
    wait_connected "$previous_boot"
}

uninstall_agent() {
    stop_previous_service
    assert_agent_stopped "$previous_binary" "$previous_config" "$previous_device"
    compute_state_paths "$previous_config" "$previous_device"
    unregister_previous_service
    if [[ -e $run_script || -L $run_script ]]; then
        check_parent_chain "${run_script%/*}"
        remove_owned_file "$run_script"
    fi
    if [[ -e $previous_binary ]]; then remove_owned_file "$previous_binary"; fi
    if (( purge )); then
        local item_path
        for item_path in "$previous_config" "$token_file" "$install_record"; do
            if [[ -e $item_path || -L $item_path ]]; then
                check_parent_chain "${item_path%/*}"
                remove_owned_file "$item_path"
            fi
        done
        if [[ -n $state_directory && ( -e $state_directory || -L $state_directory ) ]]; then
            check_parent_chain "$state_directory"
            [[ $(/usr/bin/stat -f '%u' -- "$state_directory") == "$uid" ]] ||
                die 'Agent state directory belongs to a different account.'
        fi
        committed=1
        if [[ -n $state_directory ]]; then
            rm -rf -- "$state_directory"
            [[ -z $primary_lock ]] || rm -f -- "$primary_lock"
        fi
        if [[ -d $log_directory && ! -L $log_directory && $(/usr/bin/stat -f '%u' -- "$log_directory") == "$uid" ]]; then
            rm -rf -- "$log_directory"
        fi
        printf '%s\n' 'Removed the local Agent installation, credentials, startup config and managed state.'
    else
        committed=1
        printf '%s\n' 'Removed the local Agent service and binary. Kept the credentials, startup config and managed state.'
    fi
}

reserved_path() {
    local candidate_lc=${1:l}
    [[ $candidate_lc == "${token_file:l}" || $candidate_lc == "${install_record:l}" ||
        $candidate_lc == "${install_lock:l}" || $candidate_lc == "${binary_path:l}" ||
        $candidate_lc == "${run_script:l}" || $candidate_lc == "${launchd_plist:l}" ]]
}

command=install config_option='' bin_dir_option='' service='' token_option='' token_input='' source_token='' local_binary=''
release_base='' version='' variant=standard explicit_variant=0 interactive=auto explicit_mode=0 wait_input=15s
create_workspace=0 rotate_token=0 replace=0 require_connected=0 purge=0
typeset -a verify_keys=() stage_files=() rollback_paths=() rollback_files=()

if [[ ${1-} == uninstall ]]; then command=uninstall; shift; fi
while (( $# )); do
    arg=$1
    shift
    if [[ $arg == --help || $arg == -h ]]; then usage; exit 0; fi
    if [[ $command == uninstall ]]; then
        [[ $arg == --purge ]] || die 'Use uninstall [--purge] for the existing installation.'
        purge=1
        continue
    fi
    case $arg in
        --config|--bin-dir|--binary|--release-base-url|--version|--variant|--verify-key|--token-file|--service|--wait-timeout)
            if (( $# == 0 )) || [[ -z $1 || $1 == --* ]]; then die "Missing value for $arg."; fi
            value=$1
            shift
            ;;
        --service=*) value=${arg#*=}; arg=--service ;;
    esac
    case $arg in
        --config) config_option=$value ;;
        --bin-dir) bin_dir_option=$value ;;
        --binary) local_binary=$value ;;
        --release-base-url) release_base=${value%/} ;;
        --version) version=$value ;;
        --variant) variant=$value; explicit_variant=1 ;;
        --verify-key) verify_keys+=("$value") ;;
        --token-file) [[ -z $token_input ]] || die 'Use one explicit token source.'; token_option=$value; token_input='file' ;;
        --token-stdin) [[ -z $token_input ]] || die 'Use one explicit token source.'; token_input='stdin' ;;
        --set-token) rotate_token=1 ;;
        --create-workspace) create_workspace=1 ;;
        --service) service=$value; explicit_mode=1 ;;
        --interactive) interactive=1 ;;
        --non-interactive) interactive=0 ;;
        --replace) replace=1 ;;
        --wait-timeout) wait_input=$value ;;
        --require-connected) require_connected=1 ;;
        *) die "Unknown option $arg. See --help." ;;
    esac
done

[[ $(/usr/bin/uname -s) == Darwin ]] || die 'This installer targets macOS (Darwin).'
uid=$(/usr/bin/id -u)
(( uid != 0 )) || die 'Run this installer as the non-root account that will run the Agent (do not use sudo).'
select_json_engine
agent_os=darwin
launchd_domain="gui/$uid"
case $(/usr/bin/uname -m) in
    x86_64|amd64) agent_arch=amd64 ;;
    arm64|aarch64) agent_arch=arm64 ;;
    *) die 'This macOS architecture is unsupported.' ;;
esac
if [[ -z $service && $explicit_mode == 0 ]]; then
    service=launchd
fi
[[ $variant =~ '^[a-z0-9][a-z0-9-]{0,31}$' ]] || die 'Invalid release variant.'
if [[ $command == install && -z $local_binary ]] && { (( ! rotate_token )) || [[ -n $release_base ]]; }; then
    if [[ -z $release_base && -n $default_release_base64 ]]; then
        release_base=$(printf '%s' "$default_release_base64" | decode_b64) || die 'Invalid embedded release URL.'
        release_base=${release_base%/}
    fi
    if [[ -n $release_base && ${#verify_keys[@]} == 0 && -n $default_verify_keys ]]; then
        verify_keys=("${(@s:,:)default_verify_keys}")
    fi
fi
if [[ -n $local_binary && -n $release_base ]] || [[ -z $release_base && ( -n $version || ${#verify_keys[@]} != 0 ) ]]; then
    die 'Use --binary for an offline install, or provide a signed online release source.'
fi
if [[ -n $token_option ]]; then
    [[ ! -L $token_option ]] || die 'Token source must be a regular private file.'
    source_token=$(canonical_path "$token_option") || die 'Invalid token file path.'
fi
[[ $wait_input =~ '^([0-9]{1,6})([sm]?)$' ]] || die 'Invalid --wait-timeout. Use seconds, a seconds suffix, or a minutes suffix.'
wait_seconds=$((10#${match[1]}))
if [[ ${match[2]-} == m ]]; then wait_seconds=$((wait_seconds * 60)); fi

home_directory=$(canonical_path "${HOME:?}") || die 'Invalid home directory.'
config_directory=$(canonical_path "$home_directory/.config/ha1bara-remote-mcp") || die 'Invalid Agent config directory.'
standard_config=$(canonical_path "$config_directory/agent.json") || die 'Invalid Agent config path.'
standard_bin_dir=$(canonical_path "$home_directory/.local/bin") || die 'Invalid Agent binary directory.'
standard_binary=$standard_bin_dir/agent
libexec_directory=$(canonical_path "$home_directory/.local/libexec/ha1bara-remote-mcp") || die 'Invalid Agent libexec directory.'
run_script=$libexec_directory/run-agent.sh
launchd_dir=$(canonical_path "$home_directory/Library/LaunchAgents") || die 'Invalid LaunchAgents directory.'
launchd_plist="$launchd_dir/$service_unit.plist"
log_directory=$(canonical_path "$home_directory/Library/Logs/ha1bara-remote-mcp") || die 'Invalid Agent log directory.'
launchd_stdout_log="$log_directory/launchd-stdout.log"
launchd_stderr_log="$log_directory/launchd-stderr.log"
token_file=$config_directory/agent.env
install_record=$config_directory/install.json
install_lock=$config_directory/install.lock.d
config_path=$(canonical_path "${config_option:-$standard_config}") || die 'Invalid Agent config path.'
binary_directory=$(canonical_path "${bin_dir_option:-$standard_bin_dir}") || die 'Invalid Agent binary directory.'
binary_path=$binary_directory/agent
script_dir=$(cd -- "${0:A:h}" && pwd -P)

own_directory "$config_directory"
chmod 0700 "$config_directory"
install_lock_held=''
acquire_installer_lock

scratch=$(/usr/bin/mktemp -d "$config_directory/.install.XXXXXXXX")
previous_active=0 stopped_previous=0 starting_service=0 committed=0
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
read_installation
if [[ $command == uninstall ]]; then
    uninstall_agent
else
    if (( record_exists )); then
        if [[ -z $config_option ]]; then config_path=$previous_config; fi
        if [[ -z $bin_dir_option ]]; then binary_path=$previous_binary; fi
        if (( ! explicit_mode )); then service=$recorded_service; fi
    fi
    reserved_path "$config_path" && die 'The startup config cannot use a reserved installation path.'
    if [[ $token_input == file ]] && { reserved_path "$source_token" || [[ ${source_token:l} == "${config_path:l}" ]]; }; then
        die 'The token source must be separate from the files managed by the installer.'
    fi
    check_parent_chain "${config_path%/*}"
    if [[ $interactive == auto ]]; then
        interactive=0
        if { exec {tty_fd}<> /dev/tty; } 2>/dev/null; then interactive=1; fi
    elif (( interactive )); then
        { exec {tty_fd}<> /dev/tty; } 2>/dev/null || die 'Interactive mode requires a terminal.'
    fi
    install_agent
fi
