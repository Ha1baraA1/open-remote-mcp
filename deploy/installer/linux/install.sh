#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

# Keep credentials in this shell until a command actually needs them.
export -n environment_token token
environment_token=${REMOTE_MCP_AGENT_TOKEN-}
for env_name in "${!REMOTE_MCP_@}" "${!AGENT_RELEASE_SIGNING_@}"; do
    unset "$env_name"
done

readonly unit_name=ha1bara-remote-mcp-agent
readonly max_asset_bytes=$((128 * 1024 * 1024))
readonly max_manifest_bytes=$((64 * 1024))
readonly max_index_bytes=$((1024 * 1024))
readonly release_schema=1 # RMCP_INSTALL_RELEASE_SCHEMA
readonly tunnel_proto=1 # RMCP_INSTALL_PROTO
readonly default_release_base64='' # RMCP_INSTALL_SOURCE
readonly default_verify_keys='' # RMCP_INSTALL_KEYS
readonly default_service_unit_base64='' # RMCP_INSTALL_SERVICE_UNIT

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
  --service MODE               systemd, none, or termux-services
  --replace                    Replace the current installation's device, paths, or service
  --wait-timeout DURATION      Wait for the new Agent (seconds with optional s, or m; default 15s)
  --require-connected          Exit 3 when connection cannot be confirmed within the timeout
EOF
}

hash_stream() {
    local output
    output=$(sha256sum) || return
    printf '%s\n' "${output%% *}"
}

byte_count() { stat -Lc %s -- "$1"; }

confirm_bytes() {
    [[ $(byte_count "$1") == "$2" && $(hash_stream < "$1") == "$3" ]]
}

release_origin() {
    local LC_ALL=C url=$1 host port path
    local pattern='^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:([0-9]{1,5}))?(/[^[:space:][:cntrl:]?#%\\]*)?$'
    [[ ${#url} -le 2048 && $url =~ $pattern ]] || return 1
    host=${BASH_REMATCH[1],,}
    port=${BASH_REMATCH[3]}
    path=${BASH_REMATCH[4]}
    if [[ -n $port ]]; then
        port=$((10#$port))
        (( port >= 1 && port <= 65535 )) || return 1
        [[ $port != 443 ]] || port=
    fi
    [[ $path != *//* && $path/ != */../* && $path/ != */./* ]] || return 1
    printf 'https://%s%s\n' "$host" "${port:+:$port}"
}

check_release_origin() {
    local selected candidate origin allowed=0
    selected=$(release_origin "$release_base/") || die 'Release base must be a canonical HTTPS URL.'
    jq -e '(.allowed_release_origins // []) | type == "array" and all(.[]; type == "string")' "$config_input" >/dev/null ||
        die 'allowed_release_origins must be an array of HTTPS origins.'
    while IFS= read -r candidate; do
        [[ $candidate =~ ^https://[^/]+/?$ ]] || die 'Invalid allowed_release_origins entry.'
        origin=$(release_origin "$candidate") || die 'Invalid allowed_release_origins entry.'
        [[ $origin != "$selected" ]] || allowed=1
    done < <(jq -r '.allowed_release_origins[]?' "$config_input")
    if [[ $(jq '(.allowed_release_origins // []) | length' "$config_input") != 0 && $allowed == 0 ]]; then
        die 'Release source is outside allowed_release_origins.'
    fi
}

download() {
    local url=$1 limit=$2 raw=$3 encoding=$4 headers=$scratch/http.headers status result=0
    local -a curl_flags=(--disable --silent --show-error --fail --globoff --proto '=https'
        --connect-timeout 10 --max-time 300 --speed-limit 1 --speed-time 30
        --max-filesize "$limit" --dump-header "$headers")
    curl "${curl_flags[@]}" -H "Accept-Encoding: $encoding" -- "$url" | head -c "$((limit + 1))" > "$raw" || result=$?
    status=$(awk '/^HTTP\// {status=$2} END {print status}' "$headers") || die 'Cannot read release response headers.'
    (( result == 0 )) || die "Release download failed or exceeded its transfer limit (HTTP ${status:-unknown})."
    (( $(byte_count "$raw") <= limit )) || die 'Release download exceeded its transfer limit.'
    [[ $status == 200 ]] || die "Release source returned HTTP ${status:-unknown}; redirects are disabled."
    response_encoding=$(awk '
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
    printf '%s' "${value//-/+}" | tr '_' '/' | base64 -d > "$file" || return 1
    [[ $(byte_count "$file") == "$expected" && $(base64 < "$file" | tr -- '+/' '-_' | tr -d '=\n') == "$1" ]]
}

verify_openssl() {
    if ! command -v openssl >/dev/null || [[ $(openssl version) != 'OpenSSL 3.'* ]]; then
        die 'Ed25519 verification requires a trusted installed Agent or OpenSSL 3.x.'
    fi
    printf 'ha1bara-remote-mcp-asset-v%s\nversion=%s\ntunnel_proto=%s\nos=%s\narch=%s\nvariant=%s\nsize=%s\nsha256=%s\n' \
        "$release_schema" "$version" "$tunnel_proto" "$agent_os" "$agent_arch" "$variant" "$asset_size" "$asset_sha" > "$scratch/claim"
    local key kid signature matched=0 seen=' '
    for key in "${verify_keys[@]}"; do
        [[ $key =~ ^ed25519:[a-zA-Z0-9_-]{43}$ ]] || die 'Invalid Ed25519 public key.'
        decode_base64url "${key#ed25519:}" "$scratch/pub.raw" 32 || die 'Invalid Ed25519 public key.'
        kid=$(openssl dgst -sha256 -binary "$scratch/pub.raw" | head -c 6 | base64 | tr -- '+/' '-_')
        [[ $seen != *" $kid "* ]] || die 'Duplicate Ed25519 public key.'
        seen+="$kid "
        signature=$(jq -r --arg kid "$kid" '.signatures[]? | select(.kid == $kid) | .sig' "$scratch/asset.json")
        [[ -n $signature ]] || continue
        decode_base64url "$signature" "$scratch/sig" 64 || die 'Invalid Ed25519 signature.'
        { printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; cat "$scratch/pub.raw"; } > "$scratch/pub.der"
        if openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$scratch/pub.der" \
            -in "$scratch/claim" -sigfile "$scratch/sig" >/dev/null 2>&1; then
            matched=1
        fi
    done
    (( matched )) || die 'Release asset signature does not match a trusted Ed25519 key.'
}

verify_release() {
    local key result=0
    local -a verify_args=()
    if (( ${#verify_keys[@]} == 0 )); then
        jq -e '(.release_verify_keys // []) | type == "array" and all(.[]; type == "string" and test("^ed25519:[A-Za-z0-9_-]{43}$"))' \
            "$config_input" >/dev/null || die 'Invalid release_verify_keys.'
        mapfile -t verify_keys < <(jq -r '.release_verify_keys[]?' "$config_input")
    fi
    (( ${#verify_keys[@]} <= 4 )) || die 'At most four Ed25519 verification keys are supported.'
    if [[ -x $previous_binary ]] && timeout 8s "$previous_binary" release verify -h >/dev/null 2>&1; then
        for key in "${verify_keys[@]}"; do verify_args+=(-verify-key "$key"); done
        timeout 8s "$previous_binary" release verify -kind asset -version "$version" -manifest "$scratch/release.json" \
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
    if ! command -v curl >/dev/null || ! command -v gzip >/dev/null; then
        die 'Online installation requires curl and gzip.'
    fi
    local number='(0|[1-9][0-9]*)' pre_id version_pattern bash_pattern
    pre_id="($number|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    version_pattern="^v$number\.$number\.$number(-$pre_id(\.$pre_id)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?"
    bash_pattern=$version_pattern'$'
    [[ -z $version || ( ${#version} -le 64 && $version =~ $bash_pattern ) ]] ||
        die 'Expected a v-prefixed SemVer --version.'
    check_release_origin
    local target=$agent_os/$agent_arch/$variant name=agent wire_limit manifest_sha
    [[ $variant == standard ]] || name+="-$variant"
    local asset_path=$agent_os/$agent_arch/$name
    download_metadata "$release_base/index.json" "$max_index_bytes" "$scratch/index.json"
    jq -es --arg version "$version" --arg pattern "${version_pattern}\z" --arg target "$target" \
        --argjson schema "$release_schema" --argjson proto "$tunnel_proto" --argjson limit "$max_manifest_bytes" '
        def size($max): type == "number" and floor == . and . > 0 and . <= $max;
        def timestamp: type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T");
        def stable: .prerelease == false and (.version | split("+")[0] | contains("-") | not);
        def version_order:
            .version | split("+")[0][1:] | split(".") | map([length, .]);
        select(length == 1) | .[0] | select(.schema == $schema and (.releases | type == "array") and (.generated_at | timestamp)) |
        .releases |
        select(all(.[]; (.version | type == "string" and length <= 64 and test($pattern)) and
            (.prerelease | type == "boolean") and
            keys == ["manifest_path", "manifest_sha256", "manifest_size", "prerelease", "published_at", "targets", "tunnel_proto", "version"]) and
            (map(.version) | length == (unique | length))) |
        map(select(.tunnel_proto == $proto and (.targets | type == "array" and index($target) != null)) |
            select(if $version == "" then stable else .version == $version end)) |
        if $version == "" then group_by(version_order) | last | min_by(.version) else .[0] end |
        select(.manifest_path == (.version + "/release.json") and
            (.manifest_sha256 | type == "string" and test("^[0-9a-f]{64}$")) and (.manifest_size | size($limit)) and
            (.published_at | timestamp))
    ' "$scratch/index.json" > "$scratch/entry.json" || die "Target is missing or incompatible in the v$release_schema release index."
    version=$(jq -r .version "$scratch/entry.json")
    manifest_sha=$(jq -r .manifest_sha256 "$scratch/entry.json")
    download_metadata "$release_base/$version/release.json" "$max_manifest_bytes" "$scratch/release.json"
    confirm_bytes "$scratch/release.json" "$(jq -r .manifest_size "$scratch/entry.json")" "$manifest_sha" ||
        die 'Release manifest size or SHA-256 does not match the index.'
    jq -es --arg version "$version" --arg path "$asset_path" --arg os "$agent_os" --arg arch "$agent_arch" \
        --arg variant "$variant" --argjson schema "$release_schema" --argjson proto "$tunnel_proto" --argjson limit "$max_asset_bytes" '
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
    ' "$scratch/release.json" > "$scratch/asset.json" || die 'Release does not contain one valid asset for this target.'
    asset_size=$(jq -r .size "$scratch/asset.json")
    asset_sha=$(jq -r .sha256 "$scratch/asset.json")
    verify_release
    wire_limit=$((asset_size + asset_size / 10 + 64 * 1024))
    if (( wire_limit > max_asset_bytes )); then wire_limit=$max_asset_bytes; fi
    download "$release_base/$version/$asset_path" "$wire_limit" "$scratch/download" gzip
    case $response_encoding in
        ''|identity) cat "$scratch/download" > "$candidate" ;;
        gzip) gzip -dc -- "$scratch/download" | head -c "$((asset_size + 1))" > "$candidate" ||
            die 'Release gzip stream is corrupt or exceeds the declared size.' ;;
        *) die 'Unexpected asset Content-Encoding.' ;;
    esac
    confirm_bytes "$candidate" "$asset_size" "$asset_sha" || die 'Release asset size or SHA-256 does not match the manifest.'
}

canonical_path() {
    local LC_ALL=C path
    [[ $1 != *[[:cntrl:]]* ]] || return 1
    path=$(realpath -m -- "$1") || return 1
    [[ $path == /* && $path != / && $path != *[[:cntrl:]]* ]] || return 1
    printf '%s\n' "$path"
}

check_parent_chain() {
    local path=$1 owner mode
    while [[ -n $path && $path != / ]]; do
        if [[ -e $path || -L $path ]]; then
            [[ -d $path && ! -L $path ]] || die "Installation path is not a regular directory: $path"
            read -r owner mode < <(stat -Lc '%u %a' -- "$path") || die "Cannot inspect installation directory: $path"
            if [[ $agent_os == android && $path =~ ^/data(/data|/local|/user(_de)?(/[0-9]+)?)?$ ]] &&
                (( (owner == 0 || owner == 1000) && (8#$mode & 0002) == 0 )); then
                # Android's system service owns its application storage parents.
                :
            elif ! (( (owner == uid || owner == 0) && ((8#$mode & 0022) == 0 || (owner == 0 && (8#$mode & 01000) != 0)) )); then
                die "Installation directory has an untrusted owner or permissions: $path"
            fi
        fi
        path=${path%/*}
    done
}

own_directory() {
    check_parent_chain "$1"
    mkdir -p -- "$1"
    [[ $(stat -Lc %u -- "$1") == "$uid" && -w $1 ]] || die 'The installation directory must be writable by and owned by this account.'
}

check_file() {
    local path=$1 forbidden_mode=$2 owner mode links
    [[ -f $path && ! -L $path ]] || die 'Expected a regular file and found a different file type.'
    read -r owner mode links < <(stat -Lc '%u %a %h' -- "$path") || die 'Cannot inspect file ownership and permissions.'
    (( owner == uid && links == 1 && (8#$mode & forbidden_mode) == 0 )) ||
        die 'Expected a singly linked file owned by this account with restricted permissions.'
}

token_is_valid() {
    local LC_ALL=C
    [[ ${#token} -ge 32 && ${#token} -le 4096 && $token != *[![:graph:]]* ]]
}

read_token_stream() {
    if IFS= read -r -d '' token < <(head -c 4099); then
        die 'Device token contains a NUL byte.'
    fi
    if [[ $token == *$'\n' ]]; then
        token=${token%$'\n'}
        token=${token%$'\r'}
    fi
    token_is_valid || die 'Expected one printable ASCII device token between 32 and 4096 bytes.'
}

read_source_token() {
    local token_fd identity
    check_file "$source_token" 0077
    identity=$(stat -Lc '%d:%i' -- "$source_token")
    exec {token_fd}< "$source_token"
    [[ $(stat -Lc '%d:%i' -- "/proc/self/fd/$token_fd") == "$identity" ]] || die 'Token source changed while opening it.'
    read_token_stream <& "$token_fd"
    exec {token_fd}<&-
}

read_saved_token() {
    local entry encoded char
    (( $(byte_count "$token_file") <= 8224 )) || return 1
    if IFS= read -r -d '' entry < "$token_file"; then return 1; fi
    entry=${entry%$'\n'}
    [[ $entry == REMOTE_MCP_AGENT_TOKEN=* && $entry != *$'\n'* ]] || return 1
    encoded=${entry#REMOTE_MCP_AGENT_TOKEN=}
    if [[ $encoded == \"*\" ]]; then
        encoded=${encoded:1:${#encoded}-2}
        token=
        while [[ -n $encoded ]]; do
            char=${encoded:0:1}; encoded=${encoded:1}
            if [[ $char == \\ ]]; then
                char=${encoded:0:1}; encoded=${encoded:1}
                [[ $char == [\\\"\$\`] ]] || return 1
            fi
            token+=$char
        done
    elif [[ $encoded == \'*\' ]]; then
        token=${encoded:1:${#encoded}-2}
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
    local saved=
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
        IFS= read -rs -u "$tty_fd" -p 'Device token: ' token || die 'Could not read a token from the terminal.'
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
    IFS= read -r -u "$tty_fd" -p "$1" "$2" || die 'Could not read from the terminal.'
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
        jq -es 'length == 1 and (.[0] | type == "object")' "$input_path" >/dev/null || die 'Agent startup config must contain one JSON object.'
        cp -- "$input_path" "$config_input"
    elif (( interactive )); then
        printf '%s\n' '{"token_env":"REMOTE_MCP_AGENT_TOKEN"}' > "$config_input"
    else
        die 'Startup config is missing. Provide --config or run in interactive mode.'
    fi
    local workspace supplied_roots roots choice
    workspace=$(jq -r '.workspace // empty' "$config_input")
    device=$(jq -r '.device_id // empty' "$config_input")
    hub_url=$(jq -r '.hub_ws_url // empty' "$config_input")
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
        supplied_roots=$(jq -c '.files.allowed_roots // null' "$config_input")
        if [[ $supplied_roots == null || $supplied_roots == *CHANGE_ME* ]] ||
            { (( companion_config )) && [[ $supplied_roots == '[]' ]]; }; then
            prompt 'Additional allowed roots as a JSON string array (Enter for []): ' roots
            roots=${roots:-'[]'}
            jq -e 'type == "array" and all(.[]; type == "string")' <<< "$roots" >/dev/null || die 'Allowed roots must be a JSON string array.'
        else
            roots=$supplied_roots
        fi
        if [[ $workspace != "$original_workspace" || $device != "$original_device" || $hub_url != "$original_url" || $roots != "$supplied_roots" ]]; then
            jq --arg workspace "$workspace" --arg device "$device" --arg url "$hub_url" --argjson roots "$roots" '
                .device_id=$device | .hub_ws_url=$url | .workspace=$workspace | .files.allowed_roots=$roots
            ' "$config_input" > "$scratch/generated.json" || die 'Could not prepare startup config.'
            mv -fT -- "$scratch/generated.json" "$config_input"
        fi
    fi
    jq -e '.token_env == "REMOTE_MCP_AGENT_TOKEN" and ([.. | strings | contains("CHANGE_ME")] | all(. == false))' \
        "$config_input" >/dev/null || die 'Replace all CHANGE_ME placeholders and set token_env to REMOTE_MCP_AGENT_TOKEN.'
    [[ $device =~ ^[a-z][a-z0-9-]{0,31}$ && -n $hub_url && $workspace == /* ]] ||
        die 'Provide a device ID, Hub WebSocket URL, and absolute workspace directory.'
    if [[ ! -d $workspace ]]; then
        if (( interactive && ! create_workspace )); then
            prompt 'Workspace does not exist. Create it? [y/N] ' choice
            if [[ $choice == [yY] || $choice == [yY][eE][sS] ]]; then create_workspace=1; fi
        fi
        (( create_workspace )) || die 'Workspace does not exist; use --create-workspace to create it.'
        mkdir -p -- "$workspace"
    fi
    managed_hash=$(jq -cS '{workspace, files, search, terminal}' "$config_input" | hash_stream)
}

systemd() { systemctl --user "$@"; }

systemd_ready() {
    command -v systemctl >/dev/null && systemd show-environment >/dev/null 2>&1
}

systemd_arg() {
    local value=$1
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//%/%%}
    value=${value//\$/\$\$}
    printf '"%s"' "$value"
}

systemd_exec_line() {
    local executable=$1 config=$2
    if [[ $executable == "$standard_binary" && $config == "$standard_config" ]]; then
        printf '%s\n' 'ExecStart=%h/.local/bin/agent -config %h/.config/ha1bara-remote-mcp/agent.json'
    else
        printf 'ExecStart=%s -config %s\n' "$(systemd_arg "$executable")" "$(systemd_arg "$config")"
    fi
}

make_unit() {
    local line template=$script_dir/$unit_name.service
    if [[ -n $default_service_unit_base64 ]]; then
        template=$scratch/systemd.service
        printf '%s' "$default_service_unit_base64" | base64 -d > "$template" || die 'Invalid embedded systemd unit.'
    fi
    while IFS= read -r line; do
        case $line in
            ExecStart=*) systemd_exec_line "$binary_path" "$config_path" ;;
            *) printf '%s\n' "$line" ;;
        esac
    done < "$template"
}

make_run_script() {
    local bash_path
    bash_path=$(command -v bash)
    [[ $bash_path == /* && $bash_path != *[[:space:]]* ]] || die 'Cannot determine a usable Termux Bash path.'
    printf '#!%s\n' "$bash_path"
    cat <<'EOF'
set +x
set -euo pipefail
umask 077
for env_name in "${!REMOTE_MCP_@}" "${!AGENT_RELEASE_SIGNING_@}"; do
    unset "$env_name"
done
EOF
    printf 'set -a\n. %q\nset +a\n' "$token_file"
    runit_exec_line "$binary_path" "$config_path"
}

runit_exec_line() { printf 'exec %q -config %q\n' "$1" "$2"; }

read_installation() {
    previous_device='' previous_hash='' recorded_service='' previous_config=$standard_config previous_binary=$standard_binary
    record_exists=0
    if [[ -e $install_record || -L $install_record ]]; then
        check_file "$install_record" 0077
        jq -e '.schema == 1 and (.device_id | type == "string" and test("^[a-z][a-z0-9-]{0,31}$")) and
            (.config_path | type == "string" and startswith("/")) and
            (.binary_path | type == "string" and startswith("/")) and
            (.managed_hash | type == "string" and test("^[0-9a-f]{64}$")) and
            (.service == "none" or .service == "systemd" or .service == "termux-services")' "$install_record" >/dev/null ||
            die 'Saved installation record is invalid.'
        previous_device=$(jq -r .device_id "$install_record")
        previous_hash=$(jq -r .managed_hash "$install_record")
        previous_config=$(jq -r .config_path "$install_record")
        previous_binary=$(jq -r .binary_path "$install_record")
        recorded_service=$(jq -r .service "$install_record")
        [[ $(canonical_path "$previous_config") == "$previous_config" && $(canonical_path "$previous_binary") == "$previous_binary" &&
            ${previous_binary##*/} == agent ]] || die 'Saved installation paths are invalid.'
        record_exists=1
    fi
    previous_service=none
    if [[ $agent_os == linux ]]; then
        local fragment
        if systemd_ready; then
            fragment=$(systemd show -p FragmentPath --value "$unit_name.service" 2>/dev/null) || fragment=''
            [[ -z $fragment || $(canonical_path "$fragment") == "$systemd_unit" ]] ||
                die 'The Agent service is registered from a different systemd unit path.'
        fi
        if [[ -e $systemd_unit || -L $systemd_unit ]]; then
            check_parent_chain "${systemd_unit%/*}"
            check_file "$systemd_unit" 0022
            previous_service=systemd
            local prior_exec
            prior_exec=$(sed -n '/^ExecStart=/p' "$systemd_unit")
            if [[ $prior_exec != "$(systemd_exec_line "$previous_binary" "$previous_config")" ]] && (( ! replace )); then
                die 'Existing systemd service uses a different command or config path; use --replace.'
            fi
        fi
    elif [[ -n $runit_directory && ( -e $runit_directory/run || -L $runit_directory/run ) ]]; then
        check_parent_chain "$runit_directory"
        check_file "$runit_directory/run" 0022
        previous_service=termux-services
        if [[ $(sed -n '/^exec /p' "$runit_directory/run") != "$(runit_exec_line "$previous_binary" "$previous_config")" ]] && (( ! replace )); then
            die 'Existing Termux service uses a different command or config path; use --replace.'
        fi
    fi
    if [[ -e $previous_binary || -L $previous_binary ]]; then
        check_parent_chain "${previous_binary%/*}"
        check_file "$previous_binary" 0022
    fi
    if [[ -z $previous_device && -f $previous_config && ( $previous_service != none || -x $previous_binary || $command == uninstall ) ]]; then
        check_file "$previous_config" 0022
        previous_device=$(jq -r '.device_id // empty' "$previous_config") || die 'Existing startup config is invalid.'
        if [[ ! $previous_device =~ ^[a-z][a-z0-9-]{0,31}$ ]]; then previous_device=''; fi
    fi
}

ensure_service_available() {
    if [[ $1 == systemd ]]; then
        systemd_ready || die 'The systemd user manager is unavailable. Use --service=none for an unmanaged install.'
    elif [[ $1 == termux-services ]]; then
        if [[ -z $runit_directory || ! -d ${runit_directory%/*} ]] || ! command -v sv >/dev/null; then
            die 'Install termux-services and reopen Termux before requesting runit supervision.'
        fi
    fi
}

select_service() {
    local choices answer
    if (( interactive && ! explicit_mode && ! record_exists && ! rotate_token )) && [[ $previous_service == none ]]; then
        if [[ $agent_os == linux ]]; then
            choices=systemd/none
            if ! systemd_ready; then service=none; fi
        else
            choices=none/termux-services
        fi
        prompt "Service mode ($choices) [$service]: " answer
        service=${answer:-$service}
    fi
    case $agent_os/$service in
        linux/systemd|linux/none|android/none|android/termux-services) ;;
        *) die 'The requested service manager is unsupported on this platform.' ;;
    esac
    ensure_service_available "$service"
}

wait_runit() {
    local deadline=$((SECONDS + 10))
    while (( SECONDS < deadline )); do
        if sv status "$runit_directory" >/dev/null 2>&1; then return; fi
        sleep 0.25
    done
    die 'The runit supervisor did not recognize the Agent service.'
}

stop_previous_service() {
    case $previous_service in
        systemd)
            if systemd is-active --quiet "$unit_name.service"; then previous_active=1; fi
            if systemd is-enabled --quiet "$unit_name.service"; then previous_enabled=1; fi
            stopped_previous=1
            systemd stop "$unit_name.service"
            ;;
        termux-services)
            if [[ $(sv status "$runit_directory") == 'run:'* ]]; then previous_active=1; fi
            stopped_previous=1
            sv -w 15 down "$runit_directory"
            ;;
    esac
}

new_stage() {
    stage=$(mktemp -- "$1/.remote-mcp-stage.XXXXXXXX")
    stage_files+=("$stage")
}

save_file() {
    local dst=$1 backup=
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
    sync -- "$src"
    mv -fT -- "$src" "$dst"
}

remove_owned_file() {
    save_file "$1"
    rm -f -- "$1"
}

unregister_previous_service() {
    case $previous_service in
        systemd)
            systemd disable "$unit_name.service"
            remove_owned_file "$systemd_unit"
            systemd daemon-reload
            ;;
        termux-services)
            retired_runit=$(mktemp -d -- "${runit_directory%/*}/.remote-mcp-retired.XXXXXXXX")
            mv -T -- "$runit_directory" "$retired_runit/service"
            sv exit "$retired_runit/service" >/dev/null 2>&1 || :
            ;;
    esac
}

start_service() {
    case $service in
        systemd)
            own_directory "${systemd_unit%/*}"
            new_stage "${systemd_unit%/*}"
            make_unit > "$stage"
            chmod 0644 -- "$stage"
            publish_file "$stage" "$systemd_unit"
            starting_service=1
            systemd daemon-reload
            systemd enable --now "$unit_name.service"
            if command -v loginctl >/dev/null && [[ $(loginctl show-user "$uid" -p Linger --value 2>/dev/null) != yes ]]; then
                warn "The user service may stop on logout. Enable linger with: loginctl enable-linger $(id -un)"
            fi
            ;;
        termux-services)
            own_directory "$runit_directory"
            new_stage "$runit_directory"
            publish_file "$stage" "$runit_directory/down"
            new_stage "$runit_directory"
            make_run_script > "$stage"
            chmod 0700 -- "$stage"
            publish_file "$stage" "$runit_directory/run"
            starting_service=1
            wait_runit
            remove_owned_file "$runit_directory/down"
            sv -w 15 up "$runit_directory"
            printf '%s\n' 'For boot startup, configure Termux:Boot and termux-wake-lock.'
            ;;
        none)
            printf 'Foreground command: set -a && . %q && set +a && %q -config %q\n' "$token_file" "$binary_path" "$config_path"
            ;;
    esac
}

cleanup() {
    local result=$? i j
    set +e
    if (( ! committed )); then
        if (( starting_service )); then
            case $service in
                systemd) systemd disable --now "$unit_name.service" >/dev/null 2>&1 ;;
                termux-services) sv -w 15 down "$runit_directory" >/dev/null 2>&1 ;;
            esac
        fi
        for ((i=${#rollback_paths[@]}-1; i>=0; i--)); do
            if [[ -n ${rollback_files[i]} ]]; then
                if ! mv -fT -- "${rollback_files[i]}" "${rollback_paths[i]}"; then
                    for j in "${!stage_files[@]}"; do
                        if [[ ${stage_files[j]} == "${rollback_files[i]}" ]]; then
                            unset 'stage_files[j]'
                            break
                        fi
                    done
                    if [[ -e ${rollback_files[i]} || -L ${rollback_files[i]} ]]; then
                        warn "Could not restore ${rollback_paths[i]}. Backup retained at ${rollback_files[i]}."
                    else
                        warn "Could not restore ${rollback_paths[i]}. Backup unavailable at ${rollback_files[i]}."
                    fi
                fi
            else
                rm -f -- "${rollback_paths[i]}" || warn 'Could not remove a newly written installation file.'
            fi
        done
        if [[ -n $retired_runit && -d $retired_runit/service ]]; then
            if ! mv -T -- "$retired_runit/service" "$runit_directory"; then
                warn "Could not restore the prior Termux service from $retired_runit/service."
                retired_runit=
            fi
        fi
        release_run_locks
        if (( stopped_previous || starting_service )); then
            if [[ $previous_service == systemd || $service == systemd ]]; then systemd daemon-reload >/dev/null 2>&1; fi
            if (( previous_enabled )); then systemd enable "$unit_name.service" >/dev/null 2>&1 || warn 'Could not restore the prior enabled service.'; fi
            if (( previous_active )); then
                case $previous_service in
                    systemd) systemd start "$unit_name.service" || warn 'Could not restart the prior service.' ;;
                    termux-services) sv -w 15 up "$runit_directory" || warn 'Could not restart the prior Termux service.' ;;
                esac
            fi
        fi
    fi
    if (( ${#stage_files[@]} )); then rm -f -- "${stage_files[@]}"; fi
    if [[ -n $retired_runit ]]; then rm -rf -- "$retired_runit"; fi
    rm -rf -- "$scratch"
    exit "$result"
}

check_build_info() {
    if ! env -i "$(command -v timeout)" 8s "$candidate" -build-info | head -c 513 > "$scratch/build-info.json" ||
        (( $(byte_count "$scratch/build-info.json") > 512 )); then
        die 'Candidate did not return valid Agent build information.'
    fi
    jq -es --arg version "$version" --arg variant "$variant" --arg arch "$agent_arch" --arg os "$agent_os" \
        --argjson proto "$tunnel_proto" --argjson expect_variant "$explicit_variant" '
        select(length == 1) | .[0] | keys == ["arch", "os", "tunnel_proto", "variant", "version"] and
        .os == $os and .arch == $arch and .tunnel_proto == $proto and
        (.version | type == "string" and test("^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")) and
        (.variant | type == "string" and test("^[a-z0-9][a-z0-9-]{0,31}$")) and
        ($version == "" or (.version == $version and .variant == $variant)) and
        ($expect_variant == 0 or .variant == $variant)
    ' "$scratch/build-info.json" >/dev/null || die 'Agent build information does not match the requested version, platform, variant, or tunnel protocol.'
}

config_check() {
    local result=0
    REMOTE_MCP_AGENT_TOKEN=$token timeout 15s "$binary_path" config check -config "$config_path" --json > "$scratch/check.json" || result=$?
    jq -r '.warnings[]? | "Warning: " + .' "$scratch/check.json" >&2 || :
    if (( result != 0 )) || ! jq -e --arg device "$device" --arg config "$config_path" '
        .ok == true and .device_id == $device and .config_path == $config
    ' "$scratch/check.json" >/dev/null; then
        jq -r '.errors[]? | "Error: " + .' "$scratch/check.json" >&2 || :
        die 'Agent startup config check failed.'
    fi
    printf 'Config check passed for %s.\n' "$device"
    if [[ $config_path == "$previous_config" && $device == "$previous_device" && $managed_hash != "$previous_hash" ]] &&
        jq -e '.has_managed_config == true' "$scratch/check.json" >/dev/null; then
        warn 'The Hub manages this Agent. Local changes to workspace, files, search or terminal are reported as startup_config drift. Publish the desired configuration in Console or use agent config reset.'
    fi
}

boot_receipt() {
    timeout 2s "$1" status -config "$2" --json 2>/dev/null
}

wait_connected() {
    (( wait_seconds )) || return 0
    if [[ $service == none ]] && (( ! require_connected )); then
        printf '%s\n' 'Local installation is ready. Start the Agent in the foreground or through its existing supervisor to verify the connection.'
        return 0
    fi
    local previous_boot=$1 receipt state last_error='' deadline=$((SECONDS + wait_seconds))
    while (( SECONDS < deadline )); do
        receipt=$(boot_receipt "$binary_path" "$config_path") || receipt=
        if [[ -n $receipt ]] && jq -e --arg previous "$previous_boot" --arg hash "$token_hash" --arg device "$device" --arg url "$hub_url" '
            .running == true and .status.device_id == $device and .status.hub_ws_url == $url and
            .status.token_hash == $hash and (.status.boot_id | type == "string" and length > 0 and . != $previous)
        ' <<< "$receipt" >/dev/null; then
            state=$(jq -r '.status.state' <<< "$receipt")
            last_error=$(jq -r '.status.last_error // ""' <<< "$receipt")
            case $state in
                connected)
                    if jq -e '.status.conn_id | type == "number" and . > 0' <<< "$receipt" >/dev/null; then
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
    if (( publish_binary )); then chmod 0700 -- "$candidate"; fi
    check_build_info

    if [[ -f $previous_config ]]; then
        previous_output=$(boot_receipt "$candidate" "$previous_config") || previous_output=
    fi
    if [[ $previous_service != none ]]; then
        ensure_service_available "$previous_service"
        stop_previous_service
    elif [[ -n $previous_output ]] && jq -e '.running == true' <<< "$previous_output" >/dev/null; then
        die 'Stop the running Agent through its current supervisor before modifying the installation.'
    fi
    guard_state_locks "$previous_config" "$previous_device"
    if [[ $config_path != "$previous_config" || $device != "$previous_device" ]]; then
        guard_state_locks "$config_path" "$device"
    fi
    if ! cmp -s -- "$config_input" "$config_path"; then
        new_stage "${config_path%/*}"
        cp -- "$config_input" "$stage"
        publish_file "$stage" "$config_path"
    fi
    if (( publish_binary )); then publish_file "$candidate" "$binary_path"; fi
    config_check
    if previous_output=$(boot_receipt "$binary_path" "$config_path"); then
        previous_boot=$(jq -r '.status.boot_id // empty' <<< "$previous_output")
    fi
    new_stage "$config_directory"
    write_token_file "$stage"
    if ! cmp -s -- "$stage" "$token_file"; then publish_file "$stage" "$token_file"; fi
    new_stage "$config_directory"
    jq -n --arg device "$device" --arg config "$config_path" --arg binary "$binary_path" --arg hash "$managed_hash" --arg service "$service" \
        '{schema:1, device_id:$device, config_path:$config, binary_path:$binary, managed_hash:$hash, service:$service}' > "$stage"
    publish_file "$stage" "$install_record"
    if [[ $previous_service != "$service" ]]; then unregister_previous_service; fi
    release_run_locks
    start_service
    committed=1
    unset token
    if [[ $service != none ]]; then printf 'Started Agent using %s.\n' "$service"; fi
    wait_connected "$previous_boot"
}

guard_run_lock() {
    local path=$1 lock_fd
    if [[ -e $path || -L $path ]]; then
        check_parent_chain "${path%/*}"
        check_file "$path" 0077
        exec {lock_fd}< "$path"
        flock -n "$lock_fd" || die 'The Agent is still running. Stop it through its supervisor and retry.'
        run_lock_fds+=("$lock_fd")
    fi
}

release_run_locks() {
    local lock_fd
    for lock_fd in "${run_lock_fds[@]}"; do exec {lock_fd}<&-; done
    run_lock_fds=()
}

guard_state_locks() {
    local config=$1 device_id=$2 account_home=$home_directory digest
    state_directory='' primary_lock=''
    [[ -n $device_id ]] || return 0
    digest=$(printf '%s\0%s' "$config" "$device_id" | hash_stream)
    state_directory=${config%/*}/.remote-mcp-state-$digest
    digest=$(printf '%s/config.json' "$state_directory" | hash_stream)
    if [[ $agent_os == android && ( ${config%/*} == /data/local/* || ${config%/*} == /data/user_de/* ) ]]; then
        # Match androidRunLockDir before and after the first unlock.
        primary_lock=${config%/*}/.remote-mcp-run/$digest.lock
    elif [[ $agent_os == android ]]; then
        primary_lock=/data/user/$((uid / 100000))/com.termux/files/usr/tmp/ha1bara-remote-mcp-run-$uid/$digest.lock
        local lock_parent
        lock_parent=$(canonical_path "${primary_lock%/*}") || die 'Cannot resolve the Android run-lock directory.'
        primary_lock=$lock_parent/${primary_lock##*/}
    else
        if command -v getent >/dev/null; then
            account_home=$(getent passwd "$uid" | cut -d: -f6) || die 'Cannot resolve the Agent account home for run-lock cleanup.'
            account_home=$(canonical_path "$account_home") || die 'Cannot resolve the Agent account home for run-lock cleanup.'
        fi
        primary_lock=$account_home/.remote-mcp-run/$digest.lock
    fi
    guard_run_lock "$primary_lock"
}

uninstall_agent() {
    ensure_service_available "$previous_service"
    stop_previous_service
    guard_state_locks "$previous_config" "$previous_device"
    unregister_previous_service
    if [[ -e $previous_binary ]]; then remove_owned_file "$previous_binary"; fi
    if (( purge )); then
        for path in "$previous_config" "$token_file" "$install_record"; do
            if [[ -e $path || -L $path ]]; then
                check_parent_chain "${path%/*}"
                remove_owned_file "$path"
            fi
        done
        if [[ -n $state_directory && ( -e $state_directory || -L $state_directory ) ]]; then
            check_parent_chain "$state_directory"
            [[ $(stat -Lc %u -- "$state_directory") == "$uid" ]] || die 'Agent state directory belongs to a different account.'
        fi
        committed=1
        if [[ -n $state_directory ]]; then
            rm -rf -- "$state_directory"
            rm -f -- "$primary_lock"
        fi
        printf '%s\n' 'Removed the local Agent installation, credentials, startup config and managed state.'
    else
        committed=1
        printf '%s\n' 'Removed the local Agent service and binary. Kept the credentials, startup config and managed state.'
    fi
}

reserved_path() {
    [[ $1 == "$token_file" || $1 == "$install_record" || $1 == "$install_lock" || $1 == "$binary_path" ||
        $1 == "$systemd_unit" || ( -n $runit_directory && ( $1 == "$runit_directory/run" || $1 == "$runit_directory/down" ) ) ]]
}

command=install config_option='' bin_dir_option='' service='' token_option='' token_input='' source_token='' local_binary=''
release_base='' version='' variant=standard explicit_variant=0 interactive=auto explicit_mode='' wait_input=15s
create_workspace=0 rotate_token=0 replace=0 require_connected=0 purge=0
declare -a verify_keys=() stage_files=() rollback_paths=() rollback_files=() run_lock_fds=()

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

uid=$(id -u)
(( uid != 0 )) || die 'Run this installer as the non-root account that will run the Agent.'
for tool in jq sha256sum realpath flock timeout; do
    command -v "$tool" >/dev/null || die "Required command is unavailable: $tool."
done
agent_os=linux
if [[ $(uname -o 2>/dev/null || :) == Android ]]; then agent_os=android; fi
case $(uname -m) in
    x86_64|amd64) agent_arch=amd64 ;;
    aarch64|arm64) agent_arch=arm64 ;;
    *) die 'This host architecture is unsupported.' ;;
esac
if [[ -z $service && -z $explicit_mode ]]; then
    if [[ $agent_os == android ]]; then service=none; else service=systemd; fi
fi
[[ $variant =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || die 'Invalid release variant.'
if [[ $command == install && -z $local_binary ]] && { (( ! rotate_token )) || [[ -n $release_base ]]; }; then
    if [[ -z $release_base && -n $default_release_base64 ]]; then
        release_base=$(printf '%s' "$default_release_base64" | base64 -d) || die 'Invalid embedded release URL.'
        release_base=${release_base%/}
    fi
    if [[ -n $release_base && ${#verify_keys[@]} == 0 && -n $default_verify_keys ]]; then
        IFS=, read -ra verify_keys <<< "$default_verify_keys"
    fi
fi
if [[ -n $local_binary && -n $release_base ]] || [[ -z $release_base && ( -n $version || ${#verify_keys[@]} != 0 ) ]]; then
    die 'Use --binary for an offline install, or provide a signed online release source.'
fi
if [[ -n $token_option ]]; then
    [[ ! -L $token_option ]] || die 'Token source must be a regular private file.'
    source_token=$(canonical_path "$token_option") || die 'Invalid token file path.'
fi
[[ $wait_input =~ ^([0-9]{1,6})([sm]?)$ ]] || die 'Invalid --wait-timeout. Use seconds, a seconds suffix, or a minutes suffix.'
wait_seconds=$((10#${BASH_REMATCH[1]}))
if [[ ${BASH_REMATCH[2]} == m ]]; then wait_seconds=$((wait_seconds * 60)); fi

home_directory=$(canonical_path "${HOME:?}") || die 'Invalid home directory.'
config_directory=$(canonical_path "$home_directory/.config/ha1bara-remote-mcp") || die 'Invalid Agent config directory.'
standard_config=$(canonical_path "$config_directory/agent.json") || die 'Invalid Agent config path.'
standard_bin_dir=$(canonical_path "$home_directory/.local/bin") || die 'Invalid Agent binary directory.'
standard_binary=$standard_bin_dir/agent
token_file=$config_directory/agent.env
install_record=$config_directory/install.json
install_lock=$config_directory/install.lock
config_path=$(canonical_path "${config_option:-$standard_config}") || die 'Invalid Agent config path.'
binary_directory=$(canonical_path "${bin_dir_option:-$standard_bin_dir}") || die 'Invalid Agent binary directory.'
binary_path=$binary_directory/agent
systemd_dir=$(canonical_path "${XDG_CONFIG_HOME:-$home_directory/.config}/systemd/user") || die 'Invalid systemd user directory.'
systemd_unit=$systemd_dir/$unit_name.service
runit_directory=
if [[ $agent_os == android && -n ${PREFIX:-} ]]; then
    runit_parent=$(canonical_path "$PREFIX/var/service") || die 'Invalid Termux service directory.'
    runit_directory=$runit_parent/$unit_name
fi
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
own_directory "$config_directory"
if [[ -e $install_lock || -L $install_lock ]]; then check_file "$install_lock" 0077; fi
exec {install_lock_fd}>> "$install_lock"
flock -n "$install_lock_fd" || die 'Another Agent installer is already running for this user.'

scratch=$(mktemp -d -- "$config_directory/.install.XXXXXXXX")
previous_active=0 previous_enabled=0 stopped_previous=0 starting_service=0 committed=0 retired_runit=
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
        if [[ -z $explicit_mode && $agent_os == linux ]]; then service=$recorded_service; fi
    fi
    reserved_path "$config_path" && die 'The startup config cannot use a reserved installation path.'
    if [[ $token_input == file ]] && { reserved_path "$source_token" || [[ $source_token == "$config_path" ]]; }; then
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
