#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(dirname "$0")"

if [[ -e .env ]]; then
  printf '.env already exists in %s; leaving existing secrets untouched.\n' "$PWD"
  exit 0
fi

command -v openssl >/dev/null 2>&1 || {
  printf 'Error: openssl is required to generate random keys.\n' >&2
  exit 1
}

hub_uid="$(id -u)"
hub_gid="$(id -g)"
if [[ "$hub_uid" == "0" ]]; then
  hub_uid=65532
  hub_gid=65532
fi

pg_pass="$(openssl rand -hex 24)"
admin_tok="$(openssl rand -hex 32)"
session_key="$(openssl rand -base64 32)"
oauth_key="$(openssl rand -base64 32)"
enc_key="$(openssl rand -base64 32)"

cat > .env <<EOF
HUB_IMAGE=ghcr.io/ha1baraa1/open-remote-mcp:latest
HUB_UID=${hub_uid}
HUB_GID=${hub_gid}
POSTGRES_PASSWORD=${pg_pass}
REMOTE_MCP_ADMIN_TOKEN=${admin_tok}
REMOTE_MCP_CONSOLE_SESSION_KEY=${session_key}
REMOTE_MCP_OAUTH_KEY=${oauth_key}
REMOTE_MCP_SECRET_ENCRYPTION_KEY=${enc_key}
EOF

chmod 0600 .env
chmod 0644 hub.json

printf 'Generated %s/.env (mode 0600).\n' "$PWD"
printf 'Next:\n'
printf '  docker compose up -d\n'
printf '  Open http://127.0.0.1:8083 to create your administrator account, add devices, and issue PATs.\n'
