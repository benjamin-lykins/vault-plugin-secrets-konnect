#!/usr/bin/env bash
# Smoke-test the plugin end to end against a real Vault or OpenBao dev server
# and the fake Konnect API.
#
#   scripts/dev.sh bao|vault [local|container]
#
# local      runs the `bao` or `vault` binary on PATH (default when present)
# container  runs the official image with podman or docker (CONTAINER_CLI)
#
# Images can be overridden with VAULT_IMAGE / BAO_IMAGE. Set KEEP=1 to leave
# everything running afterwards.
set -euo pipefail

SERVER="${1:-bao}"
case "$SERVER" in bao|vault) ;; *) echo "usage: $0 bao|vault [local|container]" >&2; exit 2;; esac
MODE="${2:-}"
if [[ -z "$MODE" ]]; then
  if command -v "$SERVER" >/dev/null; then MODE=local; else MODE=container; fi
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLUGIN=vault-plugin-secrets-konnect
WORK="$(mktemp -d)"
FAKE_PORT=8787
SERVER_PORT=8299
CTR_NAME="konnect-plugin-dev-$SERVER"

cleanup() {
  if [[ "${KEEP:-0}" != 1 ]]; then
    if [[ "$MODE" == container ]]; then "$ENGINE" rm -f "$CTR_NAME" >/dev/null 2>&1 || true; fi
    [[ -n "${SERVER_PID:-}" ]] && kill "$SERVER_PID" 2>/dev/null || true
    [[ -n "${FAKE_PID:-}" ]] && kill "$FAKE_PID" 2>/dev/null || true
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

go build -o "$WORK/konnect-fake" "$ROOT/tools/konnect-fake"

if [[ "$MODE" == local ]]; then
  make -C "$ROOT" build >/dev/null
  PLUGIN_DIR="$ROOT/bin"
  FAKE_LISTEN="127.0.0.1:$FAKE_PORT"
  FAKE_URL="http://127.0.0.1:$FAKE_PORT"

  "$SERVER" server -dev -dev-root-token-id=root -dev-listen-address="127.0.0.1:$SERVER_PORT" \
    -dev-plugin-dir="$PLUGIN_DIR" >"$WORK/server.log" 2>&1 &
  SERVER_PID=$!
  if [[ "$SERVER" == bao ]]; then
    export BAO_ADDR="http://127.0.0.1:$SERVER_PORT" BAO_TOKEN=root
  else
    export VAULT_ADDR="http://127.0.0.1:$SERVER_PORT" VAULT_TOKEN=root
  fi
  cli() { "$SERVER" "$@"; }
  logs() { cat "$WORK/server.log"; }
else
  ENGINE="${CONTAINER_CLI:-$(command -v podman || command -v docker || true)}"
  [[ -n "$ENGINE" ]] || { echo "need podman or docker for container mode" >&2; exit 1; }
  ARCH="$(go env GOARCH)"
  mkdir -p "$WORK/plugins"
  make -C "$ROOT" build GOOS=linux GOARCH="$ARCH" >/dev/null
  mv "$ROOT/bin/$PLUGIN" "$WORK/plugins/$PLUGIN"
  chmod 755 "$WORK/plugins" "$WORK/plugins/$PLUGIN"
  FAKE_LISTEN="0.0.0.0:$FAKE_PORT"
  if [[ "$(basename "$ENGINE")" == podman ]]; then HOST_ALIAS=host.containers.internal; else HOST_ALIAS=host.docker.internal; fi
  FAKE_URL="http://$HOST_ALIAS:$FAKE_PORT"

  if [[ "$SERVER" == bao ]]; then
    IMAGE="${BAO_IMAGE:-quay.io/openbao/openbao:latest}"
    ENV_ARGS=(-e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=root)
  else
    IMAGE="${VAULT_IMAGE:-docker.io/hashicorp/vault:latest}"
    ENV_ARGS=(-e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root)
  fi
  "$ENGINE" rm -f "$CTR_NAME" >/dev/null 2>&1 || true
  "$ENGINE" run -d --name "$CTR_NAME" --add-host "host.docker.internal:host-gateway" \
    -v "$WORK/plugins:/plugins:ro" "${ENV_ARGS[@]}" "$IMAGE" \
    "$SERVER" server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200 \
    -dev-plugin-dir=/plugins >/dev/null
  cli() { "$ENGINE" exec -i "$CTR_NAME" "$SERVER" "$@"; }
  logs() { "$ENGINE" logs "$CTR_NAME"; }
fi

"$WORK/konnect-fake" -addr "$FAKE_LISTEN" -token kpat_dev >"$WORK/fake.log" 2>&1 &
FAKE_PID=$!

for _ in $(seq 1 75); do cli status >/dev/null 2>&1 && break; sleep 0.2; done
cli status >/dev/null || { logs; exit 1; }
cli version

step() { printf '\n==> %s\n' "$*"; }
field() { python3 -c 'import json,sys; d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[k]
print(d)' "$1"; }

step "enable $PLUGIN at konnect/"
cli secrets enable -path=konnect "$PLUGIN"

step "configure"
cli write konnect/config token=kpat_dev base_url="$FAKE_URL"
cli read konnect/config

step "write role"
cli write konnect/roles/ci assigned_roles=- ttl=15m max_ttl=1h <<'JSON'
[{"role_name": "Viewer", "entity_type_name": "Control Planes",
  "entity_ids": ["*"], "entity_region": "us"}]
JSON

step "issue credentials"
cli read -format=json konnect/creds/ci >"$WORK/creds.json"
LEASE_ID=$(field lease_id <"$WORK/creds.json")
TOKEN=$(field data.token <"$WORK/creds.json")
[[ "$TOKEN" == spat_* ]] || { echo "unexpected token" >&2; exit 1; }
echo "lease $LEASE_ID issued a ${TOKEN:0:5}… token"
COUNT=$(curl -fsS "http://127.0.0.1:$FAKE_PORT/_fake/accounts" | field count)
[[ "$COUNT" == 1 ]] || { echo "expected 1 system account, have $COUNT" >&2; exit 1; }

step "renew"
cli lease renew "$LEASE_ID" >/dev/null

step "revoke"
cli lease revoke -sync "$LEASE_ID"
COUNT=$(curl -fsS "http://127.0.0.1:$FAKE_PORT/_fake/accounts" | field count)
[[ "$COUNT" == 0 ]] || { echo "expected 0 system accounts after revoke, have $COUNT" >&2; exit 1; }

printf '\nPASS: %s (%s) ran %s end to end\n' "$SERVER" "$MODE" "$PLUGIN"
