#!/usr/bin/env bash
# Bring up a long-running Vault or OpenBao dev server wired to real Kong
# Konnect, or tear it down again.
#
#   scripts/bootstrap.sh up|down bao|vault
#
# up    0. checks KONNECT_TOKEN (a kpat_ or spat_ of an Org Admin)
#       1. starts a dev server (local binary, or the official image)
#       2. builds the plugin
#       3. registers and enables it at konnect/
#       4. creates a dedicated admin system account in Konnect, adds it to the
#          Organization Admin team, issues it a bootstrap token, configures the
#          engine with it and rotates it away
#       5. writes a read-only role (konnect/roles/readonly) and checks it
# down  revokes all konnect/ leases, deletes the admin system account, stops
#       the server and removes its state.
#
# Environment:
#   KONNECT_TOKEN     required: Konnect PAT (kpat_…) or SPAT (spat_…)
#   KONNECT_BASE_URL  optional, default https://global.api.konghq.com
#   KONNECT_REGION    optional region for the read-only role, default us
#   KONNECT_ADMIN_TEAM_ID  optional; skips looking up the Organization Admin team
#   MODE              local|container (default: local if the binary is on PATH)
#   PORT              server port on 127.0.0.1, default 8200
#   CONTAINER_CLI, VAULT_IMAGE, BAO_IMAGE  as in scripts/dev.sh
#
# State lives in .dev/<server>/. Tokens are never printed or written to disk.
set -euo pipefail

usage() { echo "usage: $0 up|down bao|vault" >&2; exit 2; }
ACTION="${1:-}"; SERVER="${2:-bao}"
case "$ACTION" in up|down) ;; *) usage;; esac
case "$SERVER" in bao|vault) ;; *) usage;; esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLUGIN=vault-plugin-secrets-konnect
STATE_DIR="$ROOT/.dev/$SERVER"
STATE="$STATE_DIR/state.env"
PORT="${PORT:-8200}"
CTR_NAME="konnect-plugin-bootstrap-$SERVER"
KONNECT_BASE_URL="${KONNECT_BASE_URL:-https://global.api.konghq.com}"
KONNECT_BASE_URL="${KONNECT_BASE_URL%/}"
KONNECT_API="$KONNECT_BASE_URL/v3"
KONNECT_REGION="${KONNECT_REGION:-us}"

step() { printf '\n==> %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }
# json EXPR: evaluate a Python expression over the JSON document on stdin (d).
json() { python3 -c 'import json,sys; d=json.load(sys.stdin); r=eval(sys.argv[1]); print("" if r is None else r)' "$1"; }
save() { echo "$1=$(printf '%q' "$2")" >>"$STATE"; }

# kapi METHOD PATH [BODY]: call Konnect with KONNECT_TOKEN. Sets KSTATUS and
# KBODY. The token goes in through a file descriptor, never on argv.
kapi() {
  local method=$1 path=$2 body=${3:-} out
  local args=(-sS -X "$method" -w '\n%{http_code}')
  [[ -n "$body" ]] && args+=(-H 'Content-Type: application/json' --data-binary "$body")
  out=$(curl "${args[@]}" -H @<(printf 'Authorization: Bearer %s\n' "$KONNECT_TOKEN") "$KONNECT_API$path") \
    || die "request to $KONNECT_API$path failed"
  KSTATUS=${out##*$'\n'}
  KBODY=${out%$'\n'*}
}

pick_mode() {
  MODE="${MODE:-}"
  if [[ -z "$MODE" ]]; then
    if command -v "$SERVER" >/dev/null; then MODE=local; else MODE=container; fi
  fi
  case "$MODE" in
    local) command -v "$SERVER" >/dev/null || die "$SERVER not on PATH (try MODE=container)";;
    container)
      ENGINE="${CONTAINER_CLI:-$(command -v podman || command -v docker || true)}"
      [[ -n "$ENGINE" ]] || die "need podman or docker for container mode";;
    *) die "MODE must be local or container";;
  esac
}

set_cli() {
  if [[ "$SERVER" == bao ]]; then
    export BAO_ADDR="http://127.0.0.1:$PORT" BAO_TOKEN=root
  else
    export VAULT_ADDR="http://127.0.0.1:$PORT" VAULT_TOKEN=root
  fi
  if [[ "$MODE" == local ]]; then
    cli() { "$SERVER" "$@"; }
  else
    cli() { "$ENGINE" exec -i "$CTR_NAME" "$SERVER" "$@"; }
  fi
}

server_running() {
  [[ -f "$STATE" ]] || return 1
  if [[ "$MODE" == local ]]; then
    [[ -n "${SERVER_PID:-}" ]] && kill -0 "$SERVER_PID" 2>/dev/null
  else
    [[ "$("$ENGINE" inspect -f '{{.State.Running}}' "$CTR_NAME" 2>/dev/null)" == true ]]
  fi
}

# ---------------------------------------------------------------------------
down() {
  [[ -f "$STATE" ]] || die "no bootstrap state in $STATE_DIR: nothing to tear down"
  # shellcheck disable=SC1090
  source "$STATE"
  if [[ "$MODE" == container ]]; then
    ENGINE="${ENGINE:-${CONTAINER_CLI:-$(command -v podman || command -v docker || true)}}"
  fi
  set_cli

  step "revoke konnect/ leases"
  if server_running; then
    cli lease revoke -sync -prefix konnect/ || echo "warning: lease revoke failed; check Konnect for accounts named dev-*" >&2
  else
    echo "warning: server is not running, so its leases can't be revoked; check Konnect for accounts named dev-*" >&2
  fi

  step "delete admin system account ${ADMIN_SA_ID:-<none>}"
  if [[ -n "${ADMIN_SA_ID:-}" ]]; then
    if [[ -n "${KONNECT_TOKEN:-}" ]]; then
      kapi DELETE "/system-accounts/$ADMIN_SA_ID"
      case "$KSTATUS" in
        204|200|404) echo "deleted (HTTP $KSTATUS)";;
        *) echo "warning: delete returned HTTP $KSTATUS; delete $ADMIN_SA_ID ($ADMIN_SA_NAME) by hand" >&2;;
      esac
    else
      echo "warning: KONNECT_TOKEN unset; delete system account $ADMIN_SA_ID ($ADMIN_SA_NAME) by hand" >&2
    fi
  fi

  step "stop $SERVER"
  if [[ "$MODE" == local ]]; then
    [[ -n "${SERVER_PID:-}" ]] && kill "$SERVER_PID" 2>/dev/null || true
  else
    "$ENGINE" rm -f "$CTR_NAME" >/dev/null 2>&1 || true
  fi
  rm -rf "$STATE_DIR"
  printf '\nDONE: %s dev bootstrap torn down\n' "$SERVER"
}

# ---------------------------------------------------------------------------
up() {
  pick_mode

  step "0. validate environment"
  for t in curl python3 shasum; do command -v "$t" >/dev/null || die "$t is required"; done
  [[ -n "${KONNECT_TOKEN:-}" ]] || die "KONNECT_TOKEN is not set: export a Konnect personal access token (kpat_…) or system account token (spat_…)"
  case "$KONNECT_TOKEN" in
    kpat_*) TOKEN_KIND="personal access token";;
    spat_*) TOKEN_KIND="system account token";;
    *) die "KONNECT_TOKEN must be a personal access token (kpat_…) or system account token (spat_…)";;
  esac
  if [[ -f "$STATE" ]]; then
    # shellcheck disable=SC1090
    source "$STATE"
    if server_running; then die "a bootstrapped $SERVER is already running: run 'make dev-down SERVER=$SERVER' first"; fi
    die "stale state in $STATE_DIR: run 'make dev-down SERVER=$SERVER' to clean it up"
  fi
  kapi GET "/system-accounts?page%5Bsize%5D=1"
  case "$KSTATUS" in
    200) echo "KONNECT_TOKEN ($TOKEN_KIND) works against $KONNECT_API";;
    401|403) die "Konnect rejected KONNECT_TOKEN (HTTP $KSTATUS): it must belong to an Organization Admin";;
    *) die "Konnect returned HTTP $KSTATUS for KONNECT_TOKEN";;
  esac
  if curl -fsS -o /dev/null "http://127.0.0.1:$PORT/v1/sys/health" 2>/dev/null; then
    die "something is already listening on 127.0.0.1:$PORT (set PORT=…)"
  fi

  mkdir -p "$STATE_DIR/plugins"
  : >"$STATE"
  save MODE "$MODE"; save PORT "$PORT"; save KONNECT_API "$KONNECT_API"
  trap '[[ -n "${BOOTSTRAPPED:-}" ]] || echo "bootstrap failed; run make dev-down SERVER=$SERVER to clean up" >&2' EXIT

  step "1. start $SERVER dev server ($MODE) on 127.0.0.1:$PORT"
  set_cli
  if [[ "$MODE" == local ]]; then
    nohup "$SERVER" server -dev -dev-root-token-id=root -dev-listen-address="127.0.0.1:$PORT" \
      -dev-plugin-dir="$STATE_DIR/plugins" >"$STATE_DIR/server.log" 2>&1 &
    SERVER_PID=$!
    save SERVER_PID "$SERVER_PID"
    logs() { cat "$STATE_DIR/server.log"; }
  else
    save ENGINE "$ENGINE"
    if [[ "$SERVER" == bao ]]; then
      IMAGE="${BAO_IMAGE:-quay.io/openbao/openbao:latest}"
      ENV_ARGS=(-e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=root)
    else
      IMAGE="${VAULT_IMAGE:-docker.io/hashicorp/vault:latest}"
      ENV_ARGS=(-e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root)
    fi
    chmod 755 "$STATE_DIR/plugins"
    "$ENGINE" rm -f "$CTR_NAME" >/dev/null 2>&1 || true
    "$ENGINE" run -d --name "$CTR_NAME" -p "127.0.0.1:$PORT:8200" \
      -v "$STATE_DIR/plugins:/plugins:ro" "${ENV_ARGS[@]}" "$IMAGE" \
      "$SERVER" server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200 \
      -dev-plugin-dir=/plugins >/dev/null
    logs() { "$ENGINE" logs "$CTR_NAME"; }
  fi
  for _ in $(seq 1 75); do cli status >/dev/null 2>&1 && break; sleep 0.2; done
  cli status >/dev/null || { logs; die "$SERVER did not start"; }
  cli version

  step "2. build plugin"
  if [[ "$MODE" == local ]]; then
    make -C "$ROOT" build >/dev/null
  else
    make -C "$ROOT" build GOOS=linux GOARCH="$(go env GOARCH)" >/dev/null
  fi
  cp "$ROOT/bin/$PLUGIN" "$STATE_DIR/plugins/$PLUGIN"
  chmod 755 "$STATE_DIR/plugins/$PLUGIN"
  SHA=$(shasum -a 256 "$STATE_DIR/plugins/$PLUGIN" | cut -d' ' -f1)
  echo "built $PLUGIN (sha256 $SHA)"

  step "3. register and enable plugin at konnect/"
  cli plugin register -sha256="$SHA" -command="$PLUGIN" secret "$PLUGIN"
  cli secrets enable -path=konnect -description="Kong Konnect system account tokens (dev)" "$PLUGIN"
  cli path-help konnect/ >/dev/null

  step "4. bootstrap Konnect admin system account"
  local user; user=$(printf '%s' "${USER:-dev}" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9-' '-')
  ADMIN_SA_NAME="$SERVER-konnect-engine-dev-$user"
  save ADMIN_SA_NAME "$ADMIN_SA_NAME"
  local body
  body=$(NAME="$ADMIN_SA_NAME" python3 -c 'import json,os; print(json.dumps({"name": os.environ["NAME"],
    "description": "Admin credential for a local dev Konnect secrets engine (make dev-bootstrap). Safe to delete.",
    "konnect_managed": False}))')
  kapi POST /system-accounts "$body"
  if [[ "$KSTATUS" == 201 || "$KSTATUS" == 200 ]]; then
    ADMIN_SA_ID=$(json 'd["id"]' <<<"$KBODY")
    echo "created $ADMIN_SA_NAME ($ADMIN_SA_ID)"
  else
    # Probably a name clash with a leftover from an earlier run: reuse it.
    local q; q=$(NAME="$ADMIN_SA_NAME" python3 -c 'import os,urllib.parse; print(urllib.parse.quote(os.environ["NAME"]))')
    local create_status=$KSTATUS create_body=$KBODY
    kapi GET "/system-accounts?filter%5Bname%5D=$q&page%5Bsize%5D=100"
    ADMIN_SA_ID=""
    [[ "$KSTATUS" == 200 ]] && ADMIN_SA_ID=$(NAME="$ADMIN_SA_NAME" json \
      '(lambda m: m[0]["id"] if len(m) == 1 else None)([a for a in d.get("data", []) if a["name"] == __import__("os").environ["NAME"]])' <<<"$KBODY")
    [[ -n "$ADMIN_SA_ID" ]] || die "creating system account failed (HTTP $create_status): $create_body"
    echo "reusing existing $ADMIN_SA_NAME ($ADMIN_SA_ID)"
  fi
  save ADMIN_SA_ID "$ADMIN_SA_ID"

  local team="${KONNECT_ADMIN_TEAM_ID:-}"
  if [[ -z "$team" ]]; then
    kapi GET "/teams?page%5Bsize%5D=100"
    [[ "$KSTATUS" == 200 ]] || die "listing teams failed (HTTP $KSTATUS)"
    team=$(json '(lambda m: m[0]["id"] if len(m) == 1 else None)([t for t in d.get("data", []) if t.get("system_team", True) and t["name"].lower().replace(" ", "-") == "organization-admin"])' <<<"$KBODY")
    [[ -n "$team" ]] || die "could not find exactly one 'Organization Admin' team (set KONNECT_ADMIN_TEAM_ID)"
  fi
  kapi POST "/teams/$team/system-accounts" "{\"id\":\"$ADMIN_SA_ID\"}"
  case "$KSTATUS" in
    200|201|204) echo "added to Organization Admin team";;
    409) echo "already in Organization Admin team";;
    *) die "adding to Organization Admin team failed (HTTP $KSTATUS): $KBODY";;
  esac

  local expires
  expires=$(date -u -v+7d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)
  kapi POST "/system-accounts/$ADMIN_SA_ID/access-tokens" "{\"name\":\"bootstrap-$(date -u +%Y%m%d%H%M%S)\",\"expires_at\":\"$expires\"}"
  [[ "$KSTATUS" == 201 || "$KSTATUS" == 200 ]] || die "creating bootstrap token failed (HTTP $KSTATUS)"
  # Hand the token to the server on stdin so it never touches argv or disk.
  TOKEN_BODY="$KBODY" SA_ID="$ADMIN_SA_ID" BASE="$KONNECT_BASE_URL" python3 -c '
import json, os
t = json.loads(os.environ["TOKEN_BODY"])
print(json.dumps({"token": t["token"], "token_id": t["id"], "system_account_id": os.environ["SA_ID"],
                  "base_url": os.environ["BASE"], "name_prefix": "dev"}))' | cli write konnect/config -
  KBODY=""
  echo "configured konnect/ with the bootstrap token"

  # Konnect can take a moment before a new account's team membership applies.
  local ok=""
  for _ in 1 2 3 4 5; do
    if cli write konnect/config/rotate-root ttl=168h >/dev/null; then ok=1; break; fi
    sleep 3
  done
  [[ -n "$ok" ]] || die "rotate-root failed"
  echo "rotated admin token; only $SERVER holds it now"
  cli read konnect/config

  step "5. create read-only role konnect/roles/readonly"
  cli write konnect/roles/readonly assigned_roles=- ttl=15m max_ttl=1h <<JSON
[{"role_name": "Viewer", "entity_type_name": "Control Planes",
  "entity_ids": ["*"], "entity_region": "$KONNECT_REGION"}]
JSON
  local creds lease prefix
  creds=$(cli read -format=json konnect/creds/readonly)
  lease=$(json 'd["lease_id"]' <<<"$creds")
  prefix=$(json 'd["data"]["token"][:5]' <<<"$creds")
  creds=""
  [[ "$prefix" == spat_ ]] || die "unexpected token from konnect/creds/readonly"
  echo "issued a ${prefix}… token on lease $lease"
  cli lease revoke -sync "$lease"

  if [[ "$SERVER" == bao ]]; then
    printf 'export BAO_ADDR=%q BAO_TOKEN=root\n' "http://127.0.0.1:$PORT" >"$STATE_DIR/env.sh"
  else
    printf 'export VAULT_ADDR=%q VAULT_TOKEN=root\n' "http://127.0.0.1:$PORT" >"$STATE_DIR/env.sh"
  fi
  BOOTSTRAPPED=1

  local run="$SERVER"
  [[ "$MODE" == container ]] && run="$ENGINE exec -it $CTR_NAME $SERVER"
  cat <<EOF

READY: $SERVER ($MODE) on http://127.0.0.1:$PORT with $PLUGIN at konnect/
  source .dev/$SERVER/env.sh
  $run read konnect/creds/readonly
Tear down (needs KONNECT_TOKEN to delete $ADMIN_SA_NAME):
  make dev-down SERVER=$SERVER
EOF
}

"$ACTION"
