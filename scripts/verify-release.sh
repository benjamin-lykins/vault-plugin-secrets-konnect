#!/usr/bin/env bash
# Check that a built release really installs: take the Linux binary out of
# its zip in dist/, register it in a containerised Vault or OpenBao with the
# hash from PLUGIN_SHA256SUMS and the release version, and enable it.
#
#   scripts/verify-release.sh v1.2.3 bao|vault
#
# Uses podman or docker (CONTAINER_CLI).
set -euo pipefail

VERSION="${1:?usage: $0 vX.Y.Z bao|vault}"
SERVER="${2:?usage: $0 vX.Y.Z bao|vault}"
PLUGIN=vault-plugin-secrets-konnect
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
ARCH="$(go env GOARCH)"
ENGINE="${CONTAINER_CLI:-$(command -v podman || command -v docker || true)}"
[[ -n "$ENGINE" ]] || { echo "need podman or docker" >&2; exit 1; }
CTR="konnect-plugin-verify-$SERVER"
WORK="$(mktemp -d)"
trap '"$ENGINE" rm -f "$CTR" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

mkdir -p "$WORK/plugins"
unzip -q "$DIST/${PLUGIN}_${VERSION}_linux_${ARCH}.zip" "$PLUGIN" -d "$WORK/plugins"
chmod 755 "$WORK/plugins" "$WORK/plugins/$PLUGIN"
SHA="$(awk -v p="linux_${ARCH}/$PLUGIN" '$2 == p {print $1}' "$DIST/PLUGIN_SHA256SUMS")"
[[ -n "$SHA" ]] || { echo "no PLUGIN_SHA256SUMS entry for linux_${ARCH}" >&2; exit 1; }

if [[ "$SERVER" == bao ]]; then
  IMAGE="${BAO_IMAGE:-quay.io/openbao/openbao:latest}"
  ENV=(-e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=root)
else
  IMAGE="${VAULT_IMAGE:-docker.io/hashicorp/vault:latest}"
  ENV=(-e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root)
fi
"$ENGINE" rm -f "$CTR" >/dev/null 2>&1 || true
# A plugin directory is needed to run external plugins, but nothing is
# auto-registered from it here: the register step below is what's tested.
"$ENGINE" run -d --name "$CTR" -v "$WORK/plugins:/plugins:ro" "${ENV[@]}" "$IMAGE" \
  sh -c "printf 'plugin_directory = \"/plugins\"\n' >/tmp/p.hcl && exec $SERVER server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200 -config=/tmp/p.hcl" >/dev/null
cli() { "$ENGINE" exec "$CTR" "$SERVER" "$@"; }
for _ in $(seq 1 75); do cli status >/dev/null 2>&1 && break; sleep 0.2; done
cli status >/dev/null || { "$ENGINE" logs "$CTR"; exit 1; }

cli plugin register -sha256="$SHA" -version="$VERSION" secret "$PLUGIN"
cli secrets enable -path=konnect -plugin-version="$VERSION" "$PLUGIN"
RUNNING="$(cli read -field=running_plugin_version sys/mounts/konnect)"
[[ "$RUNNING" == "$VERSION" ]] || { echo "running version is $RUNNING, want $VERSION" >&2; exit 1; }
echo "PASS: $SERVER installed the released linux_${ARCH} binary at $RUNNING with the published sha256"
