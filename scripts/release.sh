#!/usr/bin/env bash
# Build release archives for every supported platform into dist/.
#
#   scripts/release.sh v1.2.3
#
# For each platform it writes:
#   vault-plugin-secrets-konnect_<version>_<os>_<arch>.zip   (binary inside)
# and, for all platforms together:
#   SHA256SUMS          checksums of the zip files (to verify downloads)
#   PLUGIN_SHA256SUMS   checksums of the binaries  (for `plugin register -sha256`)
#
# The release workflow runs this script; it works the same locally.
set -euo pipefail

VERSION="${1:?usage: $0 vX.Y.Z}"
# Vault and OpenBao refuse plugins whose version is not semver.
if ! [[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "version $VERSION is not semver (vX.Y.Z)" >&2
  exit 1
fi

PLUGIN=vault-plugin-secrets-konnect
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
PLATFORMS=(linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64)

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

rm -rf "$DIST"
mkdir -p "$DIST"
: >"$DIST/PLUGIN_SHA256SUMS"

for p in "${PLATFORMS[@]}"; do
  os="${p%/*}" arch="${p#*/}"
  ext=""; [[ "$os" == windows ]] && ext=".exe"
  stage="$(mktemp -d)"
  make -s -C "$ROOT" build GOOS="$os" GOARCH="$arch" VERSION="$VERSION" >/dev/null
  mv "$ROOT/bin/$PLUGIN" "$stage/$PLUGIN$ext"

  # Plugin catalogs pin the binary's own hash, not the archive's.
  (cd "$stage" && echo "$(sha256 "$PLUGIN$ext" | cut -d' ' -f1)  ${os}_${arch}/$PLUGIN$ext") >>"$DIST/PLUGIN_SHA256SUMS"

  cp "$ROOT/LICENSE" "$ROOT/README.md" "$stage/"
  archive="${PLUGIN}_${VERSION}_${os}_${arch}.zip"
  # -X drops extra file attributes so archives are the same on every machine.
  (cd "$stage" && zip -q -X "$DIST/$archive" "$PLUGIN$ext" LICENSE README.md)
  rm -rf "$stage"
  echo "built $archive"
done

(cd "$DIST" && sha256 ./*.zip | sed 's# \./# #' >SHA256SUMS)
echo
cat "$DIST/PLUGIN_SHA256SUMS"
