#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build a macOS .dmg bundle for vaultwire-client.
set -euo pipefail

VERSION="${1:?Usage: $0 <version> <arch> <binary_path> <out_dir>}"
ARCH="${2:?Usage: $0 <version> <arch> <binary_path> <out_dir>}"
BINARY="${3:?Usage: $0 <version> <arch> <binary_path> <out_dir>}"
OUT_DIR="${4:?Usage: $0 <version> <arch> <binary_path> <out_dir>}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

APP_DIR="${STAGE_DIR}/Vaultwire.app"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources" "${OUT_DIR}"

cp "${BINARY}" "${APP_DIR}/Contents/MacOS/vaultwire-client"
chmod +x "${APP_DIR}/Contents/MacOS/vaultwire-client"
cp "${REPO_ROOT}/assets/vaultwire.icns" "${APP_DIR}/Contents/Resources/vaultwire.icns"
sed "s/__VERSION__/${VERSION}/g" "${SCRIPT_DIR}/Info.plist" > "${APP_DIR}/Contents/Info.plist"
ln -s /Applications "${STAGE_DIR}/Applications"

DMG_NAME="vaultwire-client-${VERSION}-${ARCH}.dmg"
hdiutil create \
  -volname "Vaultwire ${VERSION}" \
  -srcfolder "${STAGE_DIR}" \
  -ov \
  -format UDZO \
  "${OUT_DIR}/${DMG_NAME}"

echo "Built ${OUT_DIR}/${DMG_NAME}"
