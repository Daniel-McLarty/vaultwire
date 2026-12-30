#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build a universal Linux .AppImage for vaultwire-client.
set -euo pipefail

VERSION="${1:?Usage: $0 <version> <binary_path> <out_dir>}"
BINARY="${2:?Usage: $0 <version> <binary_path> <out_dir>}"
OUT_DIR="${3:?Usage: $0 <version> <binary_path> <out_dir>}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

APPDIR="${STAGE_DIR}/Vaultwire.AppDir"
mkdir -p "${APPDIR}/usr/bin" \
         "${APPDIR}/usr/share/applications" \
         "${APPDIR}/usr/share/icons/hicolor/512x512/apps" \
         "${OUT_DIR}"

cp "${BINARY}" "${APPDIR}/usr/bin/vaultwire-client"
chmod +x "${APPDIR}/usr/bin/vaultwire-client"
cp "${SCRIPT_DIR}/vaultwire-client.desktop" "${APPDIR}/vaultwire-client.desktop"
cp "${SCRIPT_DIR}/vaultwire-client.desktop" "${APPDIR}/usr/share/applications/vaultwire-client.desktop"
cp "${REPO_ROOT}/assets/vaultwire.png" "${APPDIR}/vaultwire.png"
cp "${REPO_ROOT}/assets/vaultwire.png" "${APPDIR}/usr/share/icons/hicolor/512x512/apps/vaultwire.png"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "${HERE}/usr/bin/vaultwire-client" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

OUT_FILE="${OUT_DIR}/vaultwire-client-${VERSION}-x86_64.AppImage"
ARCH=x86_64 appimagetool --no-appstream "${APPDIR}" "${OUT_FILE}"
echo "Built ${OUT_FILE}"
