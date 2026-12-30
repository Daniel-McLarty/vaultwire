#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build an Arch Linux .pkg.tar.zst package for vaultwire-client.
set -euo pipefail

VERSION="${1:?Usage: $0 <version> <binary_path> <out_dir>}"
BINARY="${2:?Usage: $0 <version> <binary_path> <out_dir>}"
OUT_DIR="${3:?Usage: $0 <version> <binary_path> <out_dir>}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

mkdir -p "${OUT_DIR}"
cp "${BINARY}" "${STAGE_DIR}/vaultwire-client"
cp "${SCRIPT_DIR}/vaultwire-client.desktop" "${STAGE_DIR}/vaultwire-client.desktop"
cp "${REPO_ROOT}/assets/vaultwire.png" "${STAGE_DIR}/vaultwire.png"
cp "${REPO_ROOT}/assets/vaultwire.svg" "${STAGE_DIR}/vaultwire.svg"
cp "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/LICENSE"
sed "s/__VERSION__/${VERSION}/g" "${SCRIPT_DIR}/arch/PKGBUILD" > "${STAGE_DIR}/PKGBUILD"

(cd "${STAGE_DIR}" && makepkg -f --noconfirm --nodeps)
cp "${STAGE_DIR}"/vaultwire-client-"${VERSION}"-1-x86_64.pkg.tar.zst "${OUT_DIR}/"
echo "Built ${OUT_DIR}/vaultwire-client-${VERSION}-1-x86_64.pkg.tar.zst"
