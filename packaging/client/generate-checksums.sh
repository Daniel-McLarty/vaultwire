#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Generate SHA256SUMS.txt and individual .sha256 sidecar files for all release artifacts.
set -euo pipefail

ARTIFACTS_DIR="${1:?Usage: $0 <artifacts_dir>}"
cd "${ARTIFACTS_DIR}"

rm -f SHA256SUMS.txt ./*.sha256

shopt -s nullglob
FILES=()
for f in *; do
  case "${f}" in
    SHA256SUMS.txt|*.sha256) continue ;;
    *) [ -f "${f}" ] && FILES+=("${f}") ;;
  esac
done

if [ "${#FILES[@]}" -eq 0 ]; then
  echo "No artifacts found in ${ARTIFACTS_DIR}" >&2
  exit 1
fi

IFS=$'\n' SORTED=($(printf '%s\n' "${FILES[@]}" | sort))
unset IFS

for f in "${SORTED[@]}"; do
  sha256sum "${f}" | tee "${f}.sha256" >> SHA256SUMS.txt
done

echo "Generated SHA256SUMS.txt and ${#SORTED[@]} .sha256 sidecar files."
