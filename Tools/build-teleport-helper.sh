#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
# One-shot pairing tool. The same protocol package is linked into libtsengine;
# the app-side helper does not link or run a second WireGuard implementation.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${BUILT_PRODUCTS_DIR:-$REPO/Vendor/tailscale-engine}/teleport-pair"
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
cd "$REPO/Vendor/tailscale-engine/src"
mkdir -p "$(dirname "$OUT")"
source "$REPO/Tools/lib/macos-architectures.sh"
export MACOSX_DEPLOYMENT_TARGET=26.0
staging="$(mktemp -d "$(dirname "$OUT")/.teleport-pair.XXXXXX")"
trap 'rm -rf "$staging"' EXIT
slices=()
for architecture in ${ARCHS:-$(uname -m)}; do
    select_macos_arch "$architecture"
    CGO_ENABLED=0 GOOS=darwin GOARCH="$macos_go_arch" go build -trimpath -o "$staging/$architecture" ./cmd/teleport-pair
    slices+=("$staging/$architecture")
done
merge_macos_slices "$OUT" "${slices[@]}"
