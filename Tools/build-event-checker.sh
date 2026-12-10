#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
source "$REPO/Tools/lib/macos-architectures.sh"
mkdir -p "${BUILT_PRODUCTS_DIR:?}"
staging="$(mktemp -d "$BUILT_PRODUCTS_DIR/.routecheck.XXXXXX")"
trap 'rm -rf "$staging"' EXIT
slices=()
for architecture in ${ARCHS:-$(uname -m)}; do
    (
        source "$REPO/Tools/routing-native-env.sh" "$architecture"
        cd "$REPO/Vendor/proxy-engine/src"
        go build -tags routing_rust -trimpath -ldflags "$ROUTING_GO_LDFLAGS" -o "$staging/$architecture" ./cmd/routecheck
    )
    slices+=("$staging/$architecture")
done
merge_macos_slices "$BUILT_PRODUCTS_DIR/routecheck" "${slices[@]}"
