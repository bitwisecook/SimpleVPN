#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="${HOME}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
source "$repo/Tools/routing-rust-paths.sh" "$repo"
source "$repo/Tools/lib/macos-architectures.sh"
export MACOSX_DEPLOYMENT_TARGET=26.0
# Cargo discovers the crate's vendored registry config from its working directory.
cd "$repo/Tools/RoutingLSP"
target_dir="${PROJECT_TEMP_DIR:-$repo/build}/routing-lsp-cargo"
mkdir -p "${BUILT_PRODUCTS_DIR:?}"
slices=()
for architecture in ${ARCHS:-$(uname -m)}; do
    select_macos_arch "$architecture"
    cargo clippy --all-targets --locked --offline --release --target "$macos_rust_target" --target-dir "$target_dir" -- -D warnings
    cargo build --locked --offline --release --target "$macos_rust_target" --target-dir "$target_dir" --bin routing-lsp
    slices+=("$target_dir/$macos_rust_target/release/routing-lsp")
done
merge_macos_slices "$BUILT_PRODUCTS_DIR/routing-lsp" "${slices[@]}"
