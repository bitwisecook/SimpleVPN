#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
source "$repo/Tools/lib/macos-architectures.sh"
select_macos_arch "${1:?expected architecture}"
version=1.11.1
digest=683fed08a844ad012196381e40badf80c0bbe4962959761416d41c9e67d77ec7
archive="$repo/build/lz4-$version.tar.gz"
prefix="$repo/build/pinned-lz4-$macos_arch"
receipt="$digest $macos_arch $(xcrun --show-sdk-build-version) $(shasum -a 256 < "$0")"
if [[ -f "$prefix/lib/liblz4.a" && -f "$prefix/.simplevpn-build" &&
      "$(cat "$prefix/.simplevpn-build")" == "$receipt" ]]; then
    exit 0
fi
mkdir -p "$repo/build"
if [[ ! -f "$archive" ]]; then
    curl -fsSL --retry 3 "https://github.com/lz4/lz4/archive/refs/tags/v$version.tar.gz" -o "$archive.tmp"
    mv "$archive.tmp" "$archive"
fi
echo "$digest  $archive" | shasum -a 256 -c -
work="$(mktemp -d "$repo/build/lz4-$macos_arch.XXXXXX")"
trap 'rm -rf "$work"' EXIT
tar -xf "$archive" -C "$work" --strip-components=1
flags="-O2 -arch $macos_arch -mmacosx-version-min=26.0"
make -C "$work/lib" -j"${BUILD_JOBS:-8}" BUILD_SHARED=no CFLAGS="$flags" PREFIX="$prefix" install
printf '%s\n' "$receipt" > "$prefix/.simplevpn-build"
