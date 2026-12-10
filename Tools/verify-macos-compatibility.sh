#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
# Inspect the app, provider, Sparkle framework and every embedded helper.
set -euo pipefail
app="${1:?usage: verify-macos-compatibility.sh /path/to/SimpleVPN.app}"
plist="$app/Contents/Info.plist"
minimum="$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$plist")"
if [[ "$minimum" != 26.0 ]]; then
    echo "error: $plist requires macOS $minimum, expected 26.0" >&2
    exit 1
fi
count=0
while IFS= read -r -d '' binary; do
    case "$(/usr/bin/file -b "$binary")" in
        Mach-O*) ;;
        *) continue ;;
    esac
    architectures="$(xcrun lipo -archs "$binary")"
    for architecture in arm64 x86_64; do
        case " $architectures " in
            *" $architecture "*) ;;
            *) echo "error: $binary is missing the $architecture slice" >&2; exit 1 ;;
        esac
        if ! xcrun vtool -arch "$architecture" -show-build "$binary" | awk '
            /cmd LC_VERSION_MIN_MACOSX/ { legacy = 1 }
            $1 == "minos" || (legacy && $1 == "version") {
                split($2, v, ".");
                if (v[1] > 26 || (v[1] == 26 && (v[2] > 0 || v[3] > 0))) exit 1;
                found = 1;
            }
            END { if (!found) exit 1 }
        '; then
            echo "error: $binary ($architecture) is missing a compatible macOS deployment target" >&2
            exit 1
        fi
    done
    count=$((count + 1))
done < <(/usr/bin/find "$app/Contents" -type f -print0)
if [[ "$count" == 0 ]]; then
    echo "error: no Mach-O binaries found inside $app" >&2
    exit 1
fi
echo "Verified macOS 26.0 compatibility metadata for $count universal Mach-O files."
