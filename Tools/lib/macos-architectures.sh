# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only

# Thin native builds share the macOS 26 baseline used by the Xcode targets.
select_macos_arch() {
    case "$1" in
        arm64)
            macos_go_arch=arm64
            macos_rust_target=aarch64-apple-darwin
            macos_openssl_target=darwin64-arm64-cc
            ;;
        x86_64)
            macos_go_arch=amd64
            macos_rust_target=x86_64-apple-darwin
            macos_openssl_target=darwin64-x86_64-cc
            ;;
        *)
            echo "error: unsupported macOS architecture: $1" >&2
            return 1
            ;;
    esac
    macos_arch="$1"
}

merge_macos_slices() {
    local output="$1"
    shift
    local temporary
    temporary="$(mktemp "$output.XXXXXX")" || return
    if [[ $# == 1 ]]; then
        if ! cp -p "$1" "$temporary"; then
            rm -f "$temporary"
            return 1
        fi
    elif ! xcrun lipo -create "$@" -output "$temporary" ||
         ! chmod "$(stat -f '%Lp' "$1")" "$temporary"; then
        rm -f "$temporary"
        return 1
    fi
    if cmp -s "$temporary" "$output"; then
        rm -f "$temporary"
    else
        mv -f "$temporary" "$output"
    fi
}

package_macos_engine() {
    local name="$1" output="$2"
    shift 2
    local stage
    stage="$(mktemp -d "$(dirname "$output")/.engine.XXXXXX")"
    if ! merge_macos_slices "$stage/lib$name.a" "$@" ||
       ! xcodebuild -create-xcframework -library "$stage/lib$name.a" -output "$stage/$name.xcframework"; then
        rm -rf "$stage"
        return 1
    fi
    rm -rf "$output"
    mv "$stage/$name.xcframework" "$output"
    rm -rf "$stage"
}
