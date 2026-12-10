#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
# Build OpenVPNEngine.xcframework — the OpenVPN 3 client core (with TunBuilder), OpenSSL and lz4
# statically linked, for macOS — plus vendored headers the ObjC++ bridge needs.
#
# Outputs (gitignored, regenerate any time):
#   Vendor/OpenVPNEngine.xcframework   — link this into the PacketTunnel target
#   Vendor/openvpn3-include/           — headers for #include <client/ovpncli.hpp> in the bridge
#
# Requires Homebrew deps: asio fmt xxhash (auto-installed if missing).
# OpenSSL is built from verified source by build-openssl.sh.
set -euo pipefail

PIN=bf2607317d0f45658a51781e8d8ee21abe85f1ba   # openvpn3 revision (core 3.12) — bump deliberately
# Keep IDENTICAL across all three engine scripts (see build-openconnect for why:
# three statically-bundled OpenSSL copies land in one binary; version skew between
# them is a linker/ABI hazard). Bump all three together.
OPENSSL_PIN="4.1.1"
# The other inputs are compiled INTO the shipped engine too (asio,
# fmt and xxhash header-only, lz4 as a static archive), so a `brew upgrade`
# between two rebuilds changed the shipped binary and nothing said so. They are
# pinned on the same policy as OpenSSL — bump deliberately, never float — but
# separately, because unlike OpenSSL they exist in ONE engine and carry no
# cross-engine ABI hazard: this pin is about reproducibility, not corruption.
BREW_PINS="asio=1.38.2 fmt=12.2.1 xxhash=0.8.4 lz4=1.11.1"
MIN=26.0                                        # macOS deployment target

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$REPO/build/openvpn3-src"
VENDOR="$REPO/Vendor"
source "$REPO/Tools/lib/macos-architectures.sh"
if [[ $# == 0 ]]; then
  slices=()
  for architecture in ${ARCHS:-arm64 x86_64}; do
    "$0" "$architecture"
    slices+=("$REPO/build/openvpn3-engine-$architecture/libOpenVPNEngine.a")
  done
  package_macos_engine OpenVPNEngine "$VENDOR/OpenVPNEngine.xcframework" "${slices[@]}"
  exit 0
fi
select_macos_arch "$1"
ARCH="$macos_arch"
BUILD="$REPO/build/openvpn3-engine-$ARCH"

echo "==> Homebrew deps"
for f in asio fmt xxhash; do brew list "$f" >/dev/null 2>&1 || brew install "$f"; done
# Optional roots support static libraries built for macOS 26 when the host's
# Homebrew bottle targets a newer OS. Versions must still match the pins below.
O3="${OPENSSL_ROOT_DIR:-$REPO/build/pinned-openssl-$ARCH}"
if [ -z "${OPENSSL_ROOT_DIR:-}" ]; then
  "$REPO/Tools/build-openssl.sh" "$ARCH"
fi
LZ4="${LZ4_ROOT_DIR:-$REPO/build/pinned-lz4-$ARCH}"
if [ -z "${LZ4_ROOT_DIR:-}" ]; then
  "$REPO/Tools/build-lz4.sh" "$ARCH"
fi
BREW_INC="$(brew --prefix)/include"

have_ssl="$(awk -F'"' '/OPENSSL_VERSION_STR / {print $2; exit}' "$O3/include/openssl/opensslv.h")"
if [ "$have_ssl" != "$OPENSSL_PIN" ]; then
  echo "FATAL: OpenSSL is ${have_ssl:-missing} but the pin is $OPENSSL_PIN."
  echo "       Run Tools/build-openssl.sh, then rebuild all three engines."
  exit 1
fi

# …and the same guard for the four dependencies that are compiled into this engine.
for spec in $BREW_PINS; do
  f="${spec%%=*}"; want="${spec#*=}"
  if [ "$f" = lz4 ]; then
    have="$(awk '/^Version:/ {print $2; exit}' "$LZ4/lib/pkgconfig/liblz4.pc")"
  else
    have="$(brew list --versions "$f" 2>/dev/null | awk '{print $2}')"
  fi
  if [ "$have" != "$want" ]; then
    echo "FATAL: $f is ${have:-not installed} but the pin is $want."
    echo "       Align the dependency version or bump BREW_PINS in this script"
    echo "       and rebuild the engine — this input is compiled into the shipped binary."
    exit 1
  fi
done

echo "==> openvpn3 @ $PIN"
if [ ! -d "$WORK/.git" ]; then rm -rf "$WORK"; git clone https://github.com/OpenVPN/openvpn3.git "$WORK"; fi
git -C "$WORK" fetch --tags origin >/dev/null 2>&1 || true
git -C "$WORK" checkout -q "$PIN"

DEFS=(-DASIO_STANDALONE -DHAVE_LZ4 -DUSE_ASIO -DUSE_OPENSSL -DUSE_TUN_BUILDER -DFMT_HEADER_ONLY)
INC=(-I"$WORK" -isystem "$O3/include" -isystem "$LZ4/include" -isystem "$BREW_INC")
CXX=(clang++ -std=c++20 -arch "$ARCH" -mmacosx-version-min="$MIN" -fvisibility=hidden -O2 "${DEFS[@]}" "${INC[@]}")

# Only two TUs of openvpn3 are non-header-only for the pinned core; the rest is
# header-only. The smoke-test below fails the build if that assumption breaks on a
# future bump (a missing TU would otherwise surface as a cryptic app-link error,
# masked by the OpenSSL symbols already present in this archive).
echo "==> compile core TUs"
rm -rf "$BUILD"; mkdir -p "$BUILD/obj"
"${CXX[@]}" -c "$WORK/client/ovpncli.cpp"            -o "$BUILD/obj/ovpncli.o"
"${CXX[@]}" -c "$WORK/openvpn/crypto/data_epoch.cpp" -o "$BUILD/obj/data_epoch.o"

echo "==> merge static lib (core + OpenSSL + lz4)"
if ! libtool -static -o "$BUILD/libOpenVPNEngine.a" \
  "$BUILD"/obj/*.o "$O3/lib/libssl.a" "$O3/lib/libcrypto.a" "$LZ4/lib/liblz4.a" 2> "$BUILD/libtool.err"; then
  cat "$BUILD/libtool.err"; echo "FATAL: libtool merge failed"; exit 1
fi
grep -v 'has no symbols' "$BUILD/libtool.err" >&2 || true

echo "==> smoke-test: OpenVPN client entry point present"
# NOTE: grep -c, not grep -q. Under `set -o pipefail`, grep -q exits on the first match
# and closes the pipe, nm dies of SIGPIPE, and the whole pipeline reports failure — so a
# PASSING smoke test reads as FATAL. grep -c consumes all input, so nm exits cleanly.
if ! nm "$BUILD/libOpenVPNEngine.a" 2>/dev/null | grep -c 'OpenVPNClient' >/dev/null; then
  echo "FATAL: openvpn3 client symbols missing — a required TU may not be compiled for this pin."; exit 1
fi

echo "==> vendor headers for the bridge"
rm -rf "$VENDOR/openvpn3-include"; mkdir -p "$VENDOR/openvpn3-include"
cp -R "$WORK/openvpn" "$VENDOR/openvpn3-include/"
cp -R "$WORK/client"  "$VENDOR/openvpn3-include/"
cp -RL "$BREW_INC/asio" "$VENDOR/openvpn3-include/" 2>/dev/null || true      # -L: brew paths are symlinks into the Cellar
cp -L  "$BREW_INC/asio.hpp" "$VENDOR/openvpn3-include/" 2>/dev/null || true
cp -L "$LZ4/include/lz4.h" "$VENDOR/openvpn3-include/"
cp -RL "$O3/include/openssl" "$VENDOR/openvpn3-include/" 2>/dev/null || true
cp -RL "$BREW_INC/fmt" "$VENDOR/openvpn3-include/" 2>/dev/null || true
for h in xxhash.h xxh3.h; do cp -L "$BREW_INC/$h" "$VENDOR/openvpn3-include/" 2>/dev/null || true; done

echo "==> done. openvpn3 pin=$PIN"
echo "    $VENDOR/openvpn3-include/"
