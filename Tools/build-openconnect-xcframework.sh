#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
# Build OpenConnectEngine.xcframework — libopenconnect (OpenSSL backend) statically
# linked with its deps for macOS — so the SSL-VPN engines (Fortinet / F5 APM /
# AnyConnect / GlobalProtect) run in-process instead of shelling out to `openconnect`.
#
# Outputs (gitignored, regenerate any time):
#   Vendor/OpenConnectEngine.xcframework   — link into the OpenConnect provider target
#   Vendor/openconnect-include/            — openconnect.h for the bridge
#
# Homebrew deps (auto-installed): autoconf automake libtool pkgconf.
# OpenSSL is built from verified source by build-openssl.sh.
# libxml2 + zlib + iconv are macOS *system* libraries — linked at app-link time
# (-lxml2 -lz -liconv), not vendored (Homebrew ships no static libxml2.a, and the
# system one is always present and notarization-safe).
set -euo pipefail

PIN=v9.21                 # openconnect release tag — bump deliberately
# Pin OpenSSL too. Three engines (this, OpenVPN, SSH) each statically bundle
# OpenSSL and all three are linked into the same binaries; if two builds pick up
# different OpenSSL point releases, the linker can resolve one engine's calls
# against another's OpenSSL → ABI skew / corruption. Keep this constant IDENTICAL
# across build-openvpn3 / build-openconnect / build-libssh, and bump all three
# together. The guard below fails loudly if Homebrew drifts from the pin.
OPENSSL_PIN="4.1.1"
MIN=26.0

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$REPO/build/openconnect-src"
VENDOR="$REPO/Vendor"
source "$REPO/Tools/lib/macos-architectures.sh"
if [[ $# == 0 ]]; then
  slices=()
  for architecture in ${ARCHS:-arm64 x86_64}; do
    "$0" "$architecture"
    slices+=("$REPO/build/openconnect-$architecture/libOpenConnectEngine.a")
  done
  package_macos_engine OpenConnectEngine "$VENDOR/OpenConnectEngine.xcframework" "${slices[@]}"
  exit 0
fi
select_macos_arch "$1"
ARCH="$macos_arch"
BUILD="$REPO/build/openconnect-$ARCH"

echo "==> Homebrew deps"
for f in autoconf automake libtool pkgconf; do
  brew list "$f" >/dev/null 2>&1 || brew install "$f"
done
# Use deployment-compatible static libraries on hosts with newer Homebrew bottles.
O3="${OPENSSL_ROOT_DIR:-$REPO/build/pinned-openssl-$ARCH}"
if [ -z "${OPENSSL_ROOT_DIR:-}" ]; then
  "$REPO/Tools/build-openssl.sh" "$ARCH"
fi
LZ4="${LZ4_ROOT_DIR:-$REPO/build/pinned-lz4-$ARCH}"
if [ -z "${LZ4_ROOT_DIR:-}" ]; then
  "$REPO/Tools/build-lz4.sh" "$ARCH"
fi
SDK="$(xcrun --show-sdk-path)"   # system libxml2 headers live here

# Enforce the OpenSSL pin so this build is reproducible and stays byte-aligned
# with the other two engine builds (see OPENSSL_PIN above).
have_ssl="$(awk -F'"' '/OPENSSL_VERSION_STR / {print $2; exit}' "$O3/include/openssl/opensslv.h")"
if [ "$have_ssl" != "$OPENSSL_PIN" ]; then
  echo "FATAL: OpenSSL is ${have_ssl:-missing} but the pin is $OPENSSL_PIN."
  echo "       Run Tools/build-openssl.sh, then rebuild all three engines."
  exit 1
fi

# lz4 is statically linked into this engine as well, so it is pinned on the same
# policy as OpenSSL (see build-openvpn3-xcframework.sh's BREW_PINS block): a
# `brew upgrade` between two rebuilds must not change the shipped binary quietly.
LZ4_PIN="1.11.1"
have_lz4="$(awk '/^Version:/ {print $2; exit}' "$LZ4/lib/pkgconfig/liblz4.pc")"
if [ "$have_lz4" != "$LZ4_PIN" ]; then
  echo "FATAL: lz4 is ${have_lz4:-not installed} but the pin is $LZ4_PIN."
  echo "       Align the dependency version or bump LZ4_PIN here and in build-openvpn3-xcframework.sh's"
  echo "       BREW_PINS, then rebuild both engines."
  exit 1
fi

echo "==> openconnect @ $PIN"
if [ ! -d "$WORK/.git" ]; then rm -rf "$WORK"; git clone https://gitlab.com/openconnect/openconnect.git "$WORK"; fi
git -C "$WORK" fetch --tags origin >/dev/null 2>&1 || true
git -C "$WORK" checkout -q "$PIN"
for patch_file in "$REPO/Tools/OpenConnect/member-guards.patch" "$REPO/Tools/OpenConnect/oncp-bounds.patch" "$REPO/Tools/OpenConnect/managed-routes.patch" "$REPO/Tools/OpenConnect/tls-minimum.patch"; do
  if ! git -C "$WORK" apply --reverse --check "$patch_file" 2>/dev/null; then
    git -C "$WORK" apply --check "$patch_file"
    git -C "$WORK" apply "$patch_file"
  fi
done

export PKG_CONFIG_PATH="$O3/lib/pkgconfig:$LZ4/lib/pkgconfig"
export CC="clang"
export CFLAGS="-arch $ARCH -mmacosx-version-min=$MIN -O2 -fvisibility=hidden -I$O3/include -I$LZ4/include -I$SDK/usr/include/libxml2"
export LDFLAGS="-arch $ARCH -L$O3/lib -L$LZ4/lib"
# Point openconnect's libxml2 detection at the SDK's system libxml2 (bypass pkg-config).
export LIBXML2_CFLAGS="-I$SDK/usr/include/libxml2"
export LIBXML2_LIBS="-lxml2"

echo "==> configure (static, OpenSSL backend, system libxml2, CLI extras off)"
cd "$WORK"
if [[ -f Makefile ]]; then make distclean; fi
# Recreate Automake's auxiliary links too: a Homebrew tool upgrade can leave
# configure executable while compile/install-sh/config.* point at a removed keg.
if [ ! -x ./configure ] || [ ! -f compile ] || [ ! -f missing ] \
   || [ ! -f install-sh ] || [ ! -f config.guess ] || [ ! -f config.sub ]; then
  ./autogen.sh
fi
./configure \
  --build="$(uname -m)-apple-darwin" --host="$ARCH-apple-darwin" \
  --with-openssl --without-gnutls \
  --enable-static --disable-shared \
  --without-libpcsclite --without-stoken --without-libpskc \
  --without-gssapi --without-libproxy --without-java \
  --disable-nls --with-vpnc-script=/etc/vpnc/vpnc-script
# Note: the baked vpnc-script path does not exist in the sandboxed system
# extension, but it is never invoked — OpenConnectBridge drives the tun via
# openconnect_setup_tun_fd + openconnect_get_ip_info and applies all routes/DNS
# through NEPacketTunnelNetworkSettings, so the library's OS-integration script
# path is never taken. The value is only a build-time configure requirement.

echo "==> build libopenconnect"
make -j"$(sysctl -n hw.ncpu)" libopenconnect.la

echo "==> merge static lib (openconnect + OpenSSL + lz4; libxml2/z/iconv are system)"
rm -rf "$BUILD"; mkdir -p "$BUILD"
# Capture stderr and check libtool's own exit status — do NOT pipe to grep with a
# trailing `|| true`, which would swallow a real merge failure and ship an empty
# or incomplete archive that only errors much later at app-link.
if ! libtool -static -o "$BUILD/libOpenConnectEngine.a" \
  "$WORK/.libs/libopenconnect.a" \
  "$O3/lib/libssl.a" "$O3/lib/libcrypto.a" \
  "$LZ4/lib/liblz4.a" 2> "$BUILD/libtool.err"; then
  cat "$BUILD/libtool.err"; echo "FATAL: libtool merge failed"; exit 1
fi
grep -v 'has no symbols' "$BUILD/libtool.err" >&2 || true

echo "==> smoke-test: required symbols present in the merged archive"
# NOTE: grep -c, not grep -q. Under `set -o pipefail`, grep -q exits on the first match
# and closes the pipe, nm dies of SIGPIPE, and the whole pipeline reports failure — so a
# PASSING smoke test reads as FATAL. grep -c consumes all input, so nm exits cleanly.
if ! nm "$BUILD/libOpenConnectEngine.a" 2>/dev/null | grep -c '_openconnect_vpninfo_new' >/dev/null; then
  echo "FATAL: libopenconnect symbols missing — the merge produced an incomplete archive."; exit 1
fi

echo "==> vendor headers"
rm -rf "$VENDOR/openconnect-include"; mkdir -p "$VENDOR/openconnect-include"
cp "$WORK/openconnect.h" "$VENDOR/openconnect-include/"

echo "==> built $ARCH libOpenConnectEngine.a"
echo "    (app/provider must also link -lz -liconv and Security/CoreFoundation)"
