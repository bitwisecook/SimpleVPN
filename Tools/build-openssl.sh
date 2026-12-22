#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
# Build one verified OpenSSL archive set for all three native engines, with the
# app's deployment target even when Homebrew bottles require a newer macOS.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PIN="$(awk -F'"' '/^OPENSSL_PIN=/{print $2; exit}' "$REPO/Tools/build-openvpn3-xcframework.sh")"
SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
source "$REPO/Tools/lib/macos-architectures.sh"
select_macos_arch "${1:-$(uname -m)}"
PREFIX="$REPO/build/pinned-openssl-$macos_arch"
WORK="$REPO/build/pinned-openssl-src-$macos_arch"
TARBALL="$REPO/build/openssl-$PIN.tar.gz"
for script in build-openconnect-xcframework.sh build-libssh-xcframework.sh; do
  other="$(awk -F'"' '/^OPENSSL_PIN=/{print $2; exit}' "$REPO/Tools/$script")"
  [ "$PIN" = "$other" ] || { echo "FATAL: OpenSSL pins disagree in $script" >&2; exit 1; }
done
# The receipt binds this installation to this script's source checksum, target
# and flags, rather than trusting an unrelated executable's version string.
RECEIPT="$PIN $SHA256 $macos_openssl_target macOS26.0 no-shared no-module $(shasum -a 256 < "$0")"
if [ -f "$PREFIX/.simplevpn-build" ] && [ "$(cat "$PREFIX/.simplevpn-build")" = "$RECEIPT" ] \
   && [ -f "$PREFIX/lib/libssl.a" ] && [ -f "$PREFIX/lib/libcrypto.a" ]; then
  echo "==> OpenSSL $PIN already built for macOS 26"
  exit 0
fi
mkdir -p "$REPO/build"
if [ ! -f "$TARBALL" ]; then
  curl -fL --retry 3 -o "$TARBALL.tmp" "https://github.com/openssl/openssl/releases/download/openssl-$PIN/openssl-$PIN.tar.gz"
  mv "$TARBALL.tmp" "$TARBALL"
fi
echo "$SHA256  $TARBALL" | shasum -a 256 -c -
rm -rf "$WORK"
mkdir -p "$WORK"
tar -xf "$TARBALL" -C "$WORK" --strip-components=1
cd "$WORK"
# Put the P-384 + ML-KEM-1024 hybrid in its own highest-priority TLS 1.3
# group tuple. Keep the existing key shares and classical groups available.
# A profile specifying its own TLS groups still supplies the complete list.
python3 - <<'PYTHON'
from pathlib import Path

source = Path("ssl/t1_lib.c")
text = source.read_text()
original = '"?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / "'
if text.count(original) != 1:
    raise SystemExit("Recheck the default TLS groups for the pinned OpenSSL release")
text = text.replace(original, '"?SecP384r1MLKEM1024 / " ' + original)
sigalgs = "    TLSEXT_SIGALG_mldsa65,\n    TLSEXT_SIGALG_mldsa87,"
if text.count(sigalgs) != 1:
    raise SystemExit("Recheck the default signature algorithms for the pinned OpenSSL release")
text = text.replace(sigalgs, "    TLSEXT_SIGALG_mldsa87,\n    TLSEXT_SIGALG_mldsa65,")
source.write_text(text)
PYTHON
./Configure $macos_openssl_target --prefix="$PREFIX" --libdir=lib \
  no-shared no-module -mmacosx-version-min=26.0
make -j"$(sysctl -n hw.ncpu)"
make install_sw
printf '%s\n' "$RECEIPT" > "$PREFIX/.simplevpn-build"
echo "==> OpenSSL $PIN installed at $PREFIX"
