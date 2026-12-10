#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
# The OpenSSH 10.6p2 tarball was verified with the upstream release signature.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
version=10.6p2
digest=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b
source "$repo/Tools/lib/macos-architectures.sh"
build_root="$repo/build/openssh-client"
if [[ $# == 0 ]]; then
    slices=()
    for architecture in ${ARCHS:-arm64 x86_64}; do
        "$0" "$architecture"
        slices+=("$build_root/$architecture/ssh")
    done
    mkdir -p "$repo/Vendor/openssh/bin"
    merge_macos_slices "$repo/Vendor/openssh/bin/ssh" "${slices[@]}"
    exit 0
fi
select_macos_arch "$1"
work="$build_root/$macos_arch"
crypto="$repo/build/pinned-openssl-$macos_arch"
archive="${OPENSSH_TARBALL:-$build_root/openssh-$version.tar.gz}"
mkdir -p "$work"
"$repo/Tools/build-openssl.sh" "$macos_arch"
if [[ ! -f "$archive" ]]; then
    curl --fail --location --retry 3 "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$version.tar.gz" -o "$work/download.tmp"
    mv "$work/download.tmp" "$archive"
fi
echo "$digest  $archive" | shasum -a 256 -c -
receipt="$(shasum -a 256 "$repo/Tools/OpenSSH/supervised-listeners.patch" "$0" "$crypto/.simplevpn-build") $(xcrun --show-sdk-build-version) $digest"
if [[ ! -x "$work/ssh" || ! -f "$work/configured" || "$(cat "$work/configured")" != "$receipt" ]]; then
    src="$(mktemp -d "$work/build.XXXXXX")"
    tar -xzf "$archive" --strip-components=1 -C "$src"
    cd "$src"
    patch -p1 < "$repo/Tools/OpenSSH/supervised-listeners.patch"
    # Only ssh is bundled. Built-in FIDO2 detection affects the separately
    # built ssh-sk-helper. Keep its selection independent of the host's Homebrew.
    CC=/usr/bin/clang KRB5CONF=/usr/bin/krb5-config CFLAGS="-O2 -g0 -arch $macos_arch -mmacosx-version-min=26.0" \
        CPPFLAGS="-I$crypto/include" LDFLAGS="-arch $macos_arch -mmacosx-version-min=26.0 -L$crypto/lib -framework GSS" \
        ./configure --build="$(uname -m)-apple-darwin" --host="$macos_arch-apple-darwin" \
        --with-ssl-dir="$crypto" --with-kerberos5 --without-security-key-builtin --sysconfdir=/etc/ssh --with-default-path=/usr/bin:/bin
    make -j8 ssh
    install -m 755 ssh "$work/ssh"
    printf '%s' "$receipt" > "$work/configured"
fi
