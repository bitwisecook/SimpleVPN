#!/usr/bin/env bash
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
# Build SSHEngine.xcframework — libssh (OpenSSL crypto backend) statically linked
# for macOS — so SSH tunnels (SOCKS / port-forwards / net-tunnel) run in-process
# instead of shelling out to /usr/bin/ssh. (Replaced libssh2 in a straight cutover:
# libssh brings GSSAPI sign-in, post-quantum kex and a maintained known-hosts API.)
#
# Outputs (gitignored, regenerate any time):
#   Vendor/SSHEngine.xcframework   — link into the SSH engine
#   Vendor/libssh-include/         — libssh public headers for the bridge
#
# Homebrew deps (auto-installed): cmake pkgconf. OpenSSL is built by build-openssl.sh.
# zlib is a system library
# (-lz); GSSAPI comes from the macOS SDK (MIT-shim headers + libgssapi_krb5.tbd → GSS
# framework), so the app links -lgssapi_krb5 — see project.yml.
#
# FIDO2 (hardware security keys as KEY FILES): WITH_FIDO2=ON compiles pki_sk.c +
# sk_usbhid.c, which is what makes an `sk-ssh-ed25519@openssh.com` /
# `sk-ecdsa-sha2-nistp256@openssh.com` private-key FILE usable. Without it only
# agent-held security keys work (the agent does the touch). We build libfido2
# and libcbor statically from verified source and merge them with OpenSSL. The app/extension must link IOKit + CoreFoundation for the USB HID
# transport (see project.yml).
set -euo pipefail

PIN=0.12.2                # libssh release — bump deliberately (update SHA256 with it)
# The release tarball's SHA-256. libssh is fetched over HTTPS as a tarball (no git
# tag to pin), so the hash IS the pin — a mismatch means a different artifact, and
# the build must stop rather than compile it.
TARBALL_SHA256="49560f677d96e3706a904ac2de1116e25f3680937d51e5c92198fcba4a1c1e9f"
# Keep IDENTICAL across all three engine scripts (see build-openconnect for why).
OPENSSL_PIN="4.1.1"
# libfido2 is statically linked into this engine.
FIDO2_PIN="1.17.0"
FIDO2_TARBALL_SHA256="ace062d14a482ff9325410ff63d06c8b5fe87e79ebc18dda07add2bc0188c77f"
# libcbor is a libfido2 dependency and Homebrew ships it dylib-only, so it is built
# STATIC from source here. Pinned by tag AND by the tarball's SHA-256, exactly like
# the libssh tarball above — the hash is the pin.
CBOR_PIN="v0.15.2"
CBOR_TARBALL_SHA256="e11834e757f856d28a4a576611cf6fc3c8cdbcc8be0398900bebe700dbf17008"
MIN=26.0

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$REPO/build/libssh-src"
VENDOR="$REPO/Vendor"
source "$REPO/Tools/lib/macos-architectures.sh"
if [[ $# == 0 ]]; then
  slices=()
  for architecture in ${ARCHS:-arm64 x86_64}; do
    "$0" "$architecture"
    slices+=("$REPO/build/libssh-$architecture/libSSHEngine.a")
  done
  package_macos_engine SSHEngine "$VENDOR/SSHEngine.xcframework" "${slices[@]}"
  exit 0
fi
select_macos_arch "$1"
ARCH="$macos_arch"
BUILD="$REPO/build/libssh-$ARCH"
TARBALL="$REPO/build/libssh-$PIN.tar.xz"
CBOR_WORK="$REPO/build/libcbor-src-$ARCH"
CBOR_BUILD="$REPO/build/libcbor-$ARCH"
CBOR_TARBALL="$REPO/build/libcbor-$CBOR_PIN.tar.gz"

echo "==> Homebrew deps"
for f in cmake pkgconf; do brew list "$f" >/dev/null 2>&1 || brew install "$f"; done
# Use deployment-compatible static libraries on hosts with newer Homebrew bottles.
O3="${OPENSSL_ROOT_DIR:-$REPO/build/pinned-openssl-$ARCH}"
if [ -z "${OPENSSL_ROOT_DIR:-}" ]; then
  "$REPO/Tools/build-openssl.sh" "$ARCH"
fi
FIDO2="${LIBFIDO2_ROOT_DIR:-$REPO/build/pinned-libfido2-$ARCH}"

have_ssl="$(awk -F'"' '/OPENSSL_VERSION_STR / {print $2; exit}' "$O3/include/openssl/opensslv.h")"
if [ "$have_ssl" != "$OPENSSL_PIN" ]; then
  echo "FATAL: OpenSSL is ${have_ssl:-missing} but the pin is $OPENSSL_PIN."
  echo "       Run Tools/build-openssl.sh, then rebuild all three engines."
  exit 1
fi

echo "==> libcbor @ $CBOR_PIN (static, from source — Homebrew is dylib-only)"
mkdir -p "$REPO/build"
if [ ! -f "$CBOR_TARBALL" ]; then
  curl -fsSL -o "$CBOR_TARBALL" "https://github.com/PJK/libcbor/archive/refs/tags/$CBOR_PIN.tar.gz"
fi
have_cbor_sha="$(shasum -a 256 "$CBOR_TARBALL" | awk '{print $1}')"
if [ "$have_cbor_sha" != "$CBOR_TARBALL_SHA256" ]; then
  echo "FATAL: libcbor-$CBOR_PIN.tar.gz SHA-256 is $have_cbor_sha, expected $CBOR_TARBALL_SHA256."
  echo "       Refusing to build an unverified tarball. Delete it and re-run, or update"
  echo "       the pin DELIBERATELY alongside the version bump."
  exit 1
fi
rm -rf "$CBOR_WORK" "$CBOR_BUILD"; mkdir -p "$CBOR_WORK"
tar -xf "$CBOR_TARBALL" -C "$CBOR_WORK" --strip-components=1
cmake -S "$CBOR_WORK" -B "$CBOR_BUILD" \
  -DCMAKE_OSX_ARCHITECTURES="$ARCH" \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$MIN" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$CBOR_BUILD/install" \
  -DBUILD_SHARED_LIBS=OFF \
  -DWITH_TESTS=OFF \
  -DWITH_EXAMPLES=OFF \
  -DCMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE=OFF >/dev/null
# ^ libcbor turns LTO on for Release builds, which emits LLVM-BITCODE members
# instead of Mach-O objects; `xcodebuild -create-xcframework` then refuses the
# merged archive ("Unknown header: 0xb17c0de"). Plain objects only here.
cmake --build "$CBOR_BUILD" --config Release -j"$(sysctl -n hw.ncpu)" >/dev/null
CBOR_LIB="$CBOR_BUILD/src/libcbor.a"
[ -f "$CBOR_LIB" ] || { echo "FATAL: static libcbor.a not produced"; exit 1; }

if [[ -z "${LIBFIDO2_ROOT_DIR:-}" ]]; then
  FIDO2_TARBALL="$REPO/build/libfido2-$FIDO2_PIN.tar.gz"
  if [[ ! -f "$FIDO2_TARBALL" ]]; then
    curl -fsSL -o "$FIDO2_TARBALL.tmp" "https://github.com/Yubico/libfido2/archive/refs/tags/$FIDO2_PIN.tar.gz"
    mv "$FIDO2_TARBALL.tmp" "$FIDO2_TARBALL"
  fi
  echo "$FIDO2_TARBALL_SHA256  $FIDO2_TARBALL" | shasum -a 256 -c -
  FIDO2_WORK="$REPO/build/libfido2-src-$ARCH"
  FIDO2_BUILD="$REPO/build/libfido2-$ARCH"
  rm -rf "$FIDO2_WORK" "$FIDO2_BUILD"
  mkdir -p "$FIDO2_WORK" "$FIDO2_BUILD/pkgconfig"
  tar -xf "$FIDO2_TARBALL" -C "$FIDO2_WORK" --strip-components=1
  # libfido2 discovers all three dependencies through pkg-config. Use the SDK's
  # zlib via -lz, leaving the Homebrew library search paths out of this build.
  cat > "$FIDO2_BUILD/pkgconfig/zlib.pc" <<'PKGCONFIG'
Name: zlib
Description: macOS system zlib
Version: 1.2.12
Libs: -lz
PKGCONFIG
  CBOR_PREFIX="$CBOR_BUILD/install"
  cmake --install "$CBOR_BUILD" >/dev/null
  PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$FIDO2_BUILD/pkgconfig:$CBOR_PREFIX/lib/pkgconfig:$O3/lib/pkgconfig" \
    cmake -S "$FIDO2_WORK" -B "$FIDO2_BUILD" \
      -DCMAKE_OSX_ARCHITECTURES="$ARCH" -DCMAKE_OSX_DEPLOYMENT_TARGET="$MIN" \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$FIDO2" -DPKG_CONFIG_USE_CMAKE_PREFIX_PATH=FALSE \
      -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTS=OFF -DBUILD_TOOLS=OFF \
      -DBUILD_EXAMPLES=OFF -DBUILD_MANPAGES=OFF
  cmake --build "$FIDO2_BUILD" --config Release -j "$(sysctl -n hw.ncpu || echo 8)"
  cmake --install "$FIDO2_BUILD"
fi

have_fido2="$(awk '/^Version:/ {print $2; exit}' "$FIDO2/lib/pkgconfig/libfido2.pc")"
if [[ "$have_fido2" != "$FIDO2_PIN" ]]; then
  echo "FATAL: libfido2 is ${have_fido2:-missing} at $FIDO2 but the pin is $FIDO2_PIN."
  exit 1
fi

# libfido2 must be the static archive: a dylib would need the hardened
# runtime relaxed and a copied library at install time, which this engine's whole
# static-linking design exists to avoid.
[ -f "$FIDO2/lib/libfido2.a" ] || {
  echo "FATAL: $FIDO2/lib/libfido2.a not found — libfido2 must provide a"
  echo "       static archive. A dylib-only libfido2 can't be"
  echo "       merged into SSHEngine.xcframework."; exit 1; }

echo "==> libssh @ $PIN (pinned tarball)"
mkdir -p "$REPO/build"
if [ ! -f "$TARBALL" ]; then
  curl -fsSL -o "$TARBALL" "https://www.libssh.org/files/${PIN%.*}/libssh-$PIN.tar.xz"
fi
have_sha="$(shasum -a 256 "$TARBALL" | awk '{print $1}')"
if [ "$have_sha" != "$TARBALL_SHA256" ]; then
  echo "FATAL: libssh-$PIN.tar.xz SHA-256 is $have_sha, expected $TARBALL_SHA256."
  echo "       Refusing to build an unverified tarball. Delete it and re-run, or"
  echo "       update the pin DELIBERATELY alongside the version bump."
  exit 1
fi
rm -rf "$WORK"; mkdir -p "$WORK"
tar -xf "$TARBALL" -C "$WORK" --strip-components=1

# Prefer P-384 + ML-KEM-1024 when both SSH peers implement it. Preserve the
# upstream list on builds without that group, and let explicit lists override it.
patch -d "$WORK" -p1 <<'PATCH'
--- a/src/kex.c
+++ b/src/kex.c
@@ -108,7 +108,7 @@
 #ifdef HAVE_MLKEM1024
-#define HYBRID_MLKEM "mlkem768x25519-sha256," \
-                     "mlkem768nistp256-sha256," \
-                     "mlkem1024nistp384-sha384,"
+#define HYBRID_MLKEM "mlkem1024nistp384-sha384," \
+                     "mlkem768x25519-sha256," \
+                     "mlkem768nistp256-sha256,"
 #else
 #define HYBRID_MLKEM "mlkem768x25519-sha256," \
                      "mlkem768nistp256-sha256,"
PATCH

# tun@openssh.com channel-open: OpenSSH's net-tunnel (-w) channel type. libssh has
# no public API for arbitrary channel types (its channel_open() is static), so a
# small wrapper is appended to channels.c where that function and the default
# window/packet constants are in scope. Payload per PROTOCOL of OpenSSH:
# tunnel-mode(uint32) + remote-unit(uint32). SSHBridge declares the prototype.
if ! grep -q libsshx_channel_open_tun "$WORK/src/channels.c"; then
cat >> "$WORK/src/channels.c" <<'EOF'

/* --- SimpleVPN addition (Tools/build-libssh-xcframework.sh appends this) ---
 * Open a tun@openssh.com channel (OpenSSH -w net-tunnel). tun_mode is
 * SSH_TUNMODE_POINTOPOINT(1)/ETHERNET(2); remote_unit is the server tun unit
 * or 0x7fffffff for "any". Reuses the file-local channel_open() above. */
__attribute__((visibility("default")))
int libsshx_channel_open_tun(ssh_channel channel, uint32_t tun_mode, uint32_t remote_unit);

int libsshx_channel_open_tun(ssh_channel channel,
                             uint32_t tun_mode,
                             uint32_t remote_unit)
{
    ssh_buffer payload = NULL;
    int rc;

    if (channel == NULL) {
        return SSH_ERROR;
    }
    payload = ssh_buffer_new();
    if (payload == NULL) {
        ssh_set_error_oom(channel->session);
        return SSH_ERROR;
    }
    rc = ssh_buffer_pack(payload, "dd", tun_mode, remote_unit);
    if (rc != SSH_OK) {
        ssh_set_error_oom(channel->session);
        SSH_BUFFER_FREE(payload);
        return SSH_ERROR;
    }
    rc = channel_open(channel,
                      "tun@openssh.com",
                      WINDOW_DEFAULT,
                      CHANNEL_MAX_PACKET,
                      payload);
    SSH_BUFFER_FREE(payload);
    return rc;
}

/* Packet boundaries must survive remote flow control. Called only on the
 * session queue. A nonblocking libssh write accepts the entire message when
 * both the channel window and negotiated remote packet size accommodate it.
 * OpenSSH counts four more bytes of local window for its datagram queue. */
__attribute__((visibility("default")))
int libsshx_channel_write_tun(ssh_channel c, const void *buf, uint32_t len);
int libsshx_channel_write_tun(ssh_channel c, const void *buf, uint32_t len)
{
    int rc;
    if (!c || len < 24 || len > 65539 || len + 4 > c->remote_maxpacket) {
        return SSH_ERROR;
    }
    if (len + 4 > c->remote_window) return 0;
    rc = ssh_channel_write(c, buf, len);
    if (rc == SSH_AGAIN) return 0;
    return rc > 0 && rc != (int)len ? SSH_ERROR : rc;
}

/* --- SimpleVPN addition ---
 * Session keepalive (OpenSSH ServerAliveInterval's message): a
 * "keepalive@openssh.com" global request with want_reply, so an idle tunnel
 * keeps NAT/firewall state alive AND a dead peer is detected. libssh's own
 * ssh_send_keepalive() lives in src/server.c, which WITH_SERVER=OFF does not
 * compile, and ssh_global_request() is not public API — so the wrapper lives
 * here for the same reason the tun one does. SSHBridge declares the prototype. */
__attribute__((visibility("default")))
int libsshx_send_keepalive(ssh_session session);

int libsshx_send_keepalive(ssh_session session)
{
    if (session == NULL) {
        return SSH_ERROR;
    }
    /* The peer answers with REQUEST_FAILURE (it is not a request anyone grants);
     * that round trip is the point. Its error code is not meaningful. */
    (void)ssh_global_request(session, "keepalive@openssh.com", NULL, 1);
    return SSH_OK;
}
EOF
fi

# Client library only: server, examples, tests, SFTP, pcap capture and the
# config-driven exec paths (ProxyCommand/match exec — a VPN app must never let a
# config file run commands) are all OFF. GSSAPI stays ON — that's a migration
# win over libssh2 (Kerberos single sign-on) and macOS provides it in the SDK.
echo "==> configure (static, OpenSSL backend, GSSAPI + FIDO2 on, server/examples/tests off)"
rm -rf "$BUILD"
# LIBFIDO2_LIBRARY is seeded so cmake's find_library can't prefer the dylib (its
# search suffixes put .dylib before .a on Apple) — a dylib here would defeat the
# whole static-linking design.
cmake -S "$WORK" -B "$BUILD" \
  -DCMAKE_OSX_ARCHITECTURES="$ARCH" \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$MIN" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DOPENSSL_ROOT_DIR="$O3" \
  -DWITH_GSSAPI=ON \
  -DWITH_FIDO2=ON \
  -DLIBFIDO2_ROOT_DIR="$FIDO2" \
  -DLIBFIDO2_INCLUDE_DIR="$FIDO2/include" \
  -DLIBFIDO2_LIBRARY="$FIDO2/lib/libfido2.a" \
  -DWITH_ZLIB=ON \
  -DWITH_SERVER=OFF \
  -DWITH_EXAMPLES=OFF \
  -DUNIT_TESTING=OFF \
  -DWITH_SFTP=OFF \
  -DWITH_PCAP=OFF \
  -DWITH_NACL=OFF \
  -DWITH_EXEC=OFF \
  | tee "$BUILD.cmake.log"

# ConfigureChecks silently flips WITH_GSSAPI off when the SDK lookup fails —
# that would ship an engine without Kerberos and nobody would notice until a
# gssapi-with-mic server refused everyone. Fail here instead.
if ! grep -q "GSSAPI support : ON" "$BUILD.cmake.log"; then
  echo "FATAL: cmake did not find GSSAPI (expected the macOS SDK's MIT shim:"
  echo "       /usr/bin/krb5-config + <gssapi/gssapi.h> + libgssapi_krb5.tbd)."
  exit 1
fi
# Same trap for FIDO2: a missing libfido2 is a WARNING in libssh's CMakeLists and
# HAVE_LIBFIDO2 silently goes OFF, which would ship an engine that cannot use an
# sk- key file at all — the exact gap this option exists to close.
if ! grep -q "With libfido2 (internal usb-hid support): ON" "$BUILD.cmake.log"; then
  echo "FATAL: cmake did not find libfido2, so sk-ssh-ed25519 / sk-ecdsa key FILES"
  echo "       would not work (agent-held keys still would). Expected the"
  echo "       static archive at $FIDO2/lib/libfido2.a with headers in $FIDO2/include."
  exit 1
fi
rm -f "$BUILD.cmake.log"

echo "==> build"
cmake --build "$BUILD" --config Release -j"$(sysctl -n hw.ncpu)"

LIB="$BUILD/src/libssh.a"
[ -f "$LIB" ] || LIB="$(find "$BUILD" -name 'libssh*.a' | head -1)"
[ -n "$LIB" ] && [ -f "$LIB" ] || { echo "ERROR: libssh static archive not found"; exit 1; }
echo "==> found $LIB"

echo "==> merge static lib (libssh + OpenSSL + libfido2 + libcbor; zlib/GSSAPI/IOKit are system)"
if ! libtool -static -o "$BUILD/libSSHEngine.a" \
  "$LIB" "$O3/lib/libssl.a" "$O3/lib/libcrypto.a" \
  "$FIDO2/lib/libfido2.a" "$CBOR_LIB" 2> "$BUILD/libtool.err"; then
  cat "$BUILD/libtool.err"; echo "FATAL: libtool merge failed"; exit 1
fi
grep -v 'has no symbols' "$BUILD/libtool.err" >&2 || true

echo "==> smoke-test: required symbols DEFINED in the merged archive"
# NOTE: grep -c, not grep -q. Under `set -o pipefail`, grep -q exits on the first match
# and closes the pipe, nm dies of SIGPIPE, and the whole pipeline reports failure — so a
# PASSING smoke test reads as FATAL. grep -c consumes all input, so nm exits cleanly.
NM="$BUILD/nm.symbols"
nm "$BUILD/libSSHEngine.a" 2>/dev/null > "$NM"
# DEFINED, not merely mentioned. A bare `grep _fido_dev_open` also matches the
# UNDEFINED reference (`U _fido_dev_open`) that libssh's own object files carry, and
# matches the archive-member header line `sk_usbhid.c.o:` for anything named after
# its file — so the check would pass on an archive with libfido2 MISSING, which is
# exactly the failure it exists to catch. Anchor on nm's address + `T` (external) or
# `t` (static — libssh's sk_usbhid entry points are file-static) instead.
#
# _pki_sk_enroll_key proves WITH_FIDO2 compiled the sk key paths;
# _ssh_sk_usbhid_load_resident_keys proves libfido2 itself was found (sk_usbhid.c is
# gated on HAVE_LIBFIDO2); _fido_dev_open proves the merged archive carries libfido2.
# Without them an sk- key FILE fails to authenticate and only agent-held security
# keys work — silently, which is the whole reason these are asserted.
# SimpleVPNTests/ControlPlane/SecurityKeySSHTests.swift re-checks the same symbols
# against the SHIPPED archive, so this can't be the only place that knows.
for sym in _ssh_new _ssh_connect _ssh_session_is_known_server _ssh_userauth_gssapi \
           _ssh_gssapi_set_creds _libsshx_channel_open_tun _libsshx_channel_write_tun _libsshx_send_keepalive \
           _pki_sk_enroll_key _ssh_sk_usbhid_load_resident_keys _fido_dev_open \
           _cbor_load; do
  if ! grep -cE "^[0-9a-f]+ [Tt] ${sym}\$" "$NM" >/dev/null; then
    echo "FATAL: $sym is not DEFINED in the merged archive."
    echo "       (found: $(grep -E "[ ]${sym}\$" "$NM" | head -3 | tr '\n' ';' || echo 'nothing'))"
    exit 1
  fi
done
# Straight-cutover sanity: no libssh2 can sneak back in through a stale build dir.
if grep -c '_libssh2_session_init_ex' "$NM" >/dev/null 2>&1; then
  echo "FATAL: libssh2 symbols found in the merged archive — stale build tree?"; exit 1
fi
rm -f "$NM"

echo "==> vendor headers (public API only; the bridge imports <libssh/libssh.h>)"
rm -rf "$VENDOR/libssh-include"; mkdir -p "$VENDOR/libssh-include/libssh"
cp "$WORK/include/libssh/libssh.h" "$WORK/include/libssh/callbacks.h" \
   "$WORK/include/libssh/legacy.h" "$VENDOR/libssh-include/libssh/"
# CMake writes the version'd header into the build tree.
find "$BUILD" -name 'libssh_version.h' -exec cp {} "$VENDOR/libssh-include/libssh/" \; 2>/dev/null || true
[ -f "$VENDOR/libssh-include/libssh/libssh_version.h" ] || {
  echo "FATAL: generated libssh_version.h not found"; exit 1; }

echo "==> built $ARCH libSSHEngine.a"
echo "    (link also -lz, -lgssapi_krb5, and IOKit + CoreFoundation for libfido2's USB HID)"
