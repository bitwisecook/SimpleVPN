# SimpleVPN

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="Docs/Assets/AppIcon-Dark.png">
  <img src="Docs/Assets/AppIcon.png" width="112" height="112" alt="SimpleVPN app icon">
</picture>

A native macOS OpenVPN client — SwiftUI, Swift 6 (strict concurrency), macOS Tahoe 26 or later on Intel and Apple silicon, built as a
Tunnelblick replacement. The tunnel runs in a Network Extension **system extension** driving the
[OpenVPN 3](https://github.com/OpenVPN/openvpn3) client core, so it installs like a normal app
(notarized, Developer ID) and shows up in System Settings ▸ VPN like a first-class citizen.

## Features

- Multiple VPN targets, imported from / exported to standard `.ovpn` files
- Username + password stored in the Keychain, per-connect one-time passcode (OTP) with a
  configurable credential template (default `{password}{otp}`)
- Live throughput graph (Swift Charts), uptime, reconnect count, and a connection-path
  diagram including pushed DNS and proxy/PAC
- Per-VPN logos and user-defined pastel labels
- Menu-bar quick connect/disconnect
- Liquid Glass UI following the Apple HIG

## Building

Build on an Apple silicon Mac with Xcode 27.2 or later, [XcodeGen](https://github.com/yonaskolb/XcodeGen),
Homebrew, Go 1.27.5 or later, and Rust 1.100.1 with Clippy and both the
`aarch64-apple-darwin` and `x86_64-apple-darwin` targets. The app, packet tunnel,
native engines and bundled tools build for both architectures.

```sh
./Tools/build-openvpn3-xcframework.sh   # one-time: builds Vendor/OpenVPNEngine.xcframework
./Tools/build-openconnect-xcframework.sh
./Tools/build-libssh-xcframework.sh
./Tools/build-strongswan.sh
./Tools/build-openssh-client.sh
./Tools/build-onepassword-sdk.sh        # Go: Vendor/onepassword-native/libopnative.a
./Tools/build-tailscale-engine.sh       # Go: Vendor/tailscale-engine/libtsengine.a
xcodegen generate                       # project.yml is the source of truth
xcodebuild -resolvePackageDependencies -project SimpleVPN.xcodeproj -scheme SimpleVPN
open SimpleVPN.xcodeproj
```

On Xcode 27, install the Metal compiler component with
`xcodebuild -downloadComponent MetalToolchain` before building the app.
The engine scripts build pinned OpenSSL, LZ4, libfido2 and libcbor from source
for macOS 26. Both slices of the app and bundled executables are checked before
release. Apple Intelligence setup suggestions require eligible hardware. Manual
setup and configuration import are available on Intel.
See [Docs/Drift.md §14](Docs/Drift.md#14-engine-dependency-pins--coordinated-versions--keep-separate)
for the WireGuard and gVisor compatibility constraints.

`Tools/build-notarize-install.sh` produces a notarized Release build and installs it to
`/Applications` (Developer ID signing; see `AGENTS.md` for signing conventions).

## License

GPLv3 — see [LICENSE](LICENSE). The OpenVPN 3 core (built into the vendored xcframework,
not committed) is AGPLv3.
