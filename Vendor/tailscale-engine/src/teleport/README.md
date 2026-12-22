# Teleport control plane

Adapted from sinnet3000/teleport-client at commit
`04a76bc3c2f5997362fb12563c37c3a43c3bfffa` (MIT; see LICENSE), reviewed up to
`14a02918b9df0fd3c69fd9165436f3f7b33ef9d0`.

Retained API exchange, scrypt token derivation, ICE candidates, authenticated STUN,
nomination, secret redaction, and their upstream tests. `client.go` adds the narrow
SimpleVPN interface: Pair returns an in-memory identity; Prepare returns ephemeral
WireGuard configuration and a transport preserving the nominated UDP sockets.

Later upstream fixes carried across: redirects and non-2xx statuses are refused
(524c63d), oversized or truncated API responses are errors (c03d93a), and from
23afa60 a failed certificate check is not retried and a negotiation request is
released however its poll ends. Upstream's reconnect loop, SOCKS (fac570d) and
endpoint-recovery (0dbd218) changes are in code that is not vendored here.

Changes: package extraction, bounded HTTP response reads, HTTPS-only invite URLs,
Tailscale's already-pinned wireguard-go **conn interfaces**, offset-aware sends,
and optional delegation to the virtual router's physical transport. The upstream
WireGuard device, gVisor netstack, SOCKS proxy, file session store, CLI lifecycle,
MTU probing and echo/recovery loop are not included. WireGuard devices and raw IP
packets are owned by the existing SimpleVPN engine and virtual router.

Reconnect explicitly performs a new ICE/CONNECT exchange with the Keychain session.
Endpoint loss requires disconnect/reconnect; automatic Teleport renegotiation is
not implemented. This is visible in Docs/Drift.md and the in-app manual.
