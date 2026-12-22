// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI

nonisolated extension VPNKeyStrengthAdvisory {
    /// WireGuard's note. The generic one asks for a stronger key, which WireGuard
    /// doesn't have: Curve25519 is part of the protocol. What an administrator CAN
    /// add is a pre-shared key, so once there is one there is nothing left to say.
    static func wireGuardPeer(publicKey: String, profileID: String, hasPresharedKey: Bool) -> Self? {
        guard !hasPresharedKey,
              let generic = Self(algorithm: "Curve25519", bits: 255, subject: "The WireGuard peer",
                                 profileID: profileID, identity: publicKey) else { return nil }
        return Self(id: generic.id, detail: "WireGuard always uses Curve25519 keys \u{2014} the protocol fixes them, so there is no stronger kind to switch to. For protection against future quantum computers, your VPN admin can add a pre-shared key.")
    }

    private init(id: String, detail: String) {
        self.id = id
        self.detail = detail
    }
}

nonisolated extension VPNSecurityBadge {
    /// A cipher that is only SELECTED in the settings. Nothing has been negotiated,
    /// so it must not wear the checkmark a completed handshake earns.
    var asPreference: Self {
        Self(title: "\(title) preferred",
             detail: "This configuration asks for this cipher. The gateway has to accept it.",
             checked: false)
    }
}

struct VPNKeyStrengthNotice: View {
    let advisory: VPNKeyStrengthAdvisory
    @AppStorage private var dismissed: Bool

    init(advisory: VPNKeyStrengthAdvisory) {
        self.advisory = advisory
        _dismissed = AppStorage(wrappedValue: false, "vpnKeyStrengthDismissed.\(advisory.id)")
    }

    var body: some View {
        if !dismissed {
            VStack(alignment: .leading, spacing: 5) {
                Label {
                    NoticeParagraph(text: advisory.detail)
                } icon: {
                    Image(systemName: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                        .accessibilityHidden(true)
                }
                Button("Dismiss Permanently") { dismissed = true }
                    .controlSize(.small)
                    .accessibilityLabel("Dismiss key strength warning permanently")
                    .accessibilityValue("Visible")
                    .accessibilityHint("Hides this warning for this key and VPN")
            }
        }
    }
}

struct VPNSecurityBadges: View {
    let badges: [VPNSecurityBadge]

    var body: some View {
        if !badges.isEmpty {
            FlowLayout(spacing: 5) {
                ForEach(badges, id: \.self) { badge in
                    HStack(spacing: 4) {
                        if badge.checked {
                            Image(systemName: "checkmark")
                                .accessibilityHidden(true)
                        }
                        Text(badge.title)
                    }
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(.quaternary, in: Capsule())
                    .fixedSize()
                    .help(badge.detail)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(badge.title)
                    .accessibilityValue(badge.detail)
                }
            }
        }
    }
}
