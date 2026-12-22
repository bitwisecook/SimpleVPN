// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation

nonisolated struct VPNKeyStrengthAdvisory: Identifiable, Sendable, Equatable {
    let id: String
    let detail: String

    init?(algorithm: String?, bits: Int?, subject: String, profileID: String, identity: String) {
        guard let algorithm, let bits, bits > 0, !identity.isEmpty,
              let margin = ClassicalVPNKeyMargin.forAlgorithm(algorithm), bits < margin.bits else { return nil }
        let key = algorithm == "Ed25519" || algorithm == "Curve25519"
            ? algorithm : "\(bits)-bit \(margin.family)"
        detail = "\(subject) uses \(key), below the recommended \(margin.bits)-bit \(margin.family) margin. If you can, ask your VPN admin to review the security settings."
        let scope = [profileID, identity, algorithm, String(bits)].joined(separator: "\u{0}")
        id = Data(SHA256.hash(data: Data(scope.utf8))).base64EncodedString()
    }
}

/// Classical review thresholds from RFC 9206, independent of the trust policy.
private nonisolated enum ClassicalVPNKeyMargin {
    static func forAlgorithm(_ algorithm: String) -> (family: String, bits: Int)? {
        switch algorithm {
        case "RSA": ("RSA", 3072)
        case "EC", "ECDSA", "Ed25519", "Ed448", "Curve25519": ("elliptic curve", 384)
        default: nil
        }
    }
}

nonisolated struct VPNSecurityBadge: Hashable, Sendable {
    let title: String
    let detail: String
    var checked = true

    static let pqcPreferred = Self(title: "PQC preferred",
        detail: "This configuration offers a post-quantum key exchange. The gateway chooses a compatible method.",
        checked: false)
    static let pqcNegotiated = Self(title: "PQC",
        detail: "This handshake negotiated a post-quantum key exchange.")
    static let certificateVerified = Self(title: "Certificate verified",
        detail: "The server identity matched and the certificate passed the trust or pin check.")
    static let datesValid = Self(title: "Dates valid",
        detail: "The current date is within the certificate’s validity period.")
    static let keyMatches = Self(title: "Certificate match",
        detail: "The private key matches the public key in the client certificate.")

    static func key(algorithm: String?, bits: Int?) -> Self? {
        if algorithm == "ML-DSA-87" {
            return Self(title: "ML-DSA-87", detail: "The public key uses a post-quantum signature algorithm.")
        }
        guard let algorithm, let bits, let margin = ClassicalVPNKeyMargin.forAlgorithm(algorithm),
              bits >= margin.bits else { return nil }
        let label = algorithm == "RSA" ? "RSA" : "ECC"
        return Self(title: "\(label) \(bits)", detail: "The key meets the \(margin.bits)-bit \(margin.family) review threshold.")
    }

    static func certificateDates(from: Date?, until: Date?, now: Date = .now) -> Self? {
        guard let from, let until, from <= now, now <= until else { return nil }
        return .datesValid
    }

    static func usesPostQuantumSSH(_ method: String) -> Bool {
        switch method {
        case "mlkem1024nistp384-sha384", "mlkem768nistp256-sha256", "mlkem768x25519-sha256",
             "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com": true
        default: false
        }
    }

    static func sshPrefersPostQuantum(_ list: String) -> Bool {
        let methods = list.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        return methods.first.map(usesPostQuantumSSH) ?? true
    }

    static let aes256GCMPreferred = Self(title: "AES-256-GCM preferred",
        detail: "The client offers AES-256-GCM first. The gateway chooses a compatible cipher.", checked: false)

    static let aes256GCM = Self(title: "AES-256-GCM",
        detail: "This cipher meets the AES-256-GCM recommendation.")

    static func cipher(_ name: String) -> Self {
        name == aes256GCM.title ? .aes256GCM : Self(title: name, detail: "Cipher for this channel.", checked: false)
    }

    static func ikeCipher(id: UInt16, bits: Int?) -> Self? {
        switch id {
        case 20:
            guard let bits else { return nil }
            return cipher("AES-\(bits)-GCM")
        case 12:
            guard let bits else { return nil }
            return cipher("AES-\(bits)-CBC")
        case 28: return cipher("ChaCha20-Poly1305")
        case 3: return cipher("3DES")
        default: return nil
        }
    }

    static func tlsCipher(_ identifier: UInt16) -> Self? {
        switch identifier {
        case 0x1302, 0xC02C, 0xC030, 0x009D: .aes256GCM
        case 0x1301, 0xC02B, 0xC02F, 0x009C: cipher("AES-128-GCM")
        case 0x1303, 0xCCA8, 0xCCA9: cipher("ChaCha20-Poly1305")
        default: nil
        }
    }

    static func sshCipher(_ name: String) -> Self? {
        switch name {
        case "aes256-gcm@openssh.com": .aes256GCM
        case "aes128-gcm@openssh.com": cipher("AES-128-GCM")
        case "chacha20-poly1305@openssh.com": cipher("ChaCha20-Poly1305")
        case "aes128-ctr": cipher("AES-128-CTR")
        case "aes192-ctr": cipher("AES-192-CTR")
        case "aes256-ctr": cipher("AES-256-CTR")
        default: nil
        }
    }
}
