// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  CertificateImportTests.swift
//  Pins the profile-rewriting rules (inline blocks replace file references,
//  round-trip cleanly, only one TLS-key flavor survives) and the PEM plumbing.
//

import Foundation
import Testing
@testable import SimpleVPN

struct CertificateImportTests {

    @Test(arguments: [
        ("RSA", 2048, true), ("RSA", 3071, true), ("RSA", 3072, false),
        ("EC", 256, true), ("EC", 383, true), ("EC", 384, false), ("EC", 521, false),
        ("Ed25519", 255, true), ("ML-DSA", 87, false), ("RSA", 0, false),
    ])
    func warnsBelowTheClassicalReviewMargin(algorithm: String, bits: Int, warns: Bool) {
        let notice = VPNKeyStrengthAdvisory(algorithm: algorithm, bits: bits, subject: "Server certificate",
                                            profileID: "profile", identity: "fingerprint")
        #expect((notice != nil) == warns)
    }

    @Test func dismissalIdentityIsStableAndScopedToTheKeyAndVPN() throws {
        func notice(profile: String, key: String) throws -> VPNKeyStrengthAdvisory {
            try #require(VPNKeyStrengthAdvisory(algorithm: "RSA", bits: 2048, subject: "Server certificate",
                                                profileID: profile, identity: key))
        }
        let first = try notice(profile: "one", key: "original")
        let repeated = try notice(profile: "one", key: "original")
        let otherProfile = try notice(profile: "two", key: "original")
        let rotated = try notice(profile: "one", key: "rotated")
        #expect(first.id == repeated.id)
        #expect(first.id != otherProfile.id)
        #expect(first.id != rotated.id)
    }

    @Test func securityBadgesDescribeOnlyWhatWasChecked() {
        #expect(VPNSecurityBadge.key(algorithm: "RSA", bits: 3071) == nil)
        #expect(VPNSecurityBadge.key(algorithm: "RSA", bits: 3072)?.title == "RSA 3072")
        #expect(VPNSecurityBadge.key(algorithm: "EC", bits: 384)?.checked == true)
        #expect(VPNSecurityBadge.key(algorithm: "ML-DSA-87", bits: nil)?.checked == true)
        #expect(VPNSecurityBadge.pqcPreferred.checked == false)
        #expect(VPNSecurityBadge.pqcNegotiated.checked == true)
        #expect(VPNSecurityBadge.usesPostQuantumSSH("mlkem1024nistp384-sha384"))
        #expect(!VPNSecurityBadge.usesPostQuantumSSH("curve25519-sha256"))
        #expect(!VPNSecurityBadge.sshPrefersPostQuantum("curve25519-sha256,mlkem768x25519-sha256"))
        #expect(VPNSecurityBadge.tlsCipher(0x1302) == .aes256GCM)
        #expect(VPNSecurityBadge.tlsCipher(0x1301)?.checked == false)
        #expect(VPNSecurityBadge.ikeCipher(id: 20, bits: 256) == .aes256GCM)
        #expect(VPNSecurityBadge.ikeCipher(id: 12, bits: 256)?.checked == false)

        let now = Date(timeIntervalSince1970: 100)
        #expect(VPNSecurityBadge.certificateDates(from: now, until: nil, now: now) == nil)
        #expect(VPNSecurityBadge.certificateDates(from: now, until: now, now: now) == .datesValid)
        #expect(VPNSecurityBadge.certificateDates(from: now.addingTimeInterval(1), until: now, now: now) == nil)
    }

    private let samplePEM = """
    -----BEGIN CERTIFICATE-----
    MIIBszCCAVmgAwIBAgIUfake+fake/fakefakefakefakefake=
    -----END CERTIFICATE-----
    """

    // MARK: OVPNInline

    @Test func setBlockInsertsAndBlockReadsBack() {
        let base = "client\nremote vpn.example.org 1194 udp\n"
        let updated = OVPNInline.setBlock("ca", content: samplePEM, in: base)
        #expect(OVPNInline.block("ca", in: updated) == samplePEM)
        #expect(updated.contains("<ca>") && updated.contains("</ca>"))
    }

    @Test func setBlockReplacesExistingBlock() {
        var ovpn = OVPNInline.setBlock("ca", content: "OLD", in: "client\n")
        ovpn = OVPNInline.setBlock("ca", content: "NEW", in: ovpn)
        #expect(OVPNInline.block("ca", in: ovpn) == "NEW")
        #expect(!ovpn.contains("OLD"))
        // Exactly one block remains.
        #expect(ovpn.components(separatedBy: "<ca>").count == 2)
    }

    @Test func setBlockRemovesFileReferenceDirective() {
        let base = "client\nca /etc/ssl/ca.crt\nremote a 1194\n"
        let updated = OVPNInline.setBlock("ca", content: samplePEM, in: base)
        #expect(!updated.contains("ca /etc/ssl/ca.crt"))
        #expect(OVPNInline.block("ca", in: updated) == samplePEM)
    }

    @Test func setBlockNilRemoves() {
        var ovpn = OVPNInline.setBlock("key", content: "SECRET", in: "client\n")
        ovpn = OVPNInline.setBlock("key", content: nil, in: ovpn)
        #expect(OVPNInline.block("key", in: ovpn) == nil)
        #expect(!ovpn.contains("SECRET"))
    }

    @Test func fileReferenceRemovalDoesNotEatOtherDirectives() {
        // "ca" removal must not remove "capath" or lines merely containing "ca".
        let base = "client\ncapath /etc\nca ca.crt\nlocal 1.2.3.4\n"
        let updated = OVPNInline.setBlock("ca", content: "X", in: base)
        #expect(updated.contains("capath /etc"))
        #expect(updated.contains("local 1.2.3.4"))
        #expect(!updated.contains("ca ca.crt"))
    }

    @Test func tlsKeyModeDetectsDirectiveAndBlock() {
        #expect(OVPNInline.tlsKeyMode(in: "tls-auth ta.key 1\n") == "tls-auth")
        #expect(OVPNInline.tlsKeyMode(in: "<tls-crypt>\nX\n</tls-crypt>\n") == "tls-crypt")
        #expect(OVPNInline.tlsKeyMode(in: "client\n") == nil)
    }

    @Test func keyDirectionFromDirectiveOrTlsAuthArgument() {
        #expect(OVPNInline.keyDirection(in: "key-direction 1\n") == "1")
        #expect(OVPNInline.keyDirection(in: "tls-auth ta.key 0\n") == "0")
        #expect(OVPNInline.keyDirection(in: "client\n") == nil)
    }

    @Test func slotBlockPrefersTlsCryptOverTlsAuth() {
        let ovpn = "<tls-crypt>\nA\n</tls-crypt>\n<tls-auth>\nB\n</tls-auth>\n"
        let found = OVPNInline.block(for: .tlsKey, in: ovpn)
        #expect(found?.tag == "tls-crypt")
        #expect(found?.content == "A")
    }

    // MARK: Sniffing & PEM

    @Test func sniffRecognizesPEMCertificateChains() {
        let two = samplePEM + "\n" + samplePEM
        guard case .certificates(_, let count) = CertificateImport.sniff(Data(two.utf8)) else {
            Issue.record("expected certificates"); return
        }
        #expect(count == 2)
    }

    @Test func sniffRecognizesPrivateKeysAndEncryption() {
        let plain = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
        guard case .privateKey(_, let enc) = CertificateImport.sniff(Data(plain.utf8)) else {
            Issue.record("expected private key"); return
        }
        #expect(!enc)

        let encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"
        guard case .privateKey(_, let enc2) = CertificateImport.sniff(Data(encrypted.utf8)) else {
            Issue.record("expected encrypted private key"); return
        }
        #expect(enc2)
    }

    @Test func sniffRecognizesStaticKeysAndJunk() {
        let sk = "-----BEGIN OpenVPN Static key V1-----\n00ff\n-----END OpenVPN Static key V1-----"
        guard case .staticKey = CertificateImport.sniff(Data(sk.utf8)) else {
            Issue.record("expected static key"); return
        }
        guard case .unknown = CertificateImport.sniff(Data("hello world".utf8)) else {
            Issue.record("expected unknown"); return
        }
    }

    @Test func pemWrapProducesParseableBlocks() {
        let pem = CertificateImport.pemWrap(der: Data([0x30, 0x03, 0x01, 0x01, 0x00]), label: "CERTIFICATE")
        #expect(pem.hasPrefix("-----BEGIN CERTIFICATE-----"))
        #expect(pem.hasSuffix("-----END CERTIFICATE-----"))
        #expect(CertificateImport.pemBlocks(in: pem, label: "CERTIFICATE").count == 1)
        // Strict PEM (OpenSSL/OpenVPN): every marker starts its own line; no blanks.
        let lines = pem.components(separatedBy: "\n")
        #expect(lines.first == "-----BEGIN CERTIFICATE-----")
        #expect(lines.last == "-----END CERTIFICATE-----")
        #expect(!lines.contains(""))
    }

    @Test func pemWrapExactMultipleOf64HasNoBlankLine() {
        // 48 raw bytes → exactly 64 base64 chars → the lineLength64 encoder ends
        // with a newline; the wrapper must not leave a blank line before END.
        let pem = CertificateImport.pemWrap(der: Data(repeating: 0x42, count: 48), label: "CERTIFICATE")
        #expect(!pem.components(separatedBy: "\n").contains(""))
    }

    // MARK: CRLF round-trip (regression: setBlock left a duplicate on \r\n files)

    @Test func setBlockReplacesExistingBlockInCRLFProfile() {
        let base = "client\r\n<ca>\r\nOLD-CA\r\n</ca>\r\nremote vpn.example.org 1194 udp\r\n"
        let updated = OVPNInline.setBlock("ca", content: samplePEM, in: base)
        // Exactly one <ca> block — the old CRLF region must be found and removed.
        #expect(updated.components(separatedBy: "<ca>").count - 1 == 1)
        #expect(!updated.contains("OLD-CA"))
        #expect(OVPNInline.block("ca", in: updated) == samplePEM)
    }

    @Test func setBlockRemovesBlockInCRLFProfile() {
        let base = "client\r\n<tls-auth>\r\nKEYDATA\r\n</tls-auth>\r\n"
        let updated = OVPNInline.setBlock("tls-auth", content: nil, in: base)
        #expect(OVPNInline.block("tls-auth", in: updated) == nil)
        #expect(!updated.contains("KEYDATA"))
    }

    // MARK: key-direction preservation (regression: dropped when embedding tls-auth)

    @Test func setKeyDirectionAddsReplacesAndRemoves() {
        var s = OVPNInline.setKeyDirection("1", in: "client\nremote host 1194\n")
        #expect(OVPNInline.keyDirection(in: s) == "1")
        s = OVPNInline.setKeyDirection("0", in: s)                 // replace, not duplicate
        #expect(s.components(separatedBy: "key-direction").count - 1 == 1)
        #expect(OVPNInline.keyDirection(in: s) == "0")
        s = OVPNInline.setKeyDirection(nil, in: s)                 // remove (tls-crypt)
        #expect(!s.contains("key-direction"))
    }

    @Test func keyDirectionSurvivesTLSAuthFileRefToInline() {
        // "tls-auth ta.key 1" carries direction in its 3rd arg; reading it and
        // re-asserting it as a directive is what keeps inline tls-auth correct.
        let base = "client\ntls-auth ta.key 1\n"
        #expect(OVPNInline.keyDirection(in: base) == "1")
        let embedded = OVPNInline.setKeyDirection(OVPNInline.keyDirection(in: base) ?? "1",
                                                  in: OVPNInline.setBlock("tls-auth", content: samplePEM, in: base))
        #expect(OVPNInline.keyDirection(in: embedded) == "1")
        #expect(OVPNInline.block("tls-auth", in: embedded) == samplePEM)
    }
}

// MARK: - Which key is this?

/// Throwaway self-signed certificates made for these tests (openssl req -x509); no
/// private key was kept.
struct CertificateKeyIdentityTests {

    private func certificate(_ base64: String) throws -> SecCertificate {
        let der = try #require(Data(base64Encoded: base64, options: .ignoreUnknownCharacters))
        return try #require(SecCertificateCreateWithData(nil, der as CFData))
    }

    /// One DER element.
    private func der(_ tag: UInt8, _ body: [UInt8]...) -> [UInt8] {
        let body = body.flatMap { $0 }
        if body.count < 128 { return [tag, UInt8(body.count)] + body }
        if body.count < 256 { return [tag, 0x81, UInt8(body.count)] + body }
        return [tag, 0x82, UInt8(body.count >> 8), UInt8(body.count & 0xff)] + body
    }

    /// The smallest certificate macOS will parse, carrying `key` under `algorithm`
    /// (the OID's DER body). A real ML-DSA certificate runs to 7 KB of base64.
    private func certificate(algorithm: [UInt8], key: [UInt8]) throws -> SecCertificate {
        let alg = der(0x30, der(0x06, algorithm))
        let name = der(0x30, der(0x31, der(0x30, der(0x06, [0x55, 0x04, 0x03]), der(0x0c, Array("fixture".utf8)))))
        let validity = der(0x30, der(0x17, Array("260101000000Z".utf8)), der(0x17, Array("460101000000Z".utf8)))
        let spki = der(0x30, alg, der(0x03, [0], key))
        let tbs = der(0x30, der(0xa0, der(0x02, [2])), der(0x02, [1]), alg, name, validity, name, spki)
        let whole = der(0x30, tbs, alg, der(0x03, [0], [UInt8](repeating: 0, count: 64)))
        return try #require(SecCertificateCreateWithData(nil, Data(whole) as CFData))
    }

    @Test(arguments: [
        ([0x2b, 0x65, 0x70], 32, "Ed25519", 255),
        ([0x2b, 0x65, 0x71], 57, "Ed448", 448),
        ([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11], 1312, "ML-DSA-44", nil),
        ([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12], 1952, "ML-DSA-65", nil),
        ([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13], 2592, "ML-DSA-87", nil),
    ] as [([UInt8], Int, String, Int?)])
    func algorithmsAreNamedFromTheirOID(oid: [UInt8], keyLength: Int, name: String, bits: Int?) throws {
        let summary = CertificateSummary(certificate: try certificate(
            algorithm: oid, key: [UInt8](repeating: 7, count: keyLength)))
        #expect(summary.keyAlgorithm == name)
        #expect(summary.keyBits == bits)
        #expect(summary.publicKeyFingerprint != nil, "readable even when SecKey can't represent it")
    }

    @Test func aRealEd25519CertificateIsNamedAndNoticed() throws {
        let cert = try certificate(ed25519)
        #expect(CertificateSummary(certificate: cert).keyAlgorithm == "Ed25519")
        #expect(ProbeStageRunner.certificateAdvisories([cert], profileID: "p").count == 1)
    }

    @Test func aRenewedCertificateIsStillTheSameKey() throws {
        let original = try certificate(rsaOriginal), renewed = try certificate(rsaRenewed)
        let a = CertificateSummary(certificate: original), b = CertificateSummary(certificate: renewed)
        #expect(a.sha256Fingerprint != b.sha256Fingerprint)
        #expect(a.keyIdentity == b.keyIdentity)

        // Dismissing on one surface dismisses on the other, and after renewal: the
        // editor builds its notice from `keyIdentity`, the check from the chain.
        let editor = try #require(VPNKeyStrengthAdvisory(
            algorithm: a.keyAlgorithm, bits: a.keyBits, subject: "Your certificate",
            profileID: "p", identity: a.keyIdentity))
        let probe = ProbeStageRunner.certificateAdvisories([renewed, original], profileID: "p")
        #expect(probe.map(\.id) == [editor.id], "one key, one notice")
    }

    @Test func aPrivateKeyAndItsCertificateNameTheSameKey() throws {
        // The certificate half: its fingerprint is of what SecKey exports.
        let cert = try certificate(rsaOriginal)
        let certKey = try #require(SecCertificateCopyKey(cert))
        let certBytes = try #require(SecKeyCopyExternalRepresentation(certKey, nil) as Data?)
        #expect(CertificateSummary(certificate: cert).publicKeyFingerprint == CertificateImport.keyFingerprint(certBytes))

        // The private half: the same, by the same function.
        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256] as CFDictionary
        let key = try #require(SecKeyCreateRandomKey(attributes, nil))
        let publicKey = try #require(SecKeyCopyPublicKey(key))
        let publicBytes = try #require(SecKeyCopyExternalRepresentation(publicKey, nil) as Data?)
        let pem = try #require(CertificateImport.keyPEM(from: key))
        #expect(PrivateKeySummary(pem: pem, certificatePEM: nil).publicKeyFingerprint
                == CertificateImport.keyFingerprint(publicBytes))
    }

    @Test func anUnreadableKeyFallsBackToTheCertificate() throws {
        var summary = CertificateSummary(certificate: try certificate(rsaOriginal))
        summary.publicKeyFingerprint = nil
        #expect(summary.keyIdentity == summary.sha256Fingerprint)
    }

    private let ed25519 = """
        MIIBKTCB3KADAgECAhRGigyGZJDrZnChlbHpmjHq6GKBXzAFBgMrZXAwGjEYMBYGA1UEAwwPRUQyNTUxOS5leGFtcGxlMCAXDTI2
        MTIyMjE3MDQ1MFoYDzIxMjYxMTI4MTcwNDUwWjAaMRgwFgYDVQQDDA9FRDI1NTE5LmV4YW1wbGUwKjAFBgMrZXADIQC6RHOEs3DD
        MDt/W/DID0JuXpYI76iIMet51o0NGKFNWqMyMDAwHQYDVR0OBBYEFPjvTqphgqq/LoiENmfpgmYF4N1MMA8GA1UdEwEB/wQFMAMB
        Af8wBQYDK2VwA0EAX74ZAp3WCx+BlW+zdE6Yu1HhmFOGy29SR5Rr3lFb1Xd86KfxLqL9HFZTKEpdOyAbimRPrqnHClI/HyP0tTds
        DA==
        """
    private let rsaOriginal = """
        MIIC7jCCAdagAwIBAgIUG79JbLBSROdxCcDFiySYlArd6mkwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLcnNhLmV4YW1wbGUw
        IBcNMjYxMjIyMTcwNDUwWhgPMjEyNjExMjgxNzA0NTBaMBYxFDASBgNVBAMMC3JzYS5leGFtcGxlMIIBIjANBgkqhkiG9w0BAQEF
        AAOCAQ8AMIIBCgKCAQEAruPvN18K1W7L0nNKJiLC3AIXoEv4BW0YRyBCHGkP7lolBIpI4o/RjdTbyexF5PCjAsSdGfS6JHMONna/
        q1JpHNt+0RUWNnSgSNhsE4LP5V11JFUBDxpiC/IXhGCxBI/nEZHjJ5GCJ0oYT03XshOH8kmGXUIZ2ALIxlYElMQt90gpEqOk3+DS
        cdyEDmGSMv49a5vb41zS6tOrSqn6+H9Wwtj2bjw1P8fk69BXErs/vshuBhq+zl6bEOT+yuEKWXpZv5aenYq1vwBXKGbUXHk7mYZy
        jvNM+nhHg9u8ykmynrX4EVlenJcNSQt7ylXeySJVi6XA6kOUSA4yg5OgIC4FXQIDAQABozIwMDAdBgNVHQ4EFgQUZNN8vzpNG+Tu
        iSdSVPqS/cvFdgAwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAXZ08xEeEBJoa0tpCLUZsEoWRgM9V/ITwgEPa
        k34pZ6rr2l7AR1eMdMLpl4UHvpyb/xT2buWhrFOwaeeuDZ5vUCwbSX5w9FAsphk6+6dHLtpuGe/tKwZYT02BRkWSFqADyX7qfVBP
        yNoKSdeIfQRtW3wIK8D7KH7/tlAng93IxVCVBiWhtGfgupYox4v1h96od6jiW4nvDczcHILmHjv5jypHTDFR3gwsk3u7mls8fdxu
        IsvDD13EiI+VBaY+OgX8TBgMERGTvOHGg58LG0FILBOPT+1/B5xjCUIGvS7w+d0q/lM+F7pjrMaMpwQSb/wW1jOl+R6Hvz9DfEko
        +ytFtQ==
        """
    private let rsaRenewed = """
        MIIC9jCCAd6gAwIBAgIUPW/vl/xbh25SaVS2LUb8GO2fFT0wDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPcmVuZXdlZC5leGFt
        cGxlMCAXDTI2MTIyMjE3MDQ1MFoYDzIxMjYxMTI4MTcwNDUwWjAaMRgwFgYDVQQDDA9yZW5ld2VkLmV4YW1wbGUwggEiMA0GCSqG
        SIb3DQEBAQUAA4IBDwAwggEKAoIBAQCu4+83XwrVbsvSc0omIsLcAhegS/gFbRhHIEIcaQ/uWiUEikjij9GN1NvJ7EXk8KMCxJ0Z
        9Lokcw42dr+rUmkc237RFRY2dKBI2GwTgs/lXXUkVQEPGmIL8heEYLEEj+cRkeMnkYInShhPTdeyE4fySYZdQhnYAsjGVgSUxC33
        SCkSo6Tf4NJx3IQOYZIy/j1rm9vjXNLq06tKqfr4f1bC2PZuPDU/x+Tr0FcSuz++yG4GGr7OXpsQ5P7K4QpZelm/lp6dirW/AFco
        ZtRceTuZhnKO80z6eEeD27zKSbKetfgRWV6clw1JC3vKVd7JIlWLpcDqQ5RIDjKDk6AgLgVdAgMBAAGjMjAwMB0GA1UdDgQWBBRk
        03y/Ok0b5O6JJ1JU+pL9y8V2ADAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB1z0X0s2fRHw9Zchz9KL0oHkSg
        rqiwTWpLHjVTbMWfUkdP2S31l3+8hk4f7h3m4soX0hDI5kGBSYCQPRW5HelXmhO30lJbxBSMiECH9XdLj8Ab006OAIQvrvtE1B+Y
        7WkdW3oeuMsYjfBB5OxFC3Vm2woEZIZm1gV0MIQJRJqujiUPTiD+zHO3ULheCDoFS0tf7NbJ6RkLD8cMA+Q3LXt67AC1RvB/av3d
        6vLFff7w4o1xGgta+muQM+pWimaR4fTbSkbBQ9f5t7Jtxb+7Vk0yx4x7U5NdtwyeF9Q1jWDlPpb+0vyh80q7tOeanNsLvWnOWOno
        kmfV1ADs4Ap+mM6u
        """
}
