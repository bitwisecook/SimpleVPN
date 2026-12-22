// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  ProbeCertificateTests.swift
//  The judgement half of the certificate and host-key rungs: given the facts,
//  what is wrong and in what order does a person fix it. Pure — no certificate,
//  no keychain, no server — which is exactly why the precedence can be pinned
//  down here instead of being discovered on somebody's Monday morning.
//

import Testing
import AppKit
import Foundation
@testable import SimpleVPN

struct CertificateVerdictTests {

    private let now = Date(timeIntervalSince1970: 1_700_000_000)
    private var yesterday: Date { now.addingTimeInterval(-86_400) }
    private var tomorrow: Date { now.addingTimeInterval(86_400) }
    private var nextYear: Date { now.addingTimeInterval(365 * 86_400) }

    @Test func aGoodCertificateReportsHowLongItHasLeft() {
        let verdict = CertificateVerdict.classify(notBefore: yesterday, notAfter: nextYear, now: now,
                                                  keyMatchesCertificate: true,
                                                  chainsToTrustedAnchor: true, hostnameMatches: true)
        guard case .ok(let days) = verdict else { Issue.record("expected ok"); return }
        #expect(days == 365)
    }

    @Test func expiredBeatsEverythingElse() {
        // Expired AND untrusted AND wrong name: renewing it is the one action
        // that could fix all three, so that is what gets said.
        let verdict = CertificateVerdict.classify(notBefore: yesterday, notAfter: yesterday, now: now,
                                                  chainsToTrustedAnchor: false, hostnameMatches: false)
        #expect(verdict == .expired(on: yesterday))
    }

    @Test func aPinMismatchOutranksEvenExpiry() {
        // A different certificate from the pinned one is a security question,
        // and it must not be softened into "yours has expired".
        let verdict = CertificateVerdict.classify(notBefore: yesterday, notAfter: yesterday, now: now,
                                                  pinMatches: false)
        #expect(verdict == .pinMismatch)
    }

    @Test func notYetValidIsDistinctFromExpired() {
        let verdict = CertificateVerdict.classify(notBefore: tomorrow, notAfter: nextYear, now: now)
        #expect(verdict == .notYetValid(from: tomorrow))
        // …and its advice is about the clock, not about renewal.
        #expect(UserFacingError.probeRemedy(.clientCertificateNotYetValid)
            .steps.contains { $0.text.contains("Date & Time") })
    }

    @Test func aMismatchedKeyBeatsAnUntrustedChain() {
        let verdict = CertificateVerdict.classify(notBefore: yesterday, notAfter: nextYear, now: now,
                                                  keyMatchesCertificate: false,
                                                  chainsToTrustedAnchor: false)
        #expect(verdict == .keyMismatch)
    }

    @Test func anUntrustedChainBeatsAWrongName() {
        let verdict = CertificateVerdict.classify(notBefore: yesterday, notAfter: nextYear, now: now,
                                                  chainsToTrustedAnchor: false, hostnameMatches: false,
                                                  expectedHostname: "vpn.example.org")
        #expect(verdict == .chainUntrusted)
    }

    @Test func aLockedKeyIsNotAFailure() {
        // Nothing could be checked about the pair — that is a gap in what we
        // know, not evidence that anything is wrong.
        let verdict = CertificateVerdict.classify(notBefore: yesterday, notAfter: nextYear, now: now,
                                                  keyMatchesCertificate: nil, privateKeyLocked: true,
                                                  chainsToTrustedAnchor: true)
        #expect(verdict == .keyLocked)
        #expect(!verdict.isFailure)
    }

    @Test func unaskedQuestionsNeverProduceAVerdict() {
        // nil means "not asked". A profile with no certificate authority in it
        // must not be told its certificate doesn't chain.
        let verdict = CertificateVerdict.classify(notBefore: yesterday, notAfter: nextYear, now: now,
                                                  keyMatchesCertificate: nil,
                                                  chainsToTrustedAnchor: nil, hostnameMatches: nil,
                                                  pinMatches: nil)
        #expect(!verdict.isFailure)
    }

    @Test func missingDatesAreNotTreatedAsExpiry() {
        let verdict = CertificateVerdict.classify(notBefore: nil, notAfter: nil, now: now)
        guard case .ok(let days) = verdict else { Issue.record("expected ok"); return }
        #expect(days == nil)
    }
}

// MARK: - Hostname matching

struct CertificateHostnameTests {

    @Test func exactNamesMatchRegardlessOfCase() {
        #expect(CertificateHostname.matches(host: "VPN.Example.ORG", names: ["vpn.example.org"]))
        #expect(CertificateHostname.matches(host: "vpn.example.org.", names: ["vpn.example.org"]))
    }

    @Test func aWildcardCoversOneLabelOnly() {
        #expect(CertificateHostname.matches(host: "vpn.example.org", names: ["*.example.org"]))
        #expect(!CertificateHostname.matches(host: "a.vpn.example.org", names: ["*.example.org"]))
        #expect(!CertificateHostname.matches(host: "example.org", names: ["*.example.org"]))
    }

    @Test func aWildcardCannotSwallowTheRegistry() {
        #expect(!CertificateHostname.matches(host: "example.org", names: ["*.org"]))
        #expect(!CertificateHostname.matches(host: "anything.com", names: ["*.com"]))
    }

    @Test func anyOfTheCertificatesNamesWillDo() {
        #expect(CertificateHostname.matches(host: "gw.example.org",
                                            names: ["vpn.example.org", "gw.example.org"]))
    }

    @Test func aCertificateWithNoNamesMatchesNothing() {
        #expect(!CertificateHostname.matches(host: "vpn.example.org", names: []))
        #expect(!CertificateHostname.matches(host: "", names: ["vpn.example.org"]))
    }

    @Test func decoratedSubjectAlternativeNamesAreUnderstood() {
        // Security.framework hands some SANs back with their type prefixed.
        #expect(CertificateHostname.matches(host: "vpn.example.org",
                                            names: ["DNS Name: vpn.example.org"]))
    }
}

// MARK: - SSH host keys

struct SSHHostKeyPolicyTests {

    @Test func aKeyOnRecordAndUnchangedIsTrusted() {
        #expect(SSHHostKeyPolicy.classify(.match, strict: "yes", pinned: false) == .trusted)
        #expect(SSHHostKeyPolicy.classify(.match, strict: "no", pinned: true) == .trusted)
    }

    @Test func aCHANGEDKeyIsRefusedWhateverTheSetting() {
        // This is the one classification that no configuration may soften: a
        // changed host key is the signature of interception.
        for strict in ["yes", "accept-new", "no"] {
            #expect(SSHHostKeyPolicy.classify(.mismatch, strict: strict, pinned: false) == .changed)
            #expect(SSHHostKeyPolicy.classify(.mismatch, strict: strict, pinned: true) == .changed)
        }
        #expect(SSHHostKeyVerdict.changed.isFailure)
        #expect(SSHHostKeyVerdict.changed.isSecurityFinding)
    }

    @Test func anUnknownServerFollowsTheProfilesStrictness() {
        #expect(SSHHostKeyPolicy.classify(.notFound, strict: "yes", pinned: false) == .unknownRefused)
        #expect(SSHHostKeyPolicy.classify(.notFound, strict: "accept-new", pinned: false) == .unknownAcceptable)
        #expect(SSHHostKeyPolicy.classify(.notFound, strict: "no", pinned: false) == .unknownAcceptable)
    }

    @Test func aPinnedFingerprintWithNothingToCompareIsRefused() {
        #expect(SSHHostKeyPolicy.classify(.notFound, strict: "no", pinned: true) == .unknownRefused)
    }

    @Test func anUnaskableQuestionIsNotAnAccusation() {
        let verdict = SSHHostKeyPolicy.classify(.unavailable, strict: "yes", pinned: false)
        #expect(verdict == .unavailable)
        #expect(verdict.failure == nil)
    }

    @Test func strictnessIsCaseInsensitive() {
        #expect(SSHHostKeyPolicy.classify(.notFound, strict: "YES", pinned: false) == .unknownRefused)
    }
}

// MARK: - Private key files

struct SSHPrivateKeyFileTests {

    @Test func recognisesAnEncryptedPKCS8Key() {
        #expect(SSHPrivateKeyFile.protection(ofPEM:
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----")
                == .passphraseProtected)
    }

    @Test func recognisesLegacyOpenSSLEncryption() {
        #expect(SSHPrivateKeyFile.protection(ofPEM: """
        -----BEGIN RSA PRIVATE KEY-----
        Proc-Type: 4,ENCRYPTED
        DEK-Info: AES-128-CBC,0123

        AAAA
        -----END RSA PRIVATE KEY-----
        """) == .passphraseProtected)
    }

    @Test func recognisesAnUnprotectedOpenSSHKey() {
        // "none" as the cipher name appears in the base64 as AAAABG5vbmU.
        #expect(SSHPrivateKeyFile.protection(ofPEM:
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END OPENSSH PRIVATE KEY-----")
                == .open)
    }

    @Test func treatsAnOpenSSHKeyWithACipherAsProtected() {
        #expect(SSHPrivateKeyFile.protection(ofPEM:
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAKYWVzMjU2LWN0cg\n-----END OPENSSH PRIVATE KEY-----")
                == .passphraseProtected)
    }

    @Test func somethingThatIsNotAKeyIsUnreadable() {
        #expect(SSHPrivateKeyFile.protection(ofPEM: "ssh-ed25519 AAAAC3Nz jim@mac") == .unreadable)
    }

    @Test func aMissingFileIsUnreadableRatherThanUnprotected() {
        #expect(SSHPrivateKeyFile.protection(ofFileAt: "/nowhere/id_ed25519", read: { _ in nil })
                == .unreadable)
    }
}

// MARK: - Reading a profile's material

struct ProbeTargetFactsTests {

    private static let certPEM = """
    <cert>
    -----BEGIN CERTIFICATE-----
    AAAA
    -----END CERTIFICATE-----
    </cert>
    """

    @Test func openVPNFactsComeOutOfTheProfileText() {
        let ovpn = """
        client
        remote vpn.example.org 1194 udp
        verify-x509-name "CN=gw.example.org, O=Example" subject
        auth-user-pass
        <ca>
        -----BEGIN CERTIFICATE-----
        BBBB
        -----END CERTIFICATE-----
        </ca>
        \(Self.certPEM)
        """
        let facts = ProbeTargetFacts.openVPN(profileID: "p", name: "Work",
                                             host: "vpn.example.org", port: 1194,
                                             transport: .udp, ovpn: ovpn, requiresOTP: true)
        #expect(facts.hasCA)
        #expect(facts.hasClientCertificate)
        #expect(facts.expectedServerName == "gw.example.org")
        #expect(facts.usesAccountSignIn)
        #expect(facts.accountSkipReason == ProbeLadderEngine.otpAccountSkipReason)
    }

    @Test func readsAPlainVerifyX509Name() {
        #expect(ProbeTargetFacts.verifyX509Name(in: "verify-x509-name vpn.example.org name")
                == "vpn.example.org")
        #expect(ProbeTargetFacts.verifyX509Name(in: "tls-remote vpn.example.org")
                == "vpn.example.org")
        #expect(ProbeTargetFacts.verifyX509Name(in: "client\n") == nil)
    }

    @Test func anAutologinProfileHasNoSignInRung() {
        let facts = ProbeTargetFacts.openVPN(profileID: "p", name: "Work", host: "h", port: 1194,
                                             transport: .udp, ovpn: "client\n", requiresOTP: false)
        #expect(!facts.usesAccountSignIn)
        #expect(!ProbeLadderPlan.steps(for: facts).contains { $0.requiresAccountCredentials })
    }

    @Test func sslVPNFactsReadTheirFilesThroughTheInjectedReader() {
        var config = SubprocessTunnelConfig()
        config.kind = .fortinet
        config.name = "Office"
        config.clientCertFile = "/certs/client.pem"
        config.caFile = "/certs/ca.pem"
        config.trustedCertSHA256 = "sha256:ABCD"
        let facts = ProbeTargetFacts.subprocess(config, host: "vpn.example.org", port: 443,
                                                requiresOTP: false) { path in
            path.contains("client") ? "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
                                    : "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"
        }
        #expect(facts.hasClientCertificate)
        #expect(facts.hasCA)
        #expect(facts.pinnedServerCertificateSHA256 == "sha256:ABCD")
        #expect(facts.expectedServerName == "vpn.example.org")
    }

    @Test func sshFactsCarryTheHostKeySettings() {
        var config = SubprocessTunnelConfig()
        config.kind = .ssh
        config.username = "jim"
        config.identityFile = "~/.ssh/id_ed25519"
        config.strictHostKey = "yes"
        let facts = ProbeTargetFacts.subprocess(config, host: "bastion.example.org", port: 22,
                                                requiresOTP: false) { _ in nil }
        #expect(facts.username == "jim")
        #expect(facts.identityFilePath == "~/.ssh/id_ed25519")
        #expect(facts.strictHostKey == "yes")
        #expect(facts.knownHostsPath?.hasSuffix("known_hosts") == true)
    }

    @Test func wireGuardFactsHaveNoAccountAtAll() {
        var config = WireGuardConfig()
        config.privateKey = "AAAA"
        config.peerPublicKey = "BBBB"
        let facts = ProbeTargetFacts.wireGuard(config, profileID: "w", host: "wg.example.org",
                                               port: 51_820)
        #expect(!facts.usesAccountSignIn)
        #expect(facts.wireGuardPrivateKey == "AAAA")
    }

    @Test func nativeFactsCarryTheIKESettings() {
        var config = NativeVPNConfig()
        config.kind = .ikev2
        config.server = "gw.example.org"
        config.ikeEncryption = "aes256gcm"
        config.ikeIntegrity = "sha384"
        config.ikeDHGroup = "20"
        let facts = ProbeTargetFacts.native(config, host: "gw.example.org")
        #expect(facts.port == VPNProbe.ikeDefaultPort)
        let proposal = ProbeIKE.Proposal.from(encryption: facts.requestedEncryption,
                                              integrity: facts.requestedIntegrity,
                                              group: facts.requestedDHGroup)
        #expect(proposal.keyExchangeGroup == .ecp384)
        #expect(!proposal.isAutomatic)
    }
}

// MARK: - Badges and key-strength notices

struct ProbeSecurityBadgeTests {

    private func handshake(_ type: String?, rsaBits: Int = 0, kex: String = "curve25519-sha256",
                           cipher: String = "aes256-gcm@openssh.com") -> SSHProbeSession.Handshake {
        .init(fingerprint: "SHA256:fixture", keyType: type, rsaBits: rsaBits,
              methods: ["kex": kex, "cipher": cipher])
    }

    @Test func sshBadgesReportWhatTheHandshakeAgreed() {
        let strong = handshake("ecdsa-sha2-nistp384", kex: "mlkem1024nistp384-sha384")
        #expect(ProbeStageRunner.sshBadges(strong).map(\.title) == ["PQC", "AES-256-GCM", "ECC 384"])
        #expect(ProbeStageRunner.sshAdvisories(strong, profileID: "p").isEmpty)
        #expect(ProbeStageRunner.sshBadges(handshake("ssh-rsa", rsaBits: 2048)).map(\.title) == ["AES-256-GCM"])
    }

    @Test(arguments: [("ssh-rsa", 2048, true), ("ssh-rsa", 4096, false), ("ssh-rsa", 0, false),
                      ("ssh-ed25519", 0, true), ("ecdsa-sha2-nistp256", 0, true),
                      ("ecdsa-sha2-nistp521", 0, false), ("sk-ssh-ed25519@openssh.com", 0, false)])
    func sshAdvisoriesFollowTheKey(type: String, rsaBits: Int, warns: Bool) {
        let advisories = ProbeStageRunner.sshAdvisories(handshake(type, rsaBits: rsaBits), profileID: "p")
        #expect(advisories.isEmpty == !warns)
    }

    @Test func theTLSCheckSpeaksOnlyForItsOwnConnection() throws {
        var leaf = CertificateFacts()
        leaf.keyAlgorithm = "RSA"
        leaf.keyBits = 4096
        leaf.notBefore = .distantPast
        leaf.notAfter = .distantFuture
        let badges = ProbeStageRunner.tlsBadges(cipher: .aes256GCM, leaf: leaf, identityVerified: false)
        #expect(badges.map(\.title) == ["AES-256-GCM (this check)", "RSA 4096", "Dates valid"])
        let cipher = try #require(badges.first)
        #expect(!cipher.checked)
        #expect(cipher.detail.contains("this check\u{2019}s own connection"))
        let verified = ProbeStageRunner.tlsBadges(cipher: nil, leaf: leaf, identityVerified: true)
        #expect(verified.contains(.certificateVerified))
        #expect(!verified.contains(.datesValid))
    }

    @Test func aSelectedCipherLooksPreferredNotVerified() throws {
        let selected = try #require(VPNSecurityBadge.ikeCipher(id: 20, bits: 256)).asPreference
        #expect(selected.title == "AES-256-GCM preferred")
        #expect(!selected.checked)
    }

    @Test func theWireGuardNoteSuggestsOnlyWhatAnAdminCanDo() throws {
        let note = try #require(VPNKeyStrengthAdvisory.wireGuardPeer(
            publicKey: "peer", profileID: "p", hasPresharedKey: false))
        #expect(note.detail.contains("pre-shared key"))
        #expect(!note.detail.contains("below the recommended"))
        #expect(VPNKeyStrengthAdvisory.wireGuardPeer(publicKey: "peer", profileID: "p", hasPresharedKey: true) == nil)
        let other = VPNKeyStrengthAdvisory.wireGuardPeer(publicKey: "other", profileID: "p", hasPresharedKey: false)
        #expect(note.id != other?.id)
    }

    // MARK: SSH host key size

    private func blob(_ name: String, exponent: [UInt8] = [1, 0, 1], modulus: [UInt8]) -> Data {
        [Array(name.utf8), exponent, modulus].reduce(into: Data()) { data, field in
            withUnsafeBytes(of: UInt32(field.count).bigEndian) { data.append(contentsOf: $0) }
            data.append(contentsOf: field)
        }
    }

    @Test func rsaBitsIgnoreTheSignByteAndCountTheTopByte() {
        let ff = [UInt8](repeating: 0xff, count: 255)
        #expect(SSHSession.rsaBits(inKeyBlob: blob("ssh-rsa", modulus: [0, 0x80] + ff)) == 2048)
        #expect(SSHSession.rsaBits(inKeyBlob: blob("ssh-rsa", modulus: [0x7f] + ff)) == 2047)
        #expect(SSHSession.rsaBits(inKeyBlob: blob("ssh-rsa", modulus: [0x01] + ff)) == 2041)
    }

    @Test func rsaBitsAreZeroForOtherKeysAndDamagedOnes() {
        let good = blob("ssh-rsa", modulus: [0, 0x80] + [UInt8](repeating: 1, count: 255))
        #expect(SSHSession.rsaBits(inKeyBlob: good.dropLast()) == 0)
        #expect(SSHSession.rsaBits(inKeyBlob: good.prefix(9)) == 0)
        #expect(SSHSession.rsaBits(inKeyBlob: Data()) == 0)
        #expect(SSHSession.rsaBits(inKeyBlob: blob("ssh-rsa", modulus: [0, 0])) == 0)
        #expect(SSHSession.rsaBits(inKeyBlob: blob("ssh-ed25519", modulus: [0x80, 1])) == 0)
    }
}

// MARK: - Symbols

/// A misspelled SF Symbol compiles, logs nothing anyone reads, and draws an empty
/// space exactly where the failure is being explained.
@MainActor
struct FailureSymbolTests {

    private func exists(_ name: String) -> Bool {
        NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil
    }

    @Test(arguments: ProbeFailure.allCases)
    func everyRemedySymbolExists(failure: ProbeFailure) {
        let symbol = UserFacingError.probeRemedy(failure).symbol
        #expect(exists(symbol), "\(failure.rawValue): \(symbol)")
    }

    @Test(arguments: [IncidentCategory.auth, .dns, .network, .timeout, .tlsIdentity, .cipher,
                      .tunSetup, .conflict, .proxy, .serverHalt, .unknown])
    func everyIncidentSymbolExists(category: IncidentCategory) {
        let symbol = ConnectionIncidentCard.presentation(for: category).symbol
        #expect(exists(symbol), "\(category.rawValue): \(symbol)")
    }

    @Test func theCheckCanFail() {
        #expect(!exists("checkmark.seal.trianglebadge.exclamationmark.fill"))
        #expect(!exists("seal.slash"))
    }
}
