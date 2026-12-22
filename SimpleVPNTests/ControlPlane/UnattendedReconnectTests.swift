// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  UnattendedReconnectTests.swift
//  "Can this VPN be brought back with nobody at the keyboard?" has to look where each
//  kind really keeps its sign-in. Answering no strands a saved change; answering yes
//  wrongly drops a live tunnel that cannot come back.
//

import Foundation
import Testing
@testable import SimpleVPN

@MainActor
struct UnattendedReconnectTests {
    private let id = UUID().uuidString

    private func controller(_ kind: VPNKind) -> VPNController {
        let vpn = VPNController()
        vpn.setProfilesForTesting([.init(id: id, name: "Test", server: "", status: .connected, kind: kind)])
        return vpn
    }

    private func sshConfig(_ method: SSHNetworkTunnelConfig.AuthMethod) -> SSHNetworkTunnelConfig {
        var config = SSHNetworkTunnelConfig()
        config.server = "ssh.example.test"
        config.username = "alex"
        config.authMethod = method
        return config
    }

    @Test func sshNetworkTunnelIsJudgedByItsOwnKeychainRecord() throws {
        let vpn = controller(.sshNetworkTunnel)
        defer { KeychainCredentialStore.deleteCredentials(profile: VPNController.sshNetKeyProfile(id)) }
        vpn.sshNetworkTunnelConfigs[id] = sshConfig(.password)
        #expect(!vpn.canReconnectUnattended(id: id))
        try vpn.setSSHNetworkTunnelSecrets(password: "fixture", privateKeyPEM: nil, certificatePEM: nil, for: id)
        #expect(vpn.canReconnectUnattended(id: id))
        // A saved password is no use to a tunnel that signs in with a key.
        vpn.sshNetworkTunnelConfigs[id] = sshConfig(.privateKey)
        #expect(!vpn.canReconnectUnattended(id: id))
    }

    @Test func anSSHAgentTunnelNeedsNothingSaved() {
        let vpn = controller(.sshNetworkTunnel)
        vpn.sshNetworkTunnelConfigs[id] = sshConfig(.agent)
        #expect(vpn.connectReadiness(for: id) == .ready)
        #expect(vpn.canReconnectUnattended(id: id))
    }

    @Test func aProxyTunnelNeedsASignInOnlyWhenItsProxyDoes() throws {
        let vpn = controller(.proxyTunnel)
        defer { KeychainCredentialStore.deleteCredentials(profile: id) }
        var config = ProxyTunnelConfig()
        config.upstream = "socks5://proxy.example.test:1080"
        config.requiresAuth = false
        #expect(config.connectProblem == nil)
        vpn.proxyTunnelConfigs[id] = config
        #expect(vpn.canReconnectUnattended(id: id))
        config.requiresAuth = true
        vpn.proxyTunnelConfigs[id] = config
        #expect(!vpn.canReconnectUnattended(id: id))
        try vpn.setProxyTunnelCredentials(username: "alex", password: "fixture", for: id)
        #expect(vpn.canReconnectUnattended(id: id))
    }

    @Test func aTypedPasswordIsReusableButACodeIsNot() {
        let vpn = controller(.openVPN)
        #expect(!vpn.canReconnectUnattended(id: id))
        vpn.transientCreds[id] = .init(username: "alex", password: "fixture")
        #expect(vpn.canReconnectUnattended(id: id))
        var auth = VPNAuthConfig()
        auth.requiresOTP = true
        vpn.authConfigs[id] = auth
        #expect(!vpn.canReconnectUnattended(id: id))
    }
}
