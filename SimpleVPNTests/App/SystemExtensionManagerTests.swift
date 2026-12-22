// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import SystemExtensions
import Testing
@testable import SimpleVPN

@Suite("System extension location")
struct SystemExtensionManagerTests {
    @Test("activation is only eligible from the system Applications folder")
    func activationLocation() {
        #expect(SystemExtensionManager.isEligibleForActivation(
            bundleURL: URL(fileURLWithPath: "/Applications/SimpleVPN.app")))
        #expect(!SystemExtensionManager.isEligibleForActivation(
            bundleURL: URL(fileURLWithPath: "/Users/example/Library/Developer/Xcode/DerivedData/SimpleVPN.app")))
    }
}

/// Activation can wait minutes for System Settings, and people press Connect again
/// meanwhile. Every caller has to come back, or its VPN stays "starting" for good.
@Suite("System extension activation") @MainActor
struct SystemExtensionActivationTests {
    private final class Submitted { var requests: [OSSystemExtensionRequest] = [] }

    private let submitted = Submitted()
    private let manager: SystemExtensionManager
    private let controller: ExtensionController

    init() {
        let submitted = submitted
        manager = SystemExtensionManager(submit: { submitted.requests.append($0) })
        controller = ExtensionController(manager: manager, isEligible: { true })
    }

    private func settle() async { for _ in 0..<20 { await Task.yield() } }
    private func failure(_ code: OSSystemExtensionError.Code) -> NSError {
        NSError(domain: OSSystemExtensionErrorDomain, code: code.rawValue)
    }

    @Test func callersBeforeTheAnswerShareOneRequest() async {
        let first = Task { await controller.activate() }
        let second = Task { await controller.activate() }
        await settle()
        #expect(submitted.requests.count == 1)
        manager.request(submitted.requests[0], didFinishWithResult: .completed)
        await first.value
        await second.value
        #expect(controller.isActivated)
    }

    @Test func askingAgainDuringApprovalReprompsWithoutStrandingTheFirstCaller() async {
        let first = Task { await controller.activate() }
        await settle()
        manager.requestNeedsUserApproval(submitted.requests[0])
        await settle()
        #expect(controller.needsApproval)
        let second = Task { await controller.activate() }
        await settle()
        #expect(submitted.requests.count == 2)
        #expect(controller.status.hasPrefix("Waiting for approval"))
        // macOS retires the first request; that is not the answer.
        manager.request(submitted.requests[0], didFailWithError: failure(.requestSuperseded))
        await settle()
        #expect(controller.needsApproval && !controller.isActivated)
        manager.request(submitted.requests[1], didFinishWithResult: .completed)
        await first.value
        await second.value
        #expect(controller.isActivated && !controller.needsApproval)
    }

    @Test func aFailureReachesEveryCallerAndTheNextConnectMayAskAgain() async {
        let first = Task { await controller.activate() }
        await settle()
        manager.requestNeedsUserApproval(submitted.requests[0])
        await settle()
        let second = Task { await controller.activate() }
        await settle()
        // Superseded by something other than us: there is no later answer to wait for.
        manager.request(submitted.requests[1], didFailWithError: failure(.requestSuperseded))
        await first.value
        await second.value
        #expect(!controller.isActivated && !controller.needsApproval)
        #expect(controller.status.hasPrefix("Failed"))

        let retry = Task { await controller.activate() }
        await settle()
        #expect(submitted.requests.count == 3)
        manager.request(submitted.requests[2], didFinishWithResult: .completed)
        await retry.value
        #expect(controller.isActivated)
    }

    /// An SSL VPN used to skip the question entirely, so somebody whose only VPN was
    /// one never saw macOS's prompt.
    @Test func everyInProcessTunnelAsksForTheExtension() async throws {
        for kind in [VPNKind.ciscoAnyConnect, .ssh] {
            let vpn = VPNController()
            var asked = 0
            vpn.ensureExtensionReady = { asked += 1; return false }
            var config = SubprocessTunnelConfig()
            config.kind = kind
            config.server = "vpn.example.test"
            if kind == .ssh {
                config.sshMode = .netTunnel
                config.server = "192.0.2.1"
                config.username = "alex"
                config.sshAuthMethod = "password"
                config.sshPinnedHostKey = String(repeating: "a", count: 64)
                config.sshTun = SSHTunNetworkSettings(addresses: ["10.9.0.2/24"], routes: ["10.8.0.0/16"])
                try #require(config.sshTunProblem == nil)
            }
            let result = await OpenConnectProfileStore.start(config, password: nil, coordinator: vpn) { _ in }
            #expect(asked == 1, "\(kind.rawValue) started without asking")
            #expect(result != .started)
            #expect(!vpn.connectionReservations.isReserved(config.id))
        }
    }
}
