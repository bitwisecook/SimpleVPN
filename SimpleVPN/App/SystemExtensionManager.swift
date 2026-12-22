// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only

//
//  SystemExtensionManager.swift
//  Activates the packet-tunnel system extension (required before the tunnel can run).
//

import Foundation
import SystemExtensions
import os

/// Activates `com.bragi0.SimpleVPN.PacketTunnel` as a system extension.
/// Delegate callbacks arrive on `.main` (we pass that queue) and `activate()` is
/// main-actor, so touching `waiters` from them is safe; marked @unchecked
/// Sendable for that contract.
final class SystemExtensionManager: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {

    static let extensionIdentifier = "com.bragi0.SimpleVPN.PacketTunnel"
    private static let log = Logger(subsystem: "com.bragi0.SimpleVPN", category: "sysext")

    /// macOS deliberately accepts system-extension activation only from the
    /// system Applications folder.  Keeping this check here means every caller
    /// gives the same useful answer instead of sending a developer build to a
    /// System Settings switch that cannot possibly work.
    static func isEligibleForActivation(bundleURL: URL) -> Bool {
        let path = bundleURL.resolvingSymlinksInPath().standardizedFileURL.path
        return path == "/Applications" || path.hasPrefix("/Applications/")
    }

    static var isEligibleForActivation: Bool {
        isEligibleForActivation(bundleURL: Bundle.main.bundleURL)
    }

    /// Version of the .systemextension bundled inside this app (what activation installs).
    /// nonisolated so both the app (MainActor) and this manager can read it.
    static var bundledExtensionVersion: String {
        let url = Bundle.main.bundleURL.appendingPathComponent(
            "Contents/Library/SystemExtensions/\(extensionIdentifier).systemextension/Contents/Info.plist")
        guard let d = NSDictionary(contentsOf: url) else { return "unknown" }
        let v = d["CFBundleShortVersionString"] as? String ?? "?"
        let b = d["CFBundleVersion"] as? String ?? "?"
        return "v\(v) (build \(b))"
    }

    /// Everyone waiting for the ONE activation in progress. Approval can take
    /// minutes, and a caller that is overwritten rather than queued never returns —
    /// which leaves its VPN reserved, and "starting", until the app is relaunched.
    private var waiters: [CheckedContinuation<Void, Error>] = []
    /// The request whose failure is the answer. An earlier one that macOS reports
    /// as superseded by it is not.
    private var currentRequest: OSSystemExtensionRequest?
    private var awaitingApproval = false
    private let submit: (OSSystemExtensionRequest) -> Void
    /// Called (on main) when the system asks the user to approve in System Settings.
    var onNeedsApproval: (() -> Void)?

    /// `submit` is replaceable so tests can drive the delegate without asking macOS.
    init(submit: @escaping (OSSystemExtensionRequest) -> Void = {
        OSSystemExtensionManager.shared.submitRequest($0)
    }) {
        self.submit = submit
        super.init()
    }

    /// Single-flight: every caller gets the result of the activation in progress.
    /// While it waits for approval, calling again also resubmits it, so that an
    /// explicit "Allow…" can bring macOS's prompt back.
    @MainActor
    func activate() async throws {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            waiters.append(c)
            guard currentRequest == nil || awaitingApproval else { return }
            let req = OSSystemExtensionRequest.activationRequest(
                forExtensionWithIdentifier: Self.extensionIdentifier, queue: .main)
            req.delegate = self
            currentRequest = req
            awaitingApproval = false
            submit(req)
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        let finished = waiters
        waiters = []
        currentRequest = nil
        awaitingApproval = false
        for waiter in finished { waiter.resume(with: result) }
    }

    // MARK: OSSystemExtensionRequestDelegate (on .main)

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Self.log.log("system extension needs user approval")
        guard request === currentRequest else { return }
        awaitingApproval = true
        onNeedsApproval?()
    }

    func request(_ request: OSSystemExtensionRequest,
                 didFinishWithResult result: OSSystemExtensionRequest.Result) {
        // result 0 = completed, 1 = will complete after reboot
        Self.log.log("system extension activated: result=\(result.rawValue) bundled=\(Self.bundledExtensionVersion, privacy: .public)")
        // Any of our requests succeeding means the extension is active.
        finish(.success(()))
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Self.log.error("system extension failed: \(error.localizedDescription, privacy: .public)")
        // A request we replaced ends as "superseded". Its replacement has the answer.
        guard request === currentRequest else { return }
        finish(.failure(error))
    }

    // MARK: One-shot requests for the ExtensionDoctor (properties, deactivation)

    /// Ask systemextensionsd what copy of our extension is on the system, in
    /// the same format as `bundledExtensionVersion` so the doctor can compare
    /// them directly. nil when none is installed — the doctor must then stay
    /// quiet rather than raise an activation (and its approval dialog) uninvited.
    static func installedExtensionVersion() async -> String? {
        let driver = OneShotRequest()
        return (try? await driver.run(
            OSSystemExtensionRequest.propertiesRequest(
                forExtensionWithIdentifier: extensionIdentifier, queue: .main))) ?? nil
    }

    /// Protected traffic must reach the provider shipped with this app.
    static func requireCurrentProvider() async throws {
        let driver = OneShotRequest()
        driver.requiresEnabledProvider = true
        let version = try await driver.run(OSSystemExtensionRequest.propertiesRequest(
            forExtensionWithIdentifier: extensionIdentifier, queue: .main))
        guard let version, version == bundledExtensionVersion, !version.contains("?"), version != "unknown" else {
            throw ProfilePacketPolicy.failure("Activate the network extension bundled with this version of SimpleVPN before using packet routing. Open Settings → Network Extension.")
        }
    }

    /// Remove the extension — the doctor's engine restart (deactivate → activate),
    /// always consent-gated upstream. macOS may ask for an admin password.
    static func deactivate() async throws {
        let driver = OneShotRequest()
        _ = try await driver.run(
            OSSystemExtensionRequest.deactivationRequest(
                forExtensionWithIdentifier: extensionIdentifier, queue: .main))
    }

    /// One-shot driver for the delegate flows above. Separate from the shared
    /// manager because that tracks one activation and its waiters — a doctor
    /// probe mid-activation must not disturb it. Same thread contract as the
    /// manager: callbacks on `.main`, hence the @unchecked Sendable.
    private final class OneShotRequest: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
        var requiresEnabledProvider = false
        private var cont: CheckedContinuation<String?, Error>?

        /// Resolves to the found extension's version string (properties
        /// request), or nil (deactivation, or nothing installed).
        func run(_ request: OSSystemExtensionRequest) async throws -> String? {
            try await withCheckedThrowingContinuation { c in
                cont = c
                request.delegate = self
                OSSystemExtensionManager.shared.submitRequest(request)
            }
        }

        func request(_ request: OSSystemExtensionRequest,
                     foundProperties properties: [OSSystemExtensionProperties]) {
            // Answer extracted HERE: OSSystemExtensionProperties is not
            // Sendable, so a string crosses the continuation, not the objects.
            // Prefer the enabled copy — a superseded one awaiting cleanup is
            // not what's answering IPC.
            let enabled = properties.filter { $0.isEnabled && !$0.isAwaitingUserApproval && !$0.isUninstalling }
            let best = requiresEnabledProvider ? (enabled.count == 1 ? enabled.first : nil) : (enabled.first ?? properties.first)
            cont?.resume(returning: best.map { "v\($0.bundleShortVersion) (build \($0.bundleVersion))" })
            cont = nil
        }

        func request(_ request: OSSystemExtensionRequest,
                     actionForReplacingExtension existing: OSSystemExtensionProperties,
                     withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
            .replace
        }

        func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
            SystemExtensionManager.log.log("one-shot sysext request needs user approval")
        }

        func request(_ request: OSSystemExtensionRequest,
                     didFinishWithResult result: OSSystemExtensionRequest.Result) {
            // Deactivation lands here (properties requests answer above).
            cont?.resume(returning: nil); cont = nil
        }

        func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
            cont?.resume(throwing: error); cont = nil
        }
    }
}
