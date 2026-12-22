// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Testing
@testable import SimpleVPN

/// Guards two boundary races: a stale NetworkExtension preference snapshot must
/// not revive a just-deleted VPN, and an `op://` item reference must reach the
/// 1Password well rather than be mistaken for a configuration-file URL.
@MainActor
struct ProfileRemovalAndDropTests {

    private func source(_ path: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8)
    }

    @Test func removalTombstoneFiltersStalePreferenceSnapshotsBeforeCredentialReads() throws {
        let controller = try source("SimpleVPN/ControlPlane/VPNController.swift")
        let crud = try source("SimpleVPN/ControlPlane/VPNController+CRUD.swift")

        #expect(controller.contains("locallyRemovedProfileIDs: Set<String>"))
        let guardIndex = try #require(controller.range(of: "guard !locallyRemovedProfileIDs.contains(id) else { continue }").map(\.lowerBound))
        let credentialIndex = try #require(controller.range(of: "credentialSources[id] =").map(\.lowerBound))
        #expect(guardIndex < credentialIndex,
                "a profile being removed must be skipped before its credential source is read")
        #expect(crud.contains("locallyRemovedProfileIDs.insert(id)"))
        #expect(controller.contains("func hideProfileWhileRemoving(id: String)"))
        #expect(crud.contains("hideProfileWhileRemoving(id: id)"))
        let removal = try #require(crud.components(separatedBy: "private func removeProfile(id:").last)
        #expect(removal.contains("locallyRemovedProfileIDs.remove(id)\n            throw error"),
                "a failed preference removal must clear the tombstone")
        let removeWrapper = try #require(crud.components(separatedBy: "private func removeProfile(id:").first)
        #expect(removeWrapper.contains("try await removeProfile(id: id, manager: current)\n        } catch {\n            await loadAll()"),
                "refresh only after the removal has released its configuration gate")
    }

    @Test func disappearingProfileReleasesOnlyItsCachedKeysAndEditorText() {
        let vpn = VPNController()
        for id in ["removed", "kept"] {
            vpn.ovpnSecretsCache[id] = ["key": "fixture"]
            vpn.ovpnTextCache[id] = "editor fixture"
            vpn.appliedOVPN[id] = "previous fixture"
        }
        vpn.forgetRemovedNetworkProfiles(["removed"])
        #expect(vpn.ovpnSecretsCache.keys.sorted() == ["kept"])
        #expect(vpn.ovpnTextCache.keys.sorted() == ["kept"])
        #expect(vpn.appliedOVPN.keys.sorted() == ["kept"])
    }

    @Test func disappearingProfileTakesItsProxyWithIt() {
        let vpn = VPNController()
        for id in ["removed", "kept"] {
            let intent = ProxyIntent(engine: id, mode: .manual(ProxyEndpoint(scheme: .http, host: "proxy.example", port: 8080)))
            vpn.pushedProxyIntents[id] = intent
            vpn.proxies.submit(intent, from: id)
        }
        vpn.forgetRemovedNetworkProfiles(["removed"])
        #expect(vpn.pushedProxyIntents.keys.sorted() == ["kept"])
        #expect(vpn.proxies.intents["removed"] == nil)
    }

    /// A deleted VPN's "over that VPN" rules must stop steering traffic into the target.
    @Test func removedSourceNoLongerRoutesIntoItsTarget() throws {
        let work = [RoutingRule(destination: "192.0.2.0/24", action: .overVPN(profileID: "target"))]
        let home = [RoutingRule(destination: "198.51.100.7", action: .overVPN(profileID: "target")),
                    RoutingRule(destination: "203.0.113.0/24", action: .overVPN(profileID: "other")),
                    RoutingRule(destination: "203.0.113.9", action: .overVPN(profileID: "target"), enabled: false),
                    RoutingRule(destination: "203.0.113.8")]
        let all: [(id: String, rules: [RoutingRule])] = [("work", work), ("home", home), ("target", work)]
        #expect(RouteDestStore.routed(into: "target", by: all).map(\.cidr) == ["192.0.2.0/24", "198.51.100.7/32"])
        #expect(RouteDestStore.routed(into: "target", by: all.filter { $0.id != "work" }).map(\.cidr) == ["198.51.100.7/32"])

        // Writing NetworkExtension preferences needs a live system, so hold the call sites.
        let crud = try source("SimpleVPN/ControlPlane/VPNController+CRUD.swift")
        let remove = try #require(crud.components(separatedBy: "func remove(id: String) async throws {").last?
            .components(separatedBy: "private func removeProfile(id:").first)
        #expect(remove.contains("await syncIncludes()"))
        #expect(try source("SimpleVPN/ControlPlane/VPNController.swift").contains("await syncIncludes(reconnecting: false)"))
    }

    @Test func credentialWellOwnsItsSourceDetectingDestinationWithoutAWindowWideAncestor() throws {
        let ui = try source("SimpleVPN/UI/Editors/ImportUI.swift")
        let firstConnect = try source("SimpleVPN/UI/Connection/FirstConnectSetupCard.swift")
        let connectionView = try source("SimpleVPN/UI/Connection/ConnectionView.swift")
        let endpointSection = try source("SimpleVPN/UI/Connection/EndpointSection.swift")

        #expect(!ui.contains("OVPNDropTarget"))
        #expect(!connectionView.contains(".ovpnDropTarget"),
                "a window-wide destination competes with the credential well before either handler can filter its payload")
        #expect(firstConnect.contains("Release to use this password item"))
        #expect(firstConnect.contains("regardless of which method is selected above"))
        #expect(firstConnect.contains("Browse 1Password"))
        #expect(firstConnect.contains(".onDrop(of: CredentialItemDrop.acceptedContentTypes"))
        #expect(firstConnect.contains("perform: acceptCredentialDrop"),
                "the visible well must directly own the same small handler proven by OnePasswordProbe")
        #expect(firstConnect.contains("CredentialItemDrop.canAccept(providers)"))
        #expect(firstConnect.contains("CredentialItemDrop.source(from: providers)"),
                "the drag payload, not the selected auth button, must choose the provider")
        #expect(firstConnect.contains("updated.kind = .applePasswords"))
        #expect(firstConnect.contains("OnePasswordDropItem.activeDragSnapshot()"))
        let dropModel = try source("SimpleVPN/Credentials/CredentialItemDrop.swift")
        #expect(dropModel.contains(".utf8PlainText, .plainText, .text, .url, .data"),
                "the target must negotiate through the public flavours exported by 1Password and Apple Passwords")
        #expect(!connectionView.contains("MainWindowOnboardingSizer"),
                "a full-window AppKit background prevents nested SwiftUI drop negotiation")
        let globe = try source("SimpleVPN/UI/Map/MetalGlobeView.swift")
        #expect(!endpointSection.contains("usesMetalSurface"))
        #expect(!globe.contains("NSViewRepresentable"))
        #expect(!globe.contains("MTKView"),
                "the textured globe must remain a SwiftUI shader so it cannot block nested external drop targets")
        #expect(globe.contains("ShaderLibrary.globeDay"))
        #expect(globe.contains("ShaderLibrary.globeNightLights"))
    }
}
