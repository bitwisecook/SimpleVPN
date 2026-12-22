// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  TunnelSettingsRulesTests.swift
//  Shared/SVPTunnelSettings.h: what a server's push may do to a tunnel's settings.
//  The bridges that call it live in the extension and need a live gateway, so the
//  decisions are pinned here and the wiring by a source check.
//

import Foundation
import NetworkExtension
import Testing
@testable import SimpleVPN

@MainActor
struct TunnelSettingsRulesTests {
    private func tunnel(v4: [NEIPv4Route]? = nil, v6: [NEIPv6Route]? = nil) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "203.0.113.1")
        if let v4 {
            let ip = NEIPv4Settings(addresses: ["10.8.0.2"], subnetMasks: ["255.255.255.0"])
            ip.includedRoutes = v4
            ip.excludedRoutes = [NEIPv4Route(destinationAddress: "192.168.1.0", subnetMask: "255.255.255.0")]
            settings.ipv4Settings = ip
        }
        if let v6 {
            let ip = NEIPv6Settings(addresses: ["fd00:8::2"], networkPrefixLengths: [64])
            ip.includedRoutes = v6
            settings.ipv6Settings = ip
        }
        return settings
    }
    private func v4Routes(_ settings: NEPacketTunnelNetworkSettings) -> [String]? {
        settings.ipv4Settings?.includedRoutes?.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
    }
    private func v6Routes(_ settings: NEPacketTunnelNetworkSettings) -> [String]? {
        settings.ipv6Settings?.includedRoutes?.map { "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)" }
    }
    private let subnet4 = NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0")
    private let subnet6 = NEIPv6Route(destinationAddress: "fd00:9::", networkPrefixLength: 48)
    private let both: SVPAddressFamilies = [.familyIPv4, .familyIPv6]

    // MARK: Blocked families

    @Test func blockedIPv6EntersAFullIPv4TunnelAndIsDropped() {
        let settings = tunnel(v4: [.default()])
        let lan = SVPExcludedRoute("fd12:3456::/64") as? NEIPv6Route
        let dropped = SVPApplyFamilyBlocks(settings, .familyIPv6, false, [lan as Any, SVPExcludedRoute("192.168.1.0/24") as Any])
        #expect(dropped == .familyIPv6)
        #expect(settings.ipv6Settings?.addresses == [SVPBlockedIPv6Address])
        #expect(v6Routes(settings) == ["::/0"])
        // The local network stays reachable, and only its own family's carve-outs apply.
        #expect(settings.ipv6Settings?.excludedRoutes?.map(\.destinationAddress) == ["fd12:3456::"])
        #expect(settings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) == ["192.168.1.0"])
        #expect(v4Routes(settings) == ["0.0.0.0/0.0.0.0"])
    }

    @Test func blockedIPv4EntersAFullIPv6TunnelAndIsDropped() {
        let settings = tunnel(v6: [.default()])
        #expect(SVPApplyFamilyBlocks(settings, .familyIPv4, false, []) == .familyIPv4)
        #expect(settings.ipv4Settings?.addresses == [SVPBlockedIPv4Address])
        #expect(v4Routes(settings) == ["0.0.0.0/0.0.0.0"])
    }

    /// `redirect-gateway` pushed as two halves is still a full tunnel.
    @Test func halfDefaultsCountAsOwningTheInternet() {
        let settings = tunnel(v4: [NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"),
                                   NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0")])
        _ = SVPApplyFamilyBlocks(settings, .familyIPv6, false, [])
        #expect(v6Routes(settings) == ["::/0"])
    }

    @Test func nothingBlockedChangesNothing() {
        let settings = tunnel(v4: [.default()])
        #expect(SVPApplyFamilyBlocks(settings, [], true, []) == [])
        #expect(settings.ipv6Settings == nil)
    }

    /// A split or demoted VPN has no default route, and must not take a whole family
    /// from the VPN (or the link) that does own it. Its engine still never sees it.
    @Test(arguments: [false, true]) func aSplitTunnelNeverCapturesAFamily(keepInside: Bool) {
        let settings = tunnel(v4: [subnet4])
        #expect(SVPApplyFamilyBlocks(settings, both, keepInside, []) == .familyIPv6)
        #expect(settings.ipv6Settings == nil)
        #expect(v4Routes(settings) == ["10.0.0.0/255.0.0.0"])
    }

    /// "Block unused" sets both flags whatever the server assigned, so an addressed
    /// family is in use and is never dropped.
    @Test func anAddressedFamilyIsCarriedNotBlocked() {
        let settings = tunnel(v4: [.default()], v6: [subnet6])
        #expect(SVPApplyFamilyBlocks(settings, both, false, []) == [])
        #expect(v6Routes(settings) == ["fd00:9::/48"])
    }

    @Test func keepInsideSendsTheRestOfAnAddressedFamilyToTheServer() {
        let settings = tunnel(v4: [.default()], v6: [subnet6])
        #expect(SVPApplyFamilyBlocks(settings, both, true, []) == [])
        #expect(v6Routes(settings) == ["fd00:9::/48", "::/0"])
        #expect(settings.ipv6Settings?.addresses == ["fd00:8::2"])

        let reversed = tunnel(v4: [subnet4], v6: [.default()])
        #expect(SVPApplyFamilyBlocks(reversed, both, true, []) == [])
        #expect(v4Routes(reversed) == ["10.0.0.0/255.0.0.0", "0.0.0.0/0.0.0.0"])
    }

    @Test func packetsAreDroppedByTheirOwnVersion() {
        #expect(SVPPacketInFamilies(Data([0x60, 0]), .familyIPv6))
        #expect(!SVPPacketInFamilies(Data([0x45, 0]), .familyIPv6))
        #expect(SVPPacketInFamilies(Data([0x45, 0]), both))
        #expect(!SVPPacketInFamilies(Data([0x60, 0]), []))
        #expect(!SVPPacketInFamilies(Data(), both))
    }

    // MARK: Gateway split-exclude and split-DNS

    private func excluded(_ entries: [String], keepInside: Bool = false) -> [String] {
        SVPGatewayExcludedRoutes(entries, keepInside).map { route in
            if let v4 = route as? NEIPv4Route { return "\(v4.destinationAddress)/\(v4.destinationSubnetMask)" }
            if let v6 = route as? NEIPv6Route { return "\(v6.destinationAddress)/\(v6.destinationNetworkPrefixLength)" }
            return "?"
        }
    }

    @Test func gatewayExclusionsBecomeRoutes() {
        #expect(excluded(["192.168.0.0/255.255.0.0", "198.51.100.7", "172.16.0.0/12", " 2001:db8::/32 "])
            == ["192.168.0.0/255.255.0.0", "198.51.100.7/255.255.255.255", "172.16.0.0/255.240.0.0", "2001:db8::/32"])
    }

    /// Everything refused here stays in the tunnel.
    @Test func gatewayCannotExcludeTheWholeInternet() {
        #expect(excluded(["0.0.0.0/0", "0.0.0.0/0.0.0.0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1",
                          "0.0.0.0/255.255.255.255", "10.0.0.0/255.0.255.0", "10.0.0.0/33", "10.0.0.0/-1",
                          "10.0.0.0/8/8", "10.0.0.0/", "host.example", ""]).isEmpty)
    }

    @Test func keepInsideIgnoresGatewayExclusions() {
        #expect(excluded(["192.168.0.0/16", "2001:db8::/32"], keepInside: true).isEmpty)
    }

    /// An exclusion holding the VPN's own resolver stays in the tunnel; the rest are kept.
    @Test func gatewayExclusionsNeverCoverTheTunnelsResolver() {
        let routes = SVPGatewayExcludedRoutes(["10.0.0.0/8", "192.168.0.0/16", "10.9.9.9", "2001:db8::/33", "2001:db8:8000::/33"], false)
        func kept(_ servers: [String]) -> [String] {
            SVPRoutesSparingResolvers(routes, servers).map { route in
                (route as? NEIPv4Route)?.destinationAddress ?? (route as? NEIPv6Route)?.destinationAddress ?? "?"
            }
        }
        #expect(kept(["10.1.2.3"]) == ["192.168.0.0", "10.9.9.9", "2001:db8::", "2001:db8:8000::"])
        #expect(kept(["2001:db8:8000::53"]) == ["10.0.0.0", "192.168.0.0", "10.9.9.9", "2001:db8::"])
        #expect(kept(["1.1.1.1", "not-an-address"]).count == 5)
        #expect(kept([]).count == 5)
    }

    @Test func splitDNSJoinsTheSearchDomainsAndNeverBecomesCatchAll() {
        #expect(SVPGatewayMatchDomains(["Corp.Example", "*.lab.example, .eng.example"], ["corp.example", "example.com"])
            == ["corp.example", "lab.example", "eng.example", "example.com"])
        #expect(SVPGatewayMatchDomains(["", " ", ".", "*", ","], []).isEmpty)
        #expect(SVPGatewayMatchDomains([], ["corp.example"]) == ["corp.example"])
    }

    // MARK: Wiring

    @Test func theBridgesApplyTheseRules() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        func source(_ path: String) throws -> String { try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8) }
        let openVPN = try source("PacketTunnel/Bridges/OpenVPN3Bridge.mm")
        #expect(openVPN.contains("bool tun_builder_set_allow_family(int af, bool allow) override"))
        #expect(openVPN.contains("SVPApplyFamilyBlocks(settings, _blockedFamilies, self.keepInside"))
        #expect(openVPN.contains("SVPPacketInFamilies(packet, dropped)"))
        let openConnect = try source("PacketTunnel/Bridges/OpenConnectBridge.mm")
        #expect(openConnect.contains("SVPGatewayExcludedRoutes(_capSplitExcludes ?: @[], self.keepInside)"))
        #expect(openConnect.contains("SVPGatewayMatchDomains(_capSplitDNS ?: @[]"))
        #expect(openConnect.contains("NSArray *gatewayExcluded = SVPRoutesSparingResolvers("))
        let provider = try source("PacketTunnel/PacketTunnelProvider.swift")
        #expect(provider.contains("b.keepInside = policyKeepInside"))
        #expect(provider.contains("b.keepInside = keepInside"))
    }
}
