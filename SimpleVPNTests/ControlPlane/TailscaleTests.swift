// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  TailscaleTests.swift
//  The Tailscale/Headscale engine cannot be exercised without a real tailnet, so
//  everything that CAN go silently wrong without one is pinned here: the JSON
//  contract with the Go shim (field names on both sides), the validation the
//  editor and the engine must agree on, and the netmap → NEPacketTunnelNetworkSettings
//  mapping — the one translation that can produce a tunnel which connects and
//  carries nothing.
//

import Foundation
import NetworkExtension
import Security
import Testing
@testable import SimpleVPN

@MainActor
struct TailscaleSignInTests {
    @Test func aRunningNodeClearsAnOldInitialFailure() {
        let vpn = VPNController()
        var status = TailscaleStatus()
        status.state = "Running"
        for result in [VPNController.TailscaleSignInResult.preparing, .failed] {
            vpn.tailscaleSignInResults["node"] = result
            #expect(!vpn.publishTailscaleStatus(status, id: "node"))
            #expect(vpn.tailscaleSignInResults["node"] == nil)
        }
    }

    @Test func aRunningNodeStillReportsAnExplicitRenewalFailure() {
        let vpn = VPNController()
        var status = TailscaleStatus()
        status.state = "Running"
        for result in [VPNController.TailscaleSignInResult.renewing, .renewalFailed] {
            vpn.tailscaleSignInResults["node"] = result
            #expect(!vpn.publishTailscaleStatus(status, id: "node"))
            #expect(vpn.tailscaleSignInResults["node"] == result)
        }
    }
}

struct TailscaleConfigTests {

    // MARK: Start-payload contract (must match Vendor/tailscale-engine/src/main.go)

    @Test func startConfigEncodesExactlyTheKeysTheEngineParses() throws {
        var c = TailscaleConfig()
        c.preset = .headscale
        c.controlURL = "https://headscale.example.com"
        c.hostname = "Jims-Mac"
        c.acceptRoutes = true
        c.acceptDNS = false
        c.useExitNode = true
        c.exitNode = "100.64.0.7"
        c.exitNodeAllowLANAccess = true
        c.advertiseRoutes = ["192.168.7.0/24"]

        let start = TailscaleStartConfig(config: c, authKey: "tskey-auth-secret",
                                         stateDir: "/Library/Application Support/SimpleVPN/tailscale/abc")
        let json = start.jsonString()
        let obj = try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])

        // startConfig in main.go: these names are the contract.
        let expected: Set<String> = ["controlURL", "hostname", "authKey", "stateDir", "userKeychainState", "nodeState",
                                     "acceptRoutes", "acceptDNS", "useExitNode", "exitNode",
                                     "exitNodeAllowLANAccess", "advertiseRoutes", "mtu"]
        #expect(Set(obj.keys) == expected)
        #expect(obj["controlURL"] as? String == "https://headscale.example.com")
        #expect(obj["authKey"] as? String == "tskey-auth-secret")
        #expect(obj["acceptDNS"] as? Bool == false)
        #expect(obj["exitNode"] as? String == "100.64.0.7")
        #expect(obj["mtu"] as? Int == 1280)
    }

    @Test func tailscalePresetNeverSendsAStaleHeadscaleURL() {
        var c = TailscaleConfig()
        c.preset = .headscale
        c.controlURL = "https://headscale.example.com"
        c.preset = .tailscale                       // user switched back
        #expect(c.effectiveControlURL.isEmpty)      // empty ⇒ Tailscale's own control plane
        let start = TailscaleStartConfig(config: c, authKey: "", stateDir: "/tmp/x")
        #expect(start.controlURL.isEmpty)
    }

    @Test func exitNodeIsClearedWhenTheToggleIsOff() {
        var c = TailscaleConfig()
        c.exitNode = "100.64.0.7"
        c.useExitNode = false
        let start = TailscaleStartConfig(config: c, authKey: "", stateDir: "/tmp/x")
        // Leaving the id in place would keep defaulting traffic through a peer
        // the user just deselected.
        #expect(start.exitNode.isEmpty)
    }

    @Test func aNonOwnerCannotEnableAnExitNodeAtEstablish() {
        var c = TailscaleConfig()
        c.useExitNode = true
        c.exitNode = "100.64.0.7"
        c.exitNodeAllowLANAccess = true
        let nonOwner = TailscaleStartConfig(config: c, authKey: "", stateDir: "/tmp/x", gatewayOwned: false)
        #expect(!nonOwner.useExitNode)
        #expect(nonOwner.exitNode.isEmpty)
        #expect(!nonOwner.exitNodeAllowLANAccess)
        let owner = TailscaleStartConfig(config: c, authKey: "", stateDir: "/tmp/x", gatewayOwned: true)
        #expect(owner.useExitNode)
        #expect(owner.exitNode == c.exitNode)
        #expect(c.useExitNode) // Ownership changes do not overwrite the saved preference.
    }

    @Test func redactedPayloadNeverCarriesTheAuthKey() {
        var start = TailscaleStartConfig(config: TailscaleConfig(), authKey: "tskey-auth-verysecret",
                                         stateDir: "/tmp/x")
        start.nodeState = "NODE_IDENTITY_CANARY"
        #expect(start.userKeychainState)
        #expect(!start.redactedJSONString().contains("NODE_IDENTITY_CANARY"))
        #expect(!start.redactedJSONString().contains("verysecret"))
        #expect(start.redactedJSONString().contains("<redacted>"))
        // An absent key must not be reported as a redacted one.
        let none = TailscaleStartConfig(config: TailscaleConfig(), authKey: "", stateDir: "/tmp/x")
        #expect(!none.redactedJSONString().contains("redacted"))
    }

    /// The Go twin is TestSharingFirstNetworkNeedsReconnect in contract_test.go.
    @Test func sharingAFirstNetworkAsksForAReconnect() {
        #expect(TailscalePrefsPatch.needsReconnect(engineReply: #"{"ok":true,"needsReconnect":true}"#))
        #expect(!TailscalePrefsPatch.needsReconnect(engineReply: #"{"ok":true}"#))
        #expect(!TailscalePrefsPatch.needsReconnect(engineReply: "not json"))
    }

    @Test func prefsPatchOmitsUnsetFields() throws {
        let patch = TailscalePrefsPatch(acceptDNS: false)
        let obj = try #require(try JSONSerialization.jsonObject(with: Data(patch.jsonString().utf8)) as? [String: Any])
        #expect(Set(obj.keys) == ["acceptDNS"])
        #expect(obj["acceptDNS"] as? Bool == false)
    }

    // MARK: Persistence

    @Test func configRoundTripsThroughItsBlob() {
        var c = TailscaleConfig()
        c.preset = .headscale
        c.controlURL = "https://hs.example.com"
        c.hostname = "mac"
        c.acceptRoutes = false
        c.acceptDNS = false
        c.useExitNode = true
        c.exitNode = "nodeidABC"
        c.exitNodeAllowLANAccess = false
        c.advertiseRoutes = ["10.0.0.0/8"]
        #expect(TailscaleConfig.decode(from: c.encodedBlob()) == c)
    }

    @Test func missingBlobAndGarbageBothGiveTheDocumentedDefaults() {
        for blob in [nil, Data("not json".utf8), Data("{}".utf8)] {
            let c = TailscaleConfig.decode(from: blob)
            #expect(c.preset == .tailscale)
            #expect(c.acceptRoutes)                 // on by default
            #expect(c.acceptDNS)                    // on by default
            #expect(!c.useExitNode)
            #expect(c.exitNodeAllowLANAccess)
            #expect(c.advertiseRoutes.isEmpty)
        }
    }

    @Test func unknownFieldsFromANewerAppDoNotBreakDecoding() {
        let blob = Data(#"{"preset":"headscale","controlURL":"https://x.example.com","somethingNew":42}"#.utf8)
        let c = TailscaleConfig.decode(from: blob)
        #expect(c.preset == .headscale)
        #expect(c.controlURL == "https://x.example.com")
        #expect(c.acceptRoutes)                     // absent ⇒ default, not false
    }

    // MARK: Control-URL validation (must mirror validateControlURL in main.go)

    @Test func headscaleAcceptsAnHTTPSURL() {
        #expect(TailscaleConfig.controlURLProblem("https://headscale.example.com", preset: .headscale) == nil)
        #expect(TailscaleConfig.controlURLProblem("https://vpn.example.co.uk:8443/", preset: .headscale) == nil)
    }

    @Test func plainHTTPIsRejected() {
        // The registration request carries this Mac's identity.
        #expect(TailscaleConfig.controlURLProblem("http://headscale.example.com", preset: .headscale) != nil)
    }

    @Test func garbageIsRejected() {
        for bad in ["headscale.example.com", "https://", "not a url at all", "ftp://x.example.com", "://x"] {
            #expect(TailscaleConfig.controlURLProblem(bad, preset: .headscale) != nil, "\(bad) should be rejected")
        }
    }

    /// The control URL is persisted in providerConfiguration, never the
    /// keychain — credentials embedded in it would be stored in the clear.
    @Test func credentialsInTheAddressAreRejected() {
        for bad in ["https://user:secret@headscale.example.com",
                    "https://user@headscale.example.com",
                    "https://user:secret@headscale.example.com:8443/",
                    "https://user:secret@headscale.example.com/path"] {
            #expect(TailscaleConfig.controlURLProblem(bad, preset: .headscale) != nil,
                    "\(bad) embeds credentials and must be rejected")
        }
        // An "@" beyond the authority is just a path — not a credential.
        #expect(TailscaleConfig.controlURLProblem("https://headscale.example.com/a@b", preset: .headscale) == nil)
    }

    @Test func headscaleRequiresAnAddressButTailscaleDoesNot() {
        #expect(TailscaleConfig.controlURLProblem("", preset: .headscale) != nil)
        #expect(TailscaleConfig.controlURLProblem("", preset: .tailscale) == nil)
    }

    // MARK: Advertised-CIDR validation (must mirror parseRoutes in main.go)

    @Test func validNetworksAreAccepted() {
        for good in ["192.168.1.0/24", "10.0.0.0/8", "fd00::/8", "0.0.0.0/1"] {
            #expect(TailscaleConfig.routeProblem(good) == nil, "\(good) should be accepted")
        }
    }

    /// `0.0.0.0/0` passed every other check and was then refused by the control
    /// server ("use --advertise-exit-node"), i.e. a silent connect failure. It's
    /// rejected here, and the message points at the setting that does what the
    /// user wanted.
    @Test func advertisingEverythingIsRejectedAndPointsAtTheExitNodeSetting() throws {
        #expect(TailscaleConfig.advertisePrefixLengthRange.lowerBound == 1)
        for zero in ["0.0.0.0/0", "::/0"] {
            let problem = try #require(TailscaleConfig.routeProblem(zero), "\(zero) should be rejected")
            #expect(problem.localizedCaseInsensitiveContains("internet traffic"))
        }
        // /1 is not the same mistake — it's merely unusual, and legal.
        #expect(TailscaleConfig.routeProblem("128.0.0.0/1") == nil)
    }

    @Test func hostBitsAreRejectedWithTheCorrectedSuggestion() throws {
        let problem = try #require(TailscaleConfig.routeProblem("192.168.1.7/24"))
        #expect(problem.contains("192.168.1.0/24"))
    }

    @Test func malformedNetworksAreRejected() {
        for bad in ["192.168.1.0", "banana", "10.0.0.0/33", "10.0.0.0/-1", "/24", "999.1.1.0/24", ""] {
            #expect(TailscaleConfig.routeProblem(bad) != nil, "\(bad) should be rejected")
        }
    }

    @Test func routeListSplittingHandlesTheWaysPeopleType() {
        #expect(TailscaleConfig.splitRoutes("192.168.1.0/24, 10.0.0.0/8") == ["192.168.1.0/24", "10.0.0.0/8"])
        #expect(TailscaleConfig.splitRoutes("192.168.1.0/24\n10.0.0.0/8") == ["192.168.1.0/24", "10.0.0.0/8"])
        #expect(TailscaleConfig.splitRoutes("  ").isEmpty)
        #expect(TailscaleConfig.routesProblem(["10.0.0.0/8", "nonsense"]) != nil)
        #expect(TailscaleConfig.routesProblem([]) == nil)
    }

    // MARK: Exit node (a tunnel that blackholes everything, previously ungated)

    /// Three shapes are legal because all three are what people have to hand:
    /// the machine's tailnet address, its stable node id, or its name.
    @Test func exitNodeAcceptsAnAddressAnIdOrAName() {
        for good in ["100.64.0.1", "100.101.102.103", "100.127.255.254",
                     "nabc123CDEF", "office-mac", "office-mac.tail1234.ts.net",
                     "fd7a:115c:a1e0::1"] {
            #expect(TailscaleConfig.exitNodeProblem(good) == nil, "\(good) should be accepted")
        }
        // Empty is "nothing chosen" — that's the toggle's question, not this one's.
        #expect(TailscaleConfig.exitNodeProblem("") == nil)
        #expect(TailscaleConfig.exitNodeProblem("   ") == nil)
    }

    @Test func exitNodeRejectsNetworksAndAddressesOffThisNetwork() throws {
        // A network, not a machine.
        #expect(TailscaleConfig.exitNodeProblem("100.64.0.0/10") != nil)
        // A real address, but not one this network hands out.
        let problem = try #require(TailscaleConfig.exitNodeProblem("8.8.8.8"))
        #expect(problem.contains("100.64"))
        #expect(TailscaleConfig.exitNodeProblem("192.168.1.10") != nil)
        #expect(TailscaleConfig.exitNodeProblem("100.63.255.255") != nil)  // just below the range
        #expect(TailscaleConfig.exitNodeProblem("100.128.0.0") != nil)     // just above it
        #expect(TailscaleConfig.exitNodeProblem("what is this") != nil)
    }

    /// The setting switched ON with nothing chosen started a tunnel that sent
    /// traffic NOWHERE — no default route to any machine, and no direct path
    /// either. Neither Save nor Connect checked it.
    @Test func exitNodeOnWithNothingChosenIsBlocked() throws {
        var c = TailscaleConfig()
        #expect(c.exitNodeSelectionProblem == nil)              // off: nothing to check
        c.useExitNode = true
        let problem = try #require(c.exitNodeSelectionProblem)
        #expect(!problem.isEmpty)
        c.exitNode = "100.64.0.9"
        #expect(c.exitNodeSelectionProblem == nil)
        c.exitNode = "8.8.8.8"
        #expect(c.exitNodeSelectionProblem != nil)              // chosen, but not a machine here
        // Switching the feature off stops it mattering again.
        c.useExitNode = false
        #expect(c.exitNodeSelectionProblem == nil)
    }

    // MARK: Non-blocking warnings

    @Test func hostnamesThatTailscaleWouldRewriteAreWarnedAboutNotBlocked() {
        #expect(TailscaleConfig.hostnameWarning("") == nil)
        #expect(TailscaleConfig.hostnameWarning("jims-mac") == nil)
        #expect(TailscaleConfig.hostnameWarning("mac2") == nil)
        // Tailscale silently sanitizes these, so the admin page shows a
        // different name than the one typed here.
        #expect(TailscaleConfig.hostnameWarning("Jim's MacBook Pro") != nil)
        #expect(TailscaleConfig.hostnameWarning("mac_underscore") != nil)
        #expect(TailscaleConfig.hostnameWarning(String(repeating: "a", count: 64)) != nil)
        #expect(TailscaleConfig.hostnameWarning(
            String(repeating: "a", count: TailscaleConfig.hostnameMaxLength)) == nil)
    }

    @Test func anAuthKeyThatDoesNotLookLikeOneIsANudgeNotABlock() {
        #expect(TailscaleConfig.authKeyWarning("tskey-auth-abc123", preset: .tailscale) == nil)
        #expect(TailscaleConfig.authKeyWarning("", preset: .tailscale) == nil)
        #expect(TailscaleConfig.authKeyWarning("abc123", preset: .tailscale) != nil)
        // Headscale's keys legitimately look different — never warn there.
        #expect(TailscaleConfig.authKeyWarning("abc123", preset: .headscale) == nil)
    }

    @Test func normalizedTrimsEverythingAndKeepsTheChosenExitNode() {
        var c = TailscaleConfig()
        c.controlURL = "  https://hs.example.com  "
        c.hostname = " office-mac\n"
        c.exitNode = " 100.64.0.9 "
        c.advertiseRoutes = [" 10.0.0.0/8 ", "", "   "]
        let n = c.normalized()
        #expect(n.controlURL == "https://hs.example.com")
        #expect(n.hostname == "office-mac")
        #expect(n.exitNode == "100.64.0.9")
        #expect(n.advertiseRoutes == ["10.0.0.0/8"])
        // The chosen machine is KEPT when the toggle is off — the start payload
        // already refuses to send it, and clearing it would throw away a choice.
        #expect(!n.useExitNode)
        #expect(n.normalized().exitNode == "100.64.0.9")
    }

    // MARK: State machine

    @Test func engineStateNamesMapToTheAppsStatus() {
        #expect(TailscaleBackendState(engineName: "Running").isConnected)
        #expect(TailscaleBackendState(engineName: "NeedsLogin").needsUserAction)
        #expect(TailscaleBackendState(engineName: "NeedsMachineAuth").needsUserAction)
        #expect(TailscaleBackendState(engineName: "InUseOtherUser").needsUserAction)
        #expect(!TailscaleBackendState(engineName: "Starting").needsUserAction)
        #expect(!TailscaleBackendState(engineName: "Starting").isConnected)
        #expect(TailscaleBackendState(engineName: "Stopped") == .stopped)
    }

    @Test func anUnknownStateFromANewerEngineDegradesRatherThanCrashing() {
        let s = TailscaleBackendState(engineName: "SomeFutureState")
        #expect(s == .noState)
        #expect(!s.isConnected)
        #expect(!s.needsUserAction)
    }

    @Test func statesThatStrandTheUserAreFiledAsIncidents() {
        #expect(TailscaleBackendState.needsLogin.incidentCategory == .auth)
        #expect(TailscaleBackendState.needsMachineAuth.incidentCategory == .auth)
        #expect(TailscaleBackendState.running.incidentCategory == nil)
        #expect(TailscaleBackendState.starting.incidentCategory == nil)
    }

    @Test func everyStateHasNonTechnicalStatusText() {
        for s in TailscaleBackendState.allCases {
            #expect(!s.displayText.isEmpty)
            #expect(!s.displayText.contains("ipn"))
            #expect(s.displayText.first!.isUppercase)
        }
    }

    // MARK: Status decoding

    @Test func statusDecodesTheEnginesPayload() throws {
        let json = """
        {"state":"Running","haveNodeKey":true,
         "selfIPs":["100.64.0.1","fd7a:115c:a1e0::1"],
         "selfDNSName":"jims-mac.tail1234.ts.net","selfHostName":"Jims-Mac",
         "magicDNSSuffix":"tail1234.ts.net","tailnet":"example.com",
         "peerCount":7,"peersOnline":4,
         "exitNodes":[{"id":"nABC","name":"nyc","hostName":"exit-nyc","ips":["100.64.0.9"],
                       "online":true,"active":false,"country":"United States","city":"New York"}],
         "exitNodeID":"","rxBytes":100,"txBytes":200,"health":["clock is skewed"],
         "packetsDropped":3}
        """
        let s = try #require(TailscaleStatus.decode(json: json))
        #expect(s.backendState == .running)
        #expect(s.primaryIPv4 == "100.64.0.1")
        #expect(s.primaryIPv6 == "fd7a:115c:a1e0::1")
        #expect(s.peersOnline == 4 && s.peerCount == 7)
        #expect(s.exitNodes.count == 1)
        #expect(s.exitNodes[0].pickerLabel == "nyc — New York, United States")
        #expect(s.health == ["clock is skewed"])
        #expect(s.packetsDropped == 3)
    }

    @Test func statusToleratesAnEmptyOrPartialPayload() throws {
        let s = try #require(TailscaleStatus.decode(json: "{}"))
        #expect(s.backendState == .noState)
        #expect(s.selfIPs.isEmpty)
        #expect(s.exitNodes.isEmpty)
        #expect(s.primaryIPv4.isEmpty)
        #expect(TailscaleStatus.decode(json: "not json") == nil)
    }

    @Test func stateEventDecodes() throws {
        let e = try #require(TailscaleStateEvent.decode(json: #"{"state":"NeedsLogin","authURL":"https://x/y"}"#))
        #expect(TailscaleBackendState(engineName: e.state) == .needsLogin)
        #expect(e.authURL == "https://x/y")
        #expect(e.message.isEmpty)
    }

    // MARK: Manual coverage

    @Test func everySettingHasAManualAnchorThatExists() throws {
        for spec in ["ts.control-url", "ts.hostname", "ts.auth-key", "ts.accept-routes",
                     "ts.accept-dns", "ts.exit-node", "ts.advertise-routes"] {
            let s = TailscaleView.specs[spec]
            #expect(!s.manualAnchor.contains("."))
            #expect(s.manualAnchor.hasPrefix("ts-"))
            #expect(!s.summary.isEmpty)
        }
        // The anchors are only useful if the manual actually has them.
        let url = try #require(Bundle(for: BundleToken.self).url(forResource: "manual", withExtension: "html")
                               ?? Bundle.main.url(forResource: "manual", withExtension: "html"))
        let html = try String(contentsOf: url, encoding: .utf8)
        for anchor in ["ts-what-is-it", "ts-control-url", "ts-hostname", "ts-auth-key",
                       "ts-accept-routes", "ts-accept-dns", "ts-exit-node", "ts-advertise-routes"] {
            #expect(html.contains("id=\"\(anchor)\""), "manual.html is missing #\(anchor)")
        }
    }

    // MARK: Kind wiring

    @Test func tailscaleIsAPacketTunnelKindWithNoOpenConnectProtocol() {
        #expect(VPNKind.tailscale.transport == .packetTunnel)
        #expect(VPNKind.tailscale.openconnectProtocol == nil)
        #expect(!VPNKind.tailscale.isSSLVPN)
        #expect(VPNKind(rawValue: "tailscale") == .tailscale)
        #expect(!VPNKind.tailscale.displayName.isEmpty)
    }

    @Test func serverAddressNamesTheCoordinationServer() {
        var c = TailscaleConfig()
        #expect(VPNController.tailscaleServerAddress(c) == "controlplane.tailscale.com")
        c.preset = .headscale
        c.controlURL = "https://hs.example.com:8443/"
        #expect(VPNController.tailscaleServerAddress(c) == "hs.example.com")
        c.controlURL = ""
        #expect(VPNController.tailscaleServerAddress(c).isEmpty)
    }

    @Test func defaultHostnameIsUsableAsAMachineName() {
        let h = VPNController.defaultTailscaleHostname()
        #expect(!h.isEmpty)
        #expect(!h.contains(" "))
        #expect(!h.contains("'"))
        #expect(!h.hasPrefix("-") && !h.hasSuffix("-"))
    }
}

/// Locates the test bundle's copy of the app resources.
private final class BundleToken {}

// MARK: - netmap → NEPacketTunnelNetworkSettings

struct TailscaleNetworkSettingsTests {

    private func config(_ json: String) throws -> TailscaleTunnelConfig {
        try #require(TailscaleTunnelConfig.decode(json: json))
    }

    @Test func splitTunnelMapsAddressesRoutesAndDNS() throws {
        let c = try config("""
        {"localAddrs":["100.64.0.1/32","fd7a:115c:a1e0::1/128"],
         "routes":["100.64.0.0/10","192.168.9.0/24","fd7a:115c:a1e0::/48"],
         "localRoutes":[],"subnetRoutes":[],"mtu":1280,
         "dns":{"nameservers":["100.100.100.100"],
                "searchDomains":["tail1234.ts.net"],
                "matchDomains":["tail1234.ts.net"]}}
        """)
        let s = try #require(TailscaleNetworkSettings.settings(for: c))

        // There is no server, so the "remote" is honestly this node itself.
        #expect(s.tunnelRemoteAddress == "100.64.0.1")
        #expect(s.mtu == 1280)

        let v4 = try #require(s.ipv4Settings)
        #expect(v4.addresses == ["100.64.0.1"])
        #expect(v4.subnetMasks == ["255.255.255.255"])
        #expect(v4.includedRoutes?.count == 2)
        #expect(v4.includedRoutes?.contains { $0.destinationAddress == "100.64.0.0" && $0.destinationSubnetMask == "255.192.0.0" } == true)

        let v6 = try #require(s.ipv6Settings)
        #expect(v6.addresses == ["fd7a:115c:a1e0::1"])
        #expect(v6.networkPrefixLengths == [128])
        #expect(v6.includedRoutes?.count == 1)

        let dns = try #require(s.dnsSettings)
        #expect(dns.servers == ["100.100.100.100"])
        #expect(dns.searchDomains == ["tail1234.ts.net"])
        // matchDomains present ⇒ split DNS: the tailnet resolver does not become
        // the Mac's primary one.
        #expect(dns.matchDomains == ["tail1234.ts.net"])
    }

    @Test func exitNodeProducesDefaultRoutesInBothFamilies() throws {
        let c = try config("""
        {"localAddrs":["100.64.0.1/32","fd7a:115c:a1e0::1/128"],
         "routes":["0.0.0.0/0","::/0"],"localRoutes":["192.168.1.0/24"],
         "subnetRoutes":[],"mtu":1280,"dns":{"nameservers":[],"searchDomains":[],"matchDomains":[]}}
        """)
        #expect(c.carriesDefaultRoute)
        let s = try #require(TailscaleNetworkSettings.settings(for: c))
        let v4 = try #require(s.ipv4Settings)
        #expect(v4.includedRoutes?.count == 1)
        #expect(v4.includedRoutes?.first?.destinationAddress == NEIPv4Route.default().destinationAddress)
        // "Keep using my local network" arrives as an excluded route.
        #expect(v4.excludedRoutes?.first?.destinationAddress == "192.168.1.0")
        let v6 = try #require(s.ipv6Settings)
        #expect(v6.includedRoutes?.first?.destinationAddress == NEIPv6Route.default().destinationAddress)
        #expect(v6.excludedRoutes == nil)
    }

    @Test func dnsOffLeavesTheMacsResolversAlone() throws {
        let c = try config("""
        {"localAddrs":["100.64.0.1/32"],"routes":["100.64.0.0/10"],
         "dns":{"nameservers":[],"searchDomains":[],"matchDomains":[]},"mtu":1280}
        """)
        // Installing an empty resolver would break every lookup on the machine.
        #expect(TailscaleNetworkSettings.settings(for: c)?.dnsSettings == nil)
    }

    @Test func dnsWithoutMatchDomainsBecomesThePrimaryResolver() throws {
        let c = try config("""
        {"localAddrs":["100.64.0.1/32"],"routes":["100.64.0.0/10"],
         "dns":{"nameservers":["100.100.100.100"],"searchDomains":["tail1234.ts.net"],"matchDomains":[]},
         "mtu":1280}
        """)
        let dns = try #require(TailscaleNetworkSettings.settings(for: c)?.dnsSettings)
        #expect(dns.matchDomains == nil || dns.matchDomains?.isEmpty == true)
        #expect(dns.searchDomains == ["tail1234.ts.net"])
    }

    @Test func ipv4OnlyNodeGetsNoIPv6Settings() throws {
        let c = try config(#"{"localAddrs":["100.64.0.1/32"],"routes":["100.64.0.0/10"],"mtu":1280}"#)
        let s = try #require(TailscaleNetworkSettings.settings(for: c))
        #expect(s.ipv4Settings != nil)
        #expect(s.ipv6Settings == nil)
    }

    @Test func noAddressesYetMeansNothingToApply() throws {
        // Registered but not yet given an address: applying empty settings would
        // tear down whatever is already in place.
        let c = try config(#"{"localAddrs":[],"routes":["100.64.0.0/10"],"mtu":1280}"#)
        #expect(TailscaleNetworkSettings.settings(for: c) == nil)
    }

    @Test func aMalformedRouteIsDroppedNotFatal() throws {
        let c = try config("""
        {"localAddrs":["100.64.0.1/32"],
         "routes":["100.64.0.0/10","garbage","10.0.0.0/99","192.168.0.0/16"],"mtu":1280}
        """)
        let v4 = try #require(TailscaleNetworkSettings.settings(for: c)?.ipv4Settings)
        #expect(v4.includedRoutes?.count == 2)   // losing one route beats losing the tunnel
    }

    @Test func zeroMTUFallsBackToTheEnginesDefault() throws {
        let c = try config(#"{"localAddrs":["100.64.0.1/32"],"routes":[],"mtu":0}"#)
        #expect(TailscaleNetworkSettings.settings(for: c)?.mtu == NSNumber(value: TailscaleStartConfig.defaultMTU))
    }

    @Test func prefixParsingCoversTheMaskArithmetic() {
        #expect(TailscaleNetworkSettings.parse("10.0.0.0/8")?.ipv4Mask == "255.0.0.0")
        #expect(TailscaleNetworkSettings.parse("100.64.0.0/10")?.ipv4Mask == "255.192.0.0")
        #expect(TailscaleNetworkSettings.parse("1.2.3.4/32")?.ipv4Mask == "255.255.255.255")
        #expect(TailscaleNetworkSettings.parse("0.0.0.0/0")?.isDefaultRoute == true)
        #expect(TailscaleNetworkSettings.parse("::/0")?.isDefaultRoute == true)
        #expect(TailscaleNetworkSettings.parse("fd00::/8")?.isIPv6 == true)
        for bad in ["10.0.0.0", "10.0.0.0/x", "nonsense/8", "10.0.0.0/33", "::/129"] {
            #expect(TailscaleNetworkSettings.parse(bad) == nil, "\(bad) should not parse")
        }
    }

    @Test func tunnelConfigToleratesAPartialPayload() throws {
        let c = try config("{}")
        #expect(c.localAddrs.isEmpty)
        #expect(c.mtu == TailscaleStartConfig.defaultMTU)
        #expect(!c.carriesDefaultRoute)
        #expect(TailscaleTunnelConfig.decode(json: "]not json[") == nil)
    }
}

@MainActor
struct TailscaleIdentityPersistenceTests {
    @Test func testProcessesCannotTakeOverLiveCredentials() {
        for marker in ["XCTestConfigurationFilePath", "XCTestBundlePath", "SIMPLEVPN_UI_TEST",
                       "SIMPLEVPN_UI_TEST_SUPPRESS_DNS_PROXY_ACTIVATION"] {
            #expect(!VPNController.permitsLiveCredentialBrokers(in: [marker: "1"]))
        }
        #expect(VPNController.permitsLiveCredentialBrokers(in: [:]))
    }

    @Test func reattachingToAnAlreadySavedIdentityDoesNotWrite() throws {
        try TailscaleIdentityPersistence.persist("fixture", checkingExisting: true) {
            "fixture"
        } write: { _ in Issue.record("A verified existing identity was rewritten") }
    }

    @Test func aNewIdentityMustBeReadBackExactly() throws {
        var record: String?
        try TailscaleIdentityPersistence.persist("updated", checkingExisting: true) {
            record
        } write: { record = $0 }
        #expect(record == "updated")
        do {
            try TailscaleIdentityPersistence.persist("next", checkingExisting: false) { "unexpected" } write: { _ in }
            Issue.record("Accepted an identity with a mismatched read-back")
        } catch let failure as TailscaleIdentitySaveError {
            #expect(failure.step == .verify)
            #expect(failure.canRetry)
            #expect(failure.errorDescription?.contains("unexpected") == false)
        }
    }

    @Test func readFailurePreservesTheIdentityAndReportsTheAccessFailure() {
        do {
            try TailscaleIdentityPersistence.persist("replacement", checkingExisting: true) {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))
            } write: { _ in Issue.record("Overwrote an unreadable identity") }
            Issue.record("Accepted an unreadable identity")
        } catch let failure as TailscaleIdentitySaveError {
            #expect(failure.step == .read)
            #expect(!failure.canRetry)
            #expect(failure.errorDescription?.contains("didn’t grant access") == true)
        } catch { Issue.record("Unexpected error type") }
    }
}
