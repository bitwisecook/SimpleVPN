// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  VPNController+Gateway.swift
//  The routing face of VPNController: the thin default-gateway forwarders the
//  UI/menu call (the decision itself lives in RouteMediator — Docs/
//  StateMediators.md), per-VPN Custom Routing (the tier-2 pushed-intent
//  filters), the divert rules (route a destination around this VPN), and the
//  three mediator-host conformances that make this controller the live NE side
//  for the Route, DNS and Proxy mediators. Stored state (the routing-rule and
//  custom-routing caches) lives in VPNController.swift.
//

import Foundation
@preconcurrency import NetworkExtension
import os

extension VPNController {

    // MARK: Custom Routing (per-VPN pushed-intent filters — Mediators/CustomRouting.swift)


    /// The saved Custom Routing filter for a profile; identity (no-op) when none was set.
    /// Profiles with no NE manager (the native NEVPNManager kinds) read the UserDefaults
    /// fallback the setter wrote instead of a providerConfiguration blob.
    func customRouting(for id: String) -> CustomRoutingProfile {
        if let cached = customRoutingCache[id] { return cached }
        guard let proto = managers[id]?.protocolConfiguration as? NETunnelProviderProtocol else {
            return CustomRoutingFallbackStore().load(id)
        }
        return CustomRoutingProfile.decode(from: proto.providerConfiguration?["customrouting"] as? Data)
    }

    /// Persist a profile's Custom Routing filter (dropped entirely when empty) and
    /// LIVE-APPLY it immediately: re-arbitrate + push through the route/DNS/proxy appliers
    /// with no reconnect. Safe to call when the profile is offline — it then only persists
    /// and takes effect on the next connect.
    /// MDM `LockConfiguration` covers this exactly as it covers the engine
    /// settings — routes, DNS and the system proxy are connection settings, and
    /// the proxy sign-in is a keychain write. The guard lives HERE, below the UI,
    /// so the disabled tab is a courtesy rather than the enforcement point (the
    /// shape `setWireGuardConfig`/`setOverrides` already had).
    func setCustomRouting(_ profile: CustomRoutingProfile, for id: String) async throws {
        guard !ManagedPolicy.lockConfiguration else { throw Self.configLocked }
        let errors = CustomRoutingValidator.validate(profile, against: lastPushedIntent(for: id)).filter(\.isError)
        guard errors.isEmpty else { throw DNSQueryRoutingController.error(errors.map(\.message).joined(separator: "\n")) }
        let previousRouting = customRouting(for: id)
        guard let mgr = managers[id],
              let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol else {
            // No NE manager: the native NEVPNManager kinds live here permanently (their
            // filter — the custom proxy especially — must survive relaunch, so it goes
            // to the UserDefaults fallback store), and a fresh import lands here
            // transiently (the cache carries it until a real manager exists).
            filterActivity.retainRules(for: id, profile: profile)
            customRoutingCache[id] = profile
            CustomRoutingFallbackStore().save(profile, for: id)
            await applyCustomRouting(forProfile: id, previous: previousRouting)
            return
        }
        let previousProtocol = proto.copy() as? NETunnelProviderProtocol
        var conf = proto.providerConfiguration ?? [:]
        if let blob = profile.encodedBlob() { conf["customrouting"] = blob }
        else { conf.removeValue(forKey: "customrouting") }
        proto.providerConfiguration = conf
        mgr.protocolConfiguration = proto
        do { try await mgr.saveToPreferences() }
        catch {
            mgr.protocolConfiguration = previousProtocol
            throw error
        }
        try await mgr.loadFromPreferences()
        filterActivity.retainRules(for: id, profile: profile)
        customRoutingCache[id] = profile
        // The providerConfiguration blob is authoritative now — retire any fallback
        // entry a pre-manager save left behind.
        CustomRoutingFallbackStore().clear(id)
        await applyCustomRouting(forProfile: id, previous: previousRouting)
    }

    /// Live-reconcile entry point the UI calls on commit (Save / navigate-away). Re-projects
    /// the FILTERED intent for the mediators (captured ∘ filter, via the intent hooks) and
    /// applies changed resources through the existing appliers. Query-only edits do
    /// not reassert native DNS, IP routes or system proxy settings. When the profile
    /// isn't connected there is nothing live to re-project, so
    /// it is a no-op beyond the already-persisted config (which applies on next connect).
    /// Passing no previous profile explicitly reasserts all resources. The arbiters
    /// are pure and the appliers serialize changes and require acknowledgement.
    func applyCustomRouting(forProfile id: String, previous: CustomRoutingProfile? = nil) async {
        let current = customRouting(for: id)
        let routesChanged = previous.map { $0.routes != current.routes } ?? true
        let dnsChanged = routesChanged || (previous.map { $0.dns.nativeSettings != current.dns.nativeSettings } ?? true)
        let proxyChanged = routesChanged || (previous.map { $0.proxy != current.proxy } ?? true)
        if routesChanged {
            routes.reassertNow()
            await routes.waitUntilIdle()
        }
        // A gateway change affects DNS/proxy ownership; query-only edits affect neither.
        if dnsChanged { dns.reassertNow() }
        if proxyChanged { proxies.reassertNow() }
        syncDNSQueryRouting()
        if dnsChanged { await dns.waitUntilIdle() }
        if proxyChanged { await proxies.waitUntilIdle() }
    }

    // MARK: Default gateway (PolicyRouting.md Tier 2 — the ≤1-default-owner invariant)
    //
    // At most ONE connected VPN owns 0.0.0.0/0 (full-tunnel) at a time — macOS
    // will not arbitrate two full-tunnel providers, so this is enforced, not
    // hoped for. Every other connected VPN is demoted to split (its own subnets
    // only). The user picks the owner live between any connected VPN and Direct.
    // The pure decision logic lives in GatewayPolicy; this owns the live NE side.

    // The gateway decision + state now live in `routes` (RouteMediator). VPNController
    // keeps only the thin forwarders the UI/menu already call, plus the profile-derived
    // helpers the mediator asks it for through `RouteMediatorHost` (below). See
    // Docs/StateMediators.md — this is the behavior-preserving P1 extraction.

    /// Whether a connected profile can be the full-tunnel owner. (Delegates.)
    func canBeDefaultGateway(_ id: String) -> Bool { routes.canBeDefaultGateway(id) }
    /// The role a connected profile currently plays. (Delegates.)
    func gatewayRole(for id: String) -> GatewayRole { routes.gatewayRole(for: id) }
    /// The owner actually in force right now. (Delegates.)
    var effectiveGatewayOwner: String? { routes.effectiveGatewayOwner }
    /// What the traffic-path picture should show (engine truth). (Delegates.)
    var displayedGatewayOwner: String? { routes.displayedGatewayOwner }
    /// The owner the engines actually report. (Delegates.)
    var engineReportedGatewayOwner: String? { routes.engineReportedGatewayOwner }
    /// Show the default-gateway control when there's a choice to make. (Delegates.)
    var showsDefaultGatewayControl: Bool { routes.showsDefaultGatewayControl }
    /// Establish-time ownership prediction (RC3), passed via `startTunnel`. (Delegates.)
    func startWithInitialGateway(_ session: NETunnelProviderSession, profile id: String,
                                 options: [String: NSObject]) throws {
        let initialStatus = session.status
        try routes.startWithGateway(for: id, wantsDefault: routes.predictedGatewayOwned(id)) { owned in
            var start = options
            start["gatewayOwned"] = owned as NSNumber
            try session.startTunnel(options: start)
        }
        guard managers[id]?.connection === session,
              let token = connectionReservations.didSubmit(id, from: initialStatus) else { return }
        // Give macOS time to publish the start, then recheck once to surface
        // failures that never publish a transition out of the initial state.
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(3))
            guard let self, self.connectionReservations.expireSubmission(token, for: id) else { return }
            self.resyncStatuses()
        }
    }
    /// Removed managers cannot deliver their final status notification. Retire
    /// reservations, resolver overrides and pending samples before arbitration.
    func forgetRemovedNetworkProfiles(_ removed: Set<String>) {
        guard !removed.isEmpty else { return }
        for id in removed {
            forgetCachedProfile(id)
            routes.forgetSession(id)
            dns.forgetSession(id)
            pushedNetworkState[id] = nil
            pushedProxyIntents[id] = nil
            proxies.forgetSession(id)
        }
        networkStateSamples.invalidate()
        routes.reconcileGateway()
        dns.reconcile()
        proxies.reconcile()
    }

    /// The user picked a new default-gateway owner. (Delegates the atomic switch.)
    func setDefaultGateway(to newOwner: String?) async {
        // Guarded here (not just in the dispatcher): the Routes window's picker
        // calls this directly, and MDM's ForceKeepInsideVPN must bind it too.
        if let why = controlDenied(.setDefaultGateway(profile: newOwner)) { lastError = why; return }
        await routes.setDefaultGateway(to: newOwner)
    }

    /// Connected profiles, most-recently-connected FIRST (the deterministic
    /// tiebreak for auto-promotion). Falls back to name order when recency is
    /// unknown so the ordering is always total.
    var connectedProfiles: [Profile] {
        profiles.filter { $0.status == .connected }
            .sorted { a, b in
                let ta = lastConnectedAt[a.id] ?? .distantPast
                let tb = lastConnectedAt[b.id] ?? .distantPast
                if ta != tb { return ta > tb }
                return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
            }
    }

    /// The exit node this Tailscale profile would use as a gateway: its
    /// configured node if set, else the first available one the engine sees.
    private func tailscaleExitNode(for id: String) -> String {
        let c = tailscaleConfig(for: id)
        if c.useExitNode, !c.exitNode.isEmpty { return c.exitNode }
        return tailscaleStatuses[id]?.exitNodes.first(where: { $0.online })?.id ?? ""
    }

    /// Whether a profile's own config wants to carry everything (redirect-gateway
    /// / default route / exit node). Drives the "wants everything but isn't the
    /// default" demotion note and the initial-role assumption.
    func profileWantsFullTunnel(_ id: String) -> Bool {
        guard let p = profiles.first(where: { $0.id == id }) else { return false }
        switch p.kind {
        case .proxyTunnel:
            return proxyTunnelConfig(for: id).includeDefaultRoute
        case .tailscale:
            let c = tailscaleConfig(for: id)
            return c.useExitNode && !c.exitNode.isEmpty
        case .wireGuard:
            return wireGuardConfig(for: id).isFullTunnel
        case .sshNetworkTunnel:
            return sshNetworkTunnelConfig(for: id).includeDefaultRoute
        case .openVPN:
            return (ovpnText(id: id) ?? "").range(of: "redirect-gateway", options: .caseInsensitive) != nil
        case .ssh:
            return pointToPointSSHRoutes(for: id).map { !RoutePrefixMath.defaultRoutePrefixes(in: $0).isEmpty } ?? false
        default:
            return p.kind.isSSLVPN   // OpenConnect builds a full-tunnel by default
        }
    }

    /// The specific subnets a connected VPN carries besides (or instead of) the
    /// default route — the "X also routes …" line under the picker. Best-effort
    /// per engine; empty when we can't enumerate them.
    func gatewaySubnets(for id: String) -> [String] {
        if let prefixes = pushedNetworkState[id]?.advertisedPrefixes {
            return RoutePrefixMath.specificRoutes(in: prefixes)
        }
        guard let p = profiles.first(where: { $0.id == id }) else { return [] }
        switch p.kind {
        case .proxyTunnel:
            return proxyTunnelConfig(for: id).includedRoutes
        case .tailscale:
            let routes = tailscaleStatuses[id]?.config?.subnetRoutes ?? []
            return RoutePrefixMath.specificRoutes(in: routes)
        case .wireGuard:
            // The peer's allowed IPs besides the default routes.
            return RoutePrefixMath.specificRoutes(in: wireGuardConfig(for: id).allowedIPs)
        case .sshNetworkTunnel:
            let c = sshNetworkTunnelConfig(for: id)
            return c.includedRoutes
        case .ssh:
            return RoutePrefixMath.specificRoutes(in: pointToPointSSHRoutes(for: id) ?? [])
        default:
            return []
        }
    }

    private func pointToPointSSHRoutes(for id: String) -> [String]? {
        if let config = subprocessSessionStore?.configurationStore?.tunnels.first(where: { $0.id == id }) {
            return config.sshTunConfiguration?.network.routes
        }
        let proto = managers[id]?.protocolConfiguration as? NETunnelProviderProtocol
        guard let data = proto?.providerConfiguration?["sshTun"] as? Data,
              let config = try? JSONDecoder().decode(SSHTunConfiguration.self, from: data), config.problem == nil else { return nil }
        return config.network.routes
    }

    // MARK: Divert rules (route a destination around this VPN)


    func routingRules(for id: String) -> [RoutingRule] {
        if let cached = routingRulesCache[id] { return cached }
        let proto = managers[id]?.protocolConfiguration as? NETunnelProviderProtocol
        return RoutingRuleStore.decode(from: proto?.providerConfiguration?["routingRules"] as? Data)
    }

    /// Persist a profile's own rules (its excluded/divert destinations), then
    /// re-materialise every profile's "route into me" include-set and reconnect
    /// whatever's live so the change takes effect.
    @discardableResult
    func setRoutingRules(_ rules: [RoutingRule], for id: String) async -> String? {
        guard let mgr = managers[id],
              let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol else { return "This VPN is no longer available." }
        let previous = proto.providerConfiguration
        var conf = previous ?? [:]
        if let blob = RoutingRuleStore.encode(rules) { conf["routingRules"] = blob }
        else { conf.removeValue(forKey: "routingRules") }
        proto.providerConfiguration = conf
        mgr.protocolConfiguration = proto
        do {
            try await mgr.saveToPreferences()
        } catch {
            proto.providerConfiguration = previous
            return "Couldn’t save the routing rule. \(error.localizedDescription)"
        }
        try? await mgr.loadFromPreferences()
        routingRulesCache[id] = rules

        // The source profile's excludes changed → reconnect it.
        await reconnectIfActive(id)
        // Targets of any .overVPN rule need their include-set refreshed.
        await syncIncludes()
        return nil
    }

    private func reconnectIfActive(_ id: String) async {
        guard profiles.first(where: { $0.id == id }).map({ UI.isActive($0.status) }) == true else { return }
        beginReconfiguring(id); defer { endReconfiguring(id) }
        await reconnect(id: id)
    }

    /// Recompute, for every profile, the destinations *other* profiles route into
    /// it (the target side of `.overVPN`), write them to its providerConfiguration,
    /// and reconnect it if the set changed while live. `reconnecting: false` leaves a
    /// live session alone — for a repair nobody just asked for, which then applies
    /// the next time that VPN connects.
    func syncIncludes(reconnecting: Bool = true) async {
        for target in profiles {
            // A kind whose routes we don't own can't be handed a destination
            // (VPNKind.canAcceptRoutedInTraffic — Tailscale's netmap decides what a
            // tailnet carries; macOS owns the native kinds' table; SSH carries only
            // its forwards). The traffic-log menu no longer offers those targets, but
            // a rule stored before that check existed must not keep reconnecting a
            // VPN to install routes its engine will ignore.
            guard target.kind.canAcceptRoutedInTraffic else { continue }
            let dests = RouteDestStore.routed(into: target.id, by: profiles.map { ($0.id, routingRules(for: $0.id)) })
            guard let mgr = managers[target.id],
                  let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol else { continue }
            var conf = proto.providerConfiguration ?? [:]
            // Compare destinations, not bytes: JSON key order varies between launches.
            let saved = RouteDestStore.decode(from: conf["routingIncludes"] as? Data)
            if Set(saved.map(\.cidr)) == Set(dests.map(\.cidr)) { continue }   // no change for this target
            if let newBlob = RouteDestStore.encode(dests) { conf["routingIncludes"] = newBlob } else { conf.removeValue(forKey: "routingIncludes") }
            proto.providerConfiguration = conf
            mgr.protocolConfiguration = proto
            try? await mgr.saveToPreferences()
            try? await mgr.loadFromPreferences()
            if reconnecting { await reconnectIfActive(target.id) }
        }
    }

    func routedInUnsupportedReason(for target: Profile) -> String? {
        if target.kind.isSSLVPN { return openConnectRouteTargetProblem?(target.id) }
        return target.kind.routedInUnsupportedReason
    }

    @discardableResult
    func addRoutingRule(_ rule: RoutingRule, for id: String) async -> String? {
        switch rule.action {
        case .outside:
            guard ManagedPolicy.allowDivertOutside else { return "Your organization prevents routing traffic outside the VPN." }
        case .overVPN(let targetID):
            guard ManagedPolicy.allowDivertOverVPN else { return "Your organization prevents routing traffic over another VPN." }
            guard targetID != id, let target = profiles.first(where: { $0.id == targetID }) else {
                return "Choose another saved VPN for this route."
            }
            if let reason = routedInUnsupportedReason(for: target) { return reason }
        }
        var rules = routingRules(for: id)
        // Replace any existing rule for the same destination.
        rules.removeAll { $0.destination == rule.destination }
        rules.append(rule)
        return await setRoutingRules(rules, for: id)
    }

    func removeRoutingRule(id ruleID: String, for id: String) async {
        var rules = routingRules(for: id)
        rules.removeAll { $0.id == ruleID }
        await setRoutingRules(rules, for: id)
    }
}

// MARK: - RouteMediatorHost (the live NE side for the Route mediator)

extension VPNController: RouteMediatorHost {
    private var packetSettingsProfiles: [Profile] {
        let ids = routeVirtualProfileIDs
        let shared = compositionProfiles.filter { ids.contains($0.id) }
        let sharedIDs = Set(shared.map(\.id))
        return (profiles + Array(nativePacketProfiles.values)).filter {
            !sharedIDs.contains($0.id) && !isApplicationRouted($0.id)
        } + shared
    }
    /// Project the live profiles into the mediator's snapshot. Reads the observable
    /// `profiles` (and `lastConnectedAt`) so the mediator's computeds stay tracked.
    var routeProfiles: [RouteProfileInfo] {
        packetSettingsProfiles.map { p in
            RouteProfileInfo(
                id: p.id, name: p.name, kind: p.kind,
                connected: p.status == .connected,
                engaged: p.kind.isSingletonNative ? Self.isEngaged(p.status) : isEngaged(id: p.id),
                lastConnectedAt: lastConnectedAt[p.id],
                tailscaleHasExitNode: p.kind == .tailscale && !tailscaleExitNode(for: p.id).isEmpty,
                retainingRoutesDuringTransition: p.status == .reasserting || p.status == .disconnecting,
                ownedIPsec: p.kind.isSingletonNative,
                pointToPointSSH: p.kind == .ssh && pointToPointSSHRoutes(for: p.id) != nil)
        }
    }

    func routeSendGateway(full: Bool, to id: String) async -> String? {
        await sendMessage(full ? "gateway:full" : "gateway:split", to: id)
    }

    func routeApplyPrefixes(_ request: RouteApplyRequest, to id: String) async -> String? {
        guard let json = try? JSONEncoder().encode(request),
              let text = String(data: json, encoding: .utf8) else { return "error: invalid routes" }
        return await sendMessage("routes:apply:\(text)", to: id)
    }

    /// Apply gateway ownership to a Tailscale profile via its exit-node prefs path —
    /// the exact patch the inline code built.
    func routeApplyTailscaleGateway(full: Bool, to id: String) async -> String? {
        let patch: TailscalePrefsPatch
        if full {
            let node = tailscaleExitNode(for: id)
            guard !node.isEmpty else { return nil }   // not capable; leave as-is (no-op success)
            patch = TailscalePrefsPatch(acceptRoutes: nil, acceptDNS: nil,
                                        useExitNode: true, exitNode: node,
                                        exitNodeAllowLANAccess: tailscaleConfig(for: id).exitNodeAllowLANAccess,
                                        advertiseRoutes: nil)
        } else {
            patch = TailscalePrefsPatch(acceptRoutes: nil, acceptDNS: nil,
                                        useExitNode: false, exitNode: nil,
                                        exitNodeAllowLANAccess: nil, advertiseRoutes: nil)
        }
        return await pushTailscalePrefs(patch, id: id)
    }

    func routeReconnect(id: String) async { await reconnect(id: id) }

    @discardableResult
    func routeSampleEffectiveOwned(id: String) async -> Bool? {
        await fetchStats(id: id, timeout: 2)?.effectiveDefaultOwned
    }

    func routeWantsFullTunnel(id: String) -> Bool {
        if ManagedPolicy.forceKeepInsideVPN { return true }
        if virtualManager(for: id) != nil, let pushed = pushedNetworkState[id],
           pushed.defaultRouteV4 != nil || pushed.defaultRouteV6 != nil {
            return pushed.defaultRouteV4 == true || pushed.defaultRouteV6 == true
        }
        if nativePacketProfiles[id] != nil || virtualManager(for: id) != nil && nativeConfigStore?.configs.contains(where: { $0.id == id }) == true { return routeCanCarryDefault(id: id) }
        if let kind = profiles.first(where: { $0.id == id })?.kind, kind == .openVPN || kind.isSSLVPN,
           let pushed = pushedNetworkState[id], pushed.defaultRouteV4 != nil || pushed.defaultRouteV6 != nil {
            return pushed.defaultRouteV4 == true || pushed.defaultRouteV6 == true
        }
        return profileWantsFullTunnel(id)
    }
    func routeCanCarryDefault(id: String) -> Bool {
        if virtualManager(for: id) != nil, let pushed = pushedNetworkState[id],
           pushed.defaultRouteV4 != nil || pushed.defaultRouteV6 != nil {
            return pushed.defaultRouteV4 == true || pushed.defaultRouteV6 == true
        }
        if let routes = pointToPointSSHRoutes(for: id) {
            return !RoutePrefixMath.defaultRoutePrefixes(in: routes).isEmpty
        }
        if nativePacketProfiles[id] != nil || virtualManager(for: id) != nil && nativeConfigStore?.configs.contains(where: { $0.id == id }) == true {
            guard let pushed = pushedNetworkState[id], pushed.defaultRouteV4 != nil || pushed.defaultRouteV6 != nil else { return true }
            return pushed.defaultRouteV4 == true || pushed.defaultRouteV6 == true
        }
        guard let kind = profiles.first(where: { $0.id == id })?.kind else { return false }
        switch kind {
        case .wireGuard: return wireGuardConfig(for: id).isFullTunnel
        case .proxyTunnel: return proxyTunnelConfig(for: id).includeDefaultRoute
        case .sshNetworkTunnel: return sshNetworkTunnelConfig(for: id).includeDefaultRoute
        case .tailscale: return !tailscaleExitNode(for: id).isEmpty
        case .openVPN, .fortinet, .f5apm, .ciscoAnyConnect, .globalProtect, .juniper, .pulse, .arrayNetworks:
            if let pushed = pushedNetworkState[id], pushed.defaultRouteV4 != nil || pushed.defaultRouteV6 != nil {
                return pushed.defaultRouteV4 == true || pushed.defaultRouteV6 == true
            }
            return profileWantsFullTunnel(id)
        case .ikev2, .ipsec, .l2tp, .ssh: return false
        }
    }
    func routeAdvertisedPrefixes(id: String) -> [String] { gatewaySubnets(for: id) }
}

// MARK: - DNSMediatorHost (the live NE side for the DNS mediator)

extension VPNController: DNSMediatorHost {
    /// Project the live profiles into the DNS mediator's snapshot, sourcing each
    /// tunnel's DNS intent from the config we hold app-side. Best-effort: proxy-tunnels
    /// carry an explicit resolver list; other kinds' pushed DNS lands at the engine
    /// bridge (the tier-3 `DNS_PUSHED` capture seam) and reads back through the observed
    /// system resolvers the mediator already publishes.
    var dnsProfiles: [DNSProfileInfo] {
        packetSettingsProfiles.map { p in
            var resolvers: [String] = []
            var matchDomains: [String] = []
            var wantsCatchAll = false
            var searchDomains: [String] = []
            if p.kind == .proxyTunnel {
                let c = proxyTunnelConfig(for: p.id)
                resolvers = c.dnsServers
                searchDomains = c.searchDomains
                wantsCatchAll = c.includeDefaultRoute && !c.dnsServers.isEmpty
                matchDomains = wantsCatchAll ? [""] : []
            }
            if p.kind == .wireGuard {
                // wg-quick's DNS= servers become the catch-all resolver (that
                // is the directive's meaning); a config with no DNS= line
                // contributes nothing.
                let c = wireGuardConfig(for: p.id)
                resolvers = c.dns
                searchDomains = c.searchDomains
                wantsCatchAll = !c.dns.isEmpty
                matchDomains = wantsCatchAll ? [""] : []
            }
            if p.kind == .sshNetworkTunnel {
                // Same shape as the proxy tunnel, plus the far-side sentinel when
                // it is on — that address IS one of this tunnel's resolvers as far
                // as the arbiter is concerned, and omitting it would understate
                // what this VPN is asserting.
                let c = sshNetworkTunnelConfig(for: p.id)
                resolvers = SSHNetworkTunnelNetworkSettings.resolvers(for: c)
                searchDomains = c.searchDomains
                wantsCatchAll = c.includeDefaultRoute && !resolvers.isEmpty
                matchDomains = wantsCatchAll ? [""] : []
            }
            if let pushed = pushedNetworkState[p.id] {
                resolvers = pushed.dnsServers
                searchDomains = pushed.searchDomains ?? searchDomains
                matchDomains = pushed.dnsMatchDomains ?? []
                wantsCatchAll = !resolvers.isEmpty && (matchDomains.isEmpty || matchDomains.contains(""))
            } else if p.kind == .tailscale, let dns = tailscaleStatuses[p.id]?.config?.dns {
                resolvers = dns.nameservers
                searchDomains = dns.searchDomains
                matchDomains = dns.matchDomains
                wantsCatchAll = !resolvers.isEmpty && (matchDomains.isEmpty || matchDomains.contains(""))
            }
            if matchDomains.isEmpty, !wantsCatchAll { matchDomains = searchDomains }
            return DNSProfileInfo(
                id: p.id, name: p.name, kind: p.kind,
                connected: p.status == .connected,
                engaged: isEngaged(id: p.id),
                lastConnectedAt: lastConnectedAt[p.id],
                resolvers: resolvers, searchDomains: searchDomains,
                matchDomains: matchDomains, wantsCatchAll: wantsCatchAll,
                ownsPacketSettings: virtualManager(for: p.id) != nil || nativePacketManagers[p.id] != nil ||
                    (p.kind == .ssh && pointToPointSSHRoutes(for: p.id) != nil))
        }
    }

    var dnsDefaultOwner: String? {
        if let applied = routes.appliedPlan { return applied.owner }
        return routes.displayedGatewayOwner
    }

    var dnsVirtualProfileIDs: Set<String> { routeVirtualProfileIDs }

    func dnsApplyVirtual(_ requests: [String: DNSApplyRequest]) async -> Bool {
        let snapshot = routeVirtualProfileIDs
        let groups = Dictionary(grouping: snapshot.sorted(), by: { virtualMembers[$0] })
        let newCatchAll = requests.first { $0.value.matchDomains.contains("") }?.key
        let ownerGroup = newCatchAll.flatMap { virtualMembers[$0] }
        let ordered = groups.sorted {
            let aOwns = ownerGroup != nil && $0.key == ownerGroup
            let bOwns = ownerGroup != nil && $1.key == ownerGroup
            return aOwns == bOwns ? ($0.key ?? "") < ($1.key ?? "") : !aOwns
        }
        for (_, members) in ordered {
            guard let recipient = members.first, let manager = virtualManager(for: recipient) else { return false }
            let request = requests.filter { members.contains($0.key) }
            guard let data = try? JSONEncoder().encode(request),
                  await sendMessage("router:dns-plan:" + String(decoding: data, as: UTF8.self), to: recipient) == "ok",
                  virtualManager(for: recipient) === manager else { return false }
        }
        return true
    }

    /// SOLE-WRITER DNS apply: send ONE participant's arbitrated `NEDNSSettings` slice to
    /// its live session via the `dns:apply:` IPC (nil/empty ⇒ `dns:clear`), the same
    /// shape as `proxyApply`. Returns the engine ack, or `nil` when there is no live DNS
    /// applier for this tunnel (native kinds have no NETunnelProviderSession; the
    /// proxy-tunnel / Tailscale engines reply nil because they can't hot-swap DNS) — the
    /// realizer reads that nil as "fall back to reconnect".
    func dnsApply(_ request: DNSApplyRequest?, to id: String) async -> String? {
        guard let request else { return await sendMessage("dns:clear", to: id) }
        guard let json = try? JSONEncoder().encode(request),
              let text = String(data: json, encoding: .utf8) else { return nil }
        return await sendMessage("dns:apply:\(text)", to: id)
    }

    func dnsReconnect(id: String) async { await reconnect(id: id) }
}

// MARK: - ProxyMediatorHost (the live NE side for the Proxy mediator)

extension VPNController: ProxyMediatorHost {
    /// Project the live profiles into the Proxy mediator's snapshot. Pushed/SOCKS proxy
    /// detail for the subprocess kinds (SSH `-D`, ocproxy) is owned by the subprocess
    /// manager, not this controller, so those arrive as `.none` here and the mediator
    /// leans on the observed system proxy it publishes from SCDynamicStore — the
    /// intent-capture seam for populating them live is deliberately left clean (tier-3
    /// `PROXY_PUSHED`).
    var proxyProfiles: [ProxyProfileInfo] {
        profiles.filter { !isApplicationRouted($0.id) }.map { p in
            // The engine's ground-truth pushed proxy (from stats) is the OpenVPN
            // per-kind capture; other kinds contribute nothing (mode .none).
            let pushed = pushedProxyIntents[p.id]
            return ProxyProfileInfo(
                id: p.id, name: p.name, kind: p.kind,
                connected: p.status == .connected,
                engaged: isEngaged(id: p.id),
                lastConnectedAt: lastConnectedAt[p.id],
                mode: pushed?.mode ?? .none,
                manual: pushed?.manual,
                bypass: pushed?.bypass ?? [],
                excludeSimpleHostnames: pushed?.excludeSimpleHostnames ?? false,
                authSource: pushed?.authSource)
        }
    }

    var proxyDefaultOwner: String? {
        if let applied = routes.appliedPlan { return applied.owner }
        return routes.displayedGatewayOwner
    }

    func proxyReassert(owner: String) async { await reconnect(id: owner) }

    /// SOLE-WRITER proxy apply: send the arbitrated `NEProxySettings` decision to ONE
    /// tunnel's live session via the `proxy:apply:` IPC (nil ⇒ `proxy:clear`), the same
    /// shape as the `gateway:full|split` + DNS re-apply paths. Returns the engine ack
    /// (nil when there's no NE session — e.g. an SSH SOCKS kind that isn't ours to set).
    func proxyApply(_ request: ProxyApplyRequest?, to id: String) async -> String? {
        guard let request, !request.isEmpty else { return await sendMessage("proxy:clear", to: id) }
        guard let json = try? JSONEncoder().encode(request),
              let text = String(data: json, encoding: .utf8) else { return nil }
        return await sendMessage("proxy:apply:\(text)", to: id)
    }
}
