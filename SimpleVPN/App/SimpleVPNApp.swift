// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  SimpleVPNApp.swift
//  Three surfaces per the Apple HIG:
//   • main window  — connection only (ConnectionView)
//   • Manage VPNs  — dedicated management pane (ManageVPNsView)
//   • Settings     — ⌘, / SimpleVPN ▸ Settings, global config (SettingsView)
//  Plus a window-style menu-bar extra for quick connect/disconnect.
//

import SwiftUI
import AppKit
import NetworkExtension
import Sparkle

/// Settings keys: which of the app's two icons exist. Both default ON. The
/// Settings pane guards against turning both off (an invisible app).
let dockIconDefaultsKey = "ui.dockIcon"
let menuBarIconDefaultsKey = "ui.menuBarIcon"

/// Read a BOOL default that should be true when the key was never written
/// (UserDefaults.bool(forKey:) alone defaults to false).
func defaultsBool(_ key: String, initially: Bool) -> Bool {
    UserDefaults.standard.object(forKey: key) == nil ? initially : UserDefaults.standard.bool(forKey: key)
}

// SimpleVPNLauncher handles installation before any SwiftUI state is initialized.
struct SimpleVPNApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var vpn: VPNController
    @State private var control: ControlPlaneDispatcher
    /// Speaks connection transitions to VoiceOver ("Tig Lab connected") off the
    /// dispatcher's one event stream — see AccessibilityAnnouncer.
    @State private var announcer: AccessibilityAnnouncer
    /// The CLI's socket (ControlServer): hosts the SAME dispatcher out-of-process.
    private let controlServer = ControlServer()
    @AppStorage(publicIPLookupDefaultsKey) private var publicAddressLookup = true
    @State private var labels = LabelStore()
    @State private var ext: ExtensionController
    /// Self-healing for the system extension (ping → resession → upgrade →
    /// bounce → restart, consent-gated once anything is connected).
    @State private var extDoctor: ExtensionDoctor
    @State private var evaluator: ProfileEvaluator
    @State private var policy = PolicyStore()
    @State private var manualRouter = ManualRouter()
    /// "Take me to that setting" — the one intent behind the related-settings
    /// links in every help popover and the app-wide ⌘⇧F search. Shared, because
    /// the sender (a popover in any editor, or the search sheet) and the receiver
    /// (Manage VPNs, then the editor, then its tab) are different windows.
    @State private var settingsRouter = SettingsRouter()
    @State private var creationRequests = VPNCreationRequests()
    @State private var publicIP = PublicIPMonitor()
    @State private var endpointLocator = EndpointLocator()
    /// Endpoint speed measurements, shared so every server list agrees (and so a
    /// server is measured once, not once per surface).
    @State private var endpointProbes = EndpointProbeStore()
    @State private var topology = TopologyMonitor()
    @State private var compositions: CompositionStore = {
        guard VPNController.usesEmptyProfileFixture else { return CompositionStore() }
        let store = CompositionStore(defaults: nil)
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("-SimpleVPNProcessConditionsFixture") {
            let profileID = "fixture-app-routing"
            let route = VPNApplicationRoute(id: "curl", name: "Fixture Tool", signingIdentifier: "test.fixture.tool",
                                            designatedRequirement: "(always) and anchor apple", port: profileID)
            store.save(VPNComposition(id: "fixture-conditions", name: "Process Conditions Fixture",
                                      members: [.init(profileID: profileID, role: .split)], applicationRoutes: [route]))
        }
        #endif
        return store
    }()
    @State private var tunnels: SubprocessTunnelStore
    @State private var tunnelManager: SubprocessTunnelManager
    @State private var nativeVPN: NativeVPNManager
    @State private var wireguard = WireGuardStore(loadSaved: VPNController.permitsLiveCredentialBrokers)
    @State private var reachability: ReachabilityMonitor
    /// One derivation of "what is this connection doing", shared by every surface.
    @State private var linkState: LinkStateMonitor
    /// Sparkle. Automatic checks are OFF via Info.plist (SUEnableAutomaticChecks)
    /// until the Settings toggle turns them on, so starting the updater here
    /// neither phones out nor prompts — it only enables the manual menu check.
    private let updaterController = SPUStandardUpdaterController(
        startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
    /// Captured ONCE at launch: the menu-bar scene is included (or not) for
    /// the process lifetime. The obvious MenuBarExtra(isInserted:) API loops
    /// SwiftUI's menu builder on macOS 26 — makeMainMenu rebuilds forever, a
    /// permanent beachball at launch — so the toggle applies on next start
    /// instead (Settings says so). Do not "fix" this back to isInserted
    /// without profiling a launch.
    private let menuBarIconAtLaunch = defaultsBool(menuBarIconDefaultsKey, initially: true)

    init() {
        // First thing: make an AppKit exception crash nameable (the .ips drops the
        // reason string, so without this a display-cycle crash is undiagnosable).
        CrashDiagnostics.install()
        // linkState derives from the two stores, so it's built once here rather than
        // re-derived per surface (which is how the old per-view copies drifted).
        let tunnels = SubprocessTunnelStore(loadSaved: !VPNController.usesEmptyProfileFixture)
        _tunnels = State(initialValue: tunnels)
        let tunnelManager = SubprocessTunnelManager()
        _tunnelManager = State(initialValue: tunnelManager)
        let vpn = VPNController()
        let native = NativeVPNManager(loadSaved: !VPNController.usesEmptyProfileFixture)
        _nativeVPN = State(initialValue: native)
        native.gatewayCoordinator = vpn
        vpn.nativeConfigStore = native
        vpn.subprocessSessionStore = tunnelManager
        tunnelManager.gatewayCoordinator = vpn
        tunnelManager.configurationStore = tunnels
        vpn.openConnectRouteTargetProblem = { id in
            SubprocessTunnelManager.openConnectRouteTargetProblem(
                config: tunnels.tunnels.first { $0.id == id }, session: tunnelManager.live[id])
        }
        let evaluator = ProfileEvaluator()
        _evaluator = State(initialValue: evaluator)
        vpn.profileEvaluationProvider = { [weak vpn, weak evaluator] id in
            guard let text = vpn?.ovpnText(id: id) else { return nil }
            return evaluator?.evaluation(for: text)
        }
        vpn.allowsPasswordSaveEvaluator = { [weak vpn] id in
            vpn?.profileEvaluation(for: id)?.allowPasswordSave ?? true
        }
        let reach = ReachabilityMonitor()
        vpn.profilesDidChange = { [weak reach, weak vpn] profiles in
            let ids = Set(profiles.lazy.filter { $0.status == .connected }.map(\.id))
            reach?.setConnectedProfiles(ids) { [weak vpn] id in await vpn?.fetchStats(id: id) }
        }
        _vpn = State(initialValue: vpn)
        _reachability = State(initialValue: reach)
        _linkState = State(initialValue: LinkStateMonitor(vpn: vpn, reach: reach))
        // The control plane's one entry (UI, CLI, intents, future Tcl all route
        // through it) — built here so every surface shares the same instance.
        let dispatcher = ControlPlaneDispatcher(vpn: vpn)
        _control = State(initialValue: dispatcher)
        VPNIntentSupport.register(dispatcher)   // Shortcuts route through the same entry
        // VoiceOver announcements ride the same stream as the CLI's `watch` —
        // one more subscriber, no second status derivation.
        _announcer = State(initialValue: AccessibilityAnnouncer(dispatcher: dispatcher, vpn: vpn))
        // The extension doctor rides the same instances; it also installs the
        // stats-timeout wake-up into vpn. The CLI may never heal disruptively,
        // so while a consent-gated repair is pending, wire connects answer
        // "not ready — open the app" through the dispatcher seam.
        let ext = ExtensionController()
        _ext = State(initialValue: ext)
        let doctor = ExtensionDoctor(vpn: vpn, ext: ext)
        _extDoctor = State(initialValue: doctor)
        vpn.ensureExtensionReady = { [weak ext, weak doctor] in
            guard let ext else { return false }
            Task { [weak doctor] in await doctor?.checkUp(trigger: .connectGate) }
            if ext.isActivated { return true }
            if !ext.needsApproval { await ext.activate() }
            if !ext.isActivated { Self.postApprovalToast(ext) }
            return ext.isActivated
        }
        dispatcher.engineAttention = { [weak doctor] in doctor?.connectBlockedMessage }
        appDelegate.recoverSystemProxy = { [weak tunnelManager, weak vpn] in
            Task {
                if let error = await tunnelManager?.recoverSystemProxyAfterCrash() {
                    vpn?.lastError = "Couldn’t restore the system SOCKS proxy. " + error
                }
            }
        }
    }

    /// Deliberately jargon-free: this says what macOS wants and what to do, in the words
    /// someone who just wants their VPN would use. "System extension" is our problem, not
    /// theirs.
    private static func postApprovalToast(_ ext: ExtensionController) {
        ToastCenter.shared.post(
            "macOS needs your permission before SimpleVPN can make VPN connections.",
            symbol: "lock.shield", seconds: 12,
            actionTitle: "Allow\u{2026}") {
                Task { await ext.activate() }
            }
    }

    var body: some Scene {
        Window("SimpleVPN", id: "main") {
            ConnectionView(vpn: vpn, ext: ext, labels: labels)
                .opensSSOWindow()
                // Fills the diagnostic report's context from the environment, so a
                // report assembled from anywhere in the app can read live probe and
                // reachability facts instead of reporting them as "not recorded".
                .hostsDiagnosticReports()
                .environment(control)
                .environment(evaluator)
                .environment(policy)
                .environment(manualRouter)
                .environment(settingsRouter)
                .environment(creationRequests)
                .environment(publicIP)
                .environment(endpointLocator)
                .environment(endpointProbes)
                .environment(topology)
                .environment(compositions)
                .environment(reachability)
                .environment(linkState)
                .environment(ext)
                .environment(extDoctor)
                // THE STORES AND LIVE MANAGER THE CONNECT LIST READS. All three are
                // non-optional in ConnectionView: a missing dependency now fails at
                // the scene boundary instead of silently hiding an F5 row or leaving
                // its Connect button unable to act. Manage VPNs receives these same
                // instances, so both windows necessarily show and control the same
                // connection set.
                .environment(tunnels)
                .environment(tunnelManager)
                .environment(nativeVPN)
                .onChange(of: publicAddressLookup) { publicIP.startMonitoring() }
                .onChange(of: appDelegate.openBuffer.generation) {
                    // Finder double-click / Dock drop → the shared import pipeline.
                    vpn.handleImport(of: appDelegate.openBuffer.take())
                }
                .task {
                    let vpn = self.vpn
                    let tunnels = self.tunnels
                    let nativeVPN = self.nativeVPN
                    let tunnelManager = self.tunnelManager
                    let queryProfilesChanged: @MainActor () -> Void = { [weak vpn, weak nativeVPN, weak tunnelManager, weak tunnels] in
                        guard let vpn, let nativeVPN, let tunnelManager, let tunnels else { return }
                        var active: [String: String] = [:]
                        if nativeVPN.status == .connected, let id = nativeVPN.activeConfigID {
                            active[id] = nativeVPN.configs.first { $0.id == id }?.name ?? "Native VPN"
                        }
                        for config in tunnels.tunnels where tunnelManager.status(config.id) == .connected {
                            active[config.id] = config.name
                        }
                        vpn.setAuxiliaryDNSQueryProfiles(active)
                    }
                    nativeVPN.dnsQueryStatusDidChange = queryProfilesChanged
                    tunnelManager.dnsQueryStatusDidChange = queryProfilesChanged
                    queryProfilesChanged()
                    // Home (pre-VPN) vs egress (while connected) hinges on this.
                    // "Engaged", not "connected": the tunnel owns the default
                    // route before it says it is up.
                    PublicIPMonitor.isVPNActive = { [weak vpn, weak nativeVPN, weak tunnelManager] in
                        vpn?.anyEngaged == true || tunnelManager?.hasActive == true ||
                            [.connecting, .connected, .reasserting, .disconnecting].contains(nativeVPN?.status ?? .invalid)
                    }
                    // No VPN is speed-checked through its own tunnel.
                    endpointProbes.isProfileEngaged = { [weak vpn] id in
                        vpn?.isEngaged(id: id) ?? false
                    }
                    publicIP.startMonitoring()          // launch + every ~5 min
                    publicIP.watchTunnels { [weak vpn, weak nativeVPN, weak tunnelManager, weak tunnels] in
                        func phase(_ status: NEVPNStatus) -> PublicIPMonitor.TunnelPhase {
                            switch status {
                            case .connected: .connected
                            case .connecting, .reasserting, .disconnecting: .changing
                            default: .disconnected
                            }
                        }
                        // `status(for:)` rather than each engine's own status, so a VPN
                        // carried by a shared interface counts too.
                        var phases: [String: PublicIPMonitor.TunnelPhase] = [:]
                        for profile in vpn?.profiles ?? [] {
                            phases[profile.id] = phase(vpn?.displayStatus(for: profile.id) ?? profile.status)
                        }
                        for config in nativeVPN?.configs ?? [] {
                            phases[config.id] = phase(nativeVPN?.status(for: config.id) ?? .disconnected)
                        }
                        for config in tunnels?.tunnels ?? [] {
                            phases[config.id] = switch tunnelManager?.status(config.id) {
                            case .connected: .connected
                            case .connecting: .changing
                            case .disconnected, .failed, nil: .disconnected
                            }
                        }
                        return phases
                    }
                    if VPNController.permitsLiveCredentialBrokers { controlServer.start(dispatcher: control) }
                    vpn.routes.startMonitoring()        // PF_ROUTE default-route drift watch
                    vpn.dns.startMonitoring()           // SCDynamicStore DNS drift watch
                    vpn.proxies.startMonitoring()       // SCDynamicStore proxy drift watch
                    appDelegate.quitHandler = { reply in handleQuit(reply) }
                    // What virtual machines and containers are running, for the
                    // connect-time "this VPN is about to cut that off" warning
                    // (`vm.warn-on-connect`). `liveInterfaces()` rather than
                    // `topology.topology.interfaces`: the monitor only polls while
                    // something is watching the railroad, and a guest's subnet exists
                    // only while the guest does, so the answer has to be read now.
                    // `VirtualizationDiscovery` still owns the scan — the control plane
                    // never becomes a second one. (The diagnostic report gets the same
                    // closure from DiagnosticReportHost.)
                    // `snapshotOffMain`: the scan reads the filesystem and another process
                    // can stall it — on the main actor it froze the app outright.
                    vpn.virtualizationSnapshotProvider = {
                        // The switch is read HERE, per scan, not captured at launch:
                        // `detectionEnabled` is nonisolated precisely so turning detection
                        // off takes effect at once rather than at the next relaunch.
                        await VirtualizationDiscovery.snapshotOffMain(
                            interfaces: TopologyMonitor.liveInterfaces(),
                            detectionEnabled: VirtualizationSettings.detectionEnabled,
                            includeProtectedAppData: VirtualizationSettings.protectedUTMConfigurationAccessEnabled,
                            env: .live())
                    }
                    // The shared import pipeline (main-window drop/Import, Finder
                    // open) sniffs a config's real kind before assuming OpenVPN;
                    // anything else routes here to the same stores ManageVPNsView's
                    // own importer already uses, so a WireGuard/Cisco file dropped
                    // on the main window no longer fails with an OpenVPN-only error.
                    vpn.otherEngineImportHandler = { [weak vpn, weak tunnels, weak nativeVPN] kind, text, name in
                        switch kind {
                        case .wireGuard:
                            guard let vpn else { return .invalid(reason: "WireGuard isn't available right now.") }
                            let c = WireGuardConfig.parse(text, name: name)
                            do {
                                let id = try await vpn.createWireGuard(from: c)
                                return .imported(profileID: id, name: c.name)
                            } catch {
                                return .invalid(reason: error.localizedDescription)
                            }
                        case .cisco:
                            guard let tunnels, let nativeVPN else {
                                return .invalid(reason: "Import isn't available right now.")
                            }
                            switch CiscoImport.parse(text, name: name) {
                            case .anyConnect(let configs):
                                for c in configs { tunnels.save(c) }
                                guard let first = configs.first else {
                                    return .invalid(reason: "That file isn't a recognisable Cisco AnyConnect profile.")
                                }
                                return .imported(profileID: first.id, name: first.name)
                            case .pcf(let config, let secret, _):
                                do {
                                    try CiscoImport.storePCF(config, groupSecret: secret, save: nativeVPN.save)
                                    return .imported(profileID: config.id, name: config.name)
                                } catch {
                                    return .invalid(reason: "The group secret could not be saved to the Mac keychain.")
                                }
                            case .unrecognized:
                                return .invalid(reason: "That file isn't a recognisable Cisco .pcf or AnyConnect XML profile.")
                            }
                        case .openVPN:
                            return .invalid(reason: "")   // unreachable — routeNonOpenVPN filters this out
                        }
                    }
                    // One-time hand-off: WireGuard configs saved before the
                    // engine existed lived in a UserDefaults store; they become
                    // real packet-tunnel profiles now (same ids, so their
                    // keychain keys carry over). Needs the managers loaded
                    // first to be idempotent across launches.
                    guard await vpn.loadForWindow() else { return }
                    if VPNController.permitsLiveCredentialBrokers { await vpn.migrateLegacyWireGuardStore(wireguard) }
                    // Launch-time check-up, after loadAll so connected profiles
                    // are known: non-disruptive rungs run silently; anything
                    // that could drop a live tunnel stops for consent.
                    if !VPNController.usesEmptyProfileFixture { await extDoctor.checkUp(trigger: .launch) }
                }
                .tracksWindowActivity()
        }
        // `main` is a stable scene identity, so macOS restores position and any
        // manually chosen size. Until the first live resize, ConnectionView makes
        // a few content-state suggestions through its narrow SwiftUI window wrapper.
        .defaultLaunchBehavior(defaultsBool(dockIconDefaultsKey, initially: true) ? .presented : .automatic)
        .defaultSize(width: 900, height: 660)
        .commands {
            // SimpleVPN ▸ Install CLI… — links the bundled `simplevpn` tool onto
            // the PATH (admin prompt). Lives in the app menu, like VS Code's
            // "install 'code' command".
            CommandGroup(after: .appInfo) {
                Button("Install CLI…") { CLIInstaller.install() }
            }
            VPNCommands(vpn: vpn, tunnels: tunnelManager, nativeVPN: nativeVPN, updater: updaterController, settingsRouter: settingsRouter, creationRequests: creationRequests)
            DiagnosticsCommands(vpn: vpn, tunnels: tunnels)
        }

        Window("About SimpleVPN", id: "about") {
            // Injected so "Report an Issue" can quote the extension version and the
            // configured VPN *types* (counts only — see IssueReport).
            AboutView()
                .environment(vpn)
                .environment(tunnels)
                .environment(nativeVPN)
                .environment(wireguard)
        }
        .windowResizability(.contentSize)
        .commandsRemoved()

        Window("VPN Sign-In", id: "sso") {
            SSOAuthWindowView()
                .tracksWindowActivity()
        }
        .defaultSize(width: 520, height: 680)
        .windowResizability(.contentSize)
        .commandsRemoved()

        Window("Routes", id: "routes") {
            RouteGraphView(vpn: vpn)
                .environment(topology)
                .environment(reachability)
                .environment(linkState)
                .environment(ext)
                .tracksWindowActivity()
        }
        .defaultSize(width: 1000, height: 700)
        .commandsRemoved()

        Window("Network Tools", id: "tools") {
            NetworkToolsView(vpn: vpn)
                .environment(publicIP)
                .environment(reachability)
                .environment(linkState)
                .environment(ext)
                .environment(topology)
                // The staged check reads a saved VPN's own certificates, keys
                // and host-key settings, which live in these four stores.
                .environment(evaluator)
                .environment(tunnels)
                .environment(nativeVPN)
                .environment(wireguard)
                .tracksWindowActivity()
        }
        .defaultSize(width: 680, height: 680)
        .commandsRemoved()

        Window("Manage VPNs", id: "manage") {
            ManageVPNsView(vpn: vpn, labels: labels)
                .opensSSOWindow()
                .environment(topology)
                .environment(evaluator)
                .environment(endpointLocator)
                .environment(endpointProbes)
                .environment(publicIP)
                .environment(policy)
                .environment(manualRouter)
                .environment(settingsRouter)
                .environment(creationRequests)
                .environment(compositions)
                .environment(tunnels)
                .environment(tunnelManager)
                .environment(nativeVPN)
                .environment(wireguard)
                .environment(reachability)
                .environment(linkState)
                .environment(ext)
                .tracksWindowActivity()
        }
        .defaultSize(width: 560, height: 420)
        .commandsRemoved()

        Window("SimpleVPN Help", id: "manual") {
            ManualWindow()
                .environment(manualRouter)
        }
        .defaultSize(width: 1_000, height: 700)
        .commandsRemoved()

        Window("Crash Reports", id: "crash-reports") {
            CrashReportHistoryView(
                facts: IssueReport.gather(vpn: vpn, tunnels: tunnels,
                                          nativeVPN: nativeVPN, wireguard: wireguard))
        }
        .defaultSize(width: 820, height: 560)
        .commandsRemoved()

        Settings {
            SettingsView(ext: ext, labels: labels, updater: updaterController.updater)
                .environment(publicIP)
                .environment(endpointProbes)
                // So Sign-In Sources can NAME the VPNs that read a vault before
                // removing it, instead of orphaning them silently.
                .environment(vpn)
                // So Export & Import can reach EVERY kind of VPN. The subprocess
                // kinds (SSH, the SSL VPNs) and the OS's own kinds live in these two
                // stores rather than in NE preferences, and a "whole configuration"
                // export that only walked `vpn.profiles` would silently omit both.
                .environment(tunnels)
                .environment(nativeVPN)
                // So a route to an app-level setting (a `creds.*` global-search hit,
                // or "Configure…" on a sign-in chooser row) can select the tab.
                .environment(settingsRouter)
                .tracksWindowActivity()
        }

        menuBarScene
    }

    /// Included per the LAUNCH-TIME setting only, via a CONSTANT isInserted
    /// binding. Two dead ends first: a live @AppStorage binding sends macOS 26's
    /// menu builder into an infinite makeMainMenu loop (permanent beachball),
    /// and SceneBuilder has no `if` at all ("failed to produce diagnostic").
    /// A .constant binding gives the menu builder nothing reactive to cycle on.
    private var menuBarScene: some Scene {
        MenuBarExtra(isInserted: .constant(menuBarIconAtLaunch)) {
            MenuBarView(vpn: vpn, labels: labels)
                .environment(publicIP)
                .environment(compositions)
                .environment(tunnels)
                .environment(tunnelManager)
                .environment(nativeVPN)
                .environment(wireguard)
                .environment(reachability)
                .environment(linkState)
                .environment(ext)
                .tracksWindowActivity()
        } label: {
            MenuBarLabel(vpn: vpn, reachability: reachability,
                         tunnelManager: tunnelManager, nativeVPN: nativeVPN)
                // Menu-bar-only usage may never open the main window, so the
                // label (alive whenever the icon is) wires the quit gate too —
                // and watches for SSO sign-ins for the same reason.
                .task {
                    appDelegate.quitHandler = { reply in handleQuit(reply) }
                    await vpn.loadForWindow()
                }
                .opensSSOWindow()
        }
        .menuBarExtraStyle(.window)
    }

    /// The quit gate (see AppDelegate.applicationShouldTerminate): a tunnel
    /// lives in the system extension and would outlive the app, so quitting
    /// ALWAYS disconnects first — after a confirmation when apps demonstrably
    /// have live TCP connections riding the VPN (matched by their sockets'
    /// local address == the tunnel's in-tunnel address; named for humans).
    private func handleQuit(_ reply: @escaping (Bool) -> Void) {
        let active = vpn.profiles.filter { UI.isActive($0.status) }
        let nativeActive = UI.isActive(nativeVPN.status)
        func finishQuit() async {
            if let error = await tunnelManager.restoreSystemProxyForQuit() {
                let alert = NSAlert()
                alert.alertStyle = .warning
                alert.messageText = "Couldn’t restore the system SOCKS proxy"
                alert.informativeText = error + " You can review the SOCKS proxy in System Settings → Network."
                alert.addButton(withTitle: "Keep SimpleVPN Open")
                alert.addButton(withTitle: "Quit Anyway")
                reply(alert.runModal() == .alertSecondButtonReturn)
            } else { reply(true) }
        }
        guard !active.isEmpty || tunnelManager.hasActive || nativeActive else {
            Task { await finishQuit() }
            return
        }

        var tunnelAddrs: Set<String> = []
        for p in active {
            guard let s = reachability.stats(for: p.id) ?? TunnelStatsStore.read(profile: p.id) else { continue }
            if !s.tunnelIPv4.isEmpty { tunnelAddrs.insert(s.tunnelIPv4) }
            if let v6 = s.tunnelIPv6, !v6.isEmpty { tunnelAddrs.insert(v6) }
        }
        let apps = AppConnectionInspector.appsUsingTunnel(tunnelAddresses: tunnelAddrs)

        // Explicitly Void-returning: the reply is delivered from inside the task,
        // and quitting outlives it, so there is nothing to await or cancel.
        let disconnectAndGo: () -> Void = {
            Task {
                await vpn.disconnectAllAndWait()
                for id in tunnelManager.activeIDs { tunnelManager.disconnect(id) }
                if nativeActive { nativeVPN.disconnect() }
                await finishQuit()
            }
        }
        guard !apps.isEmpty else { disconnectAndGo(); return }

        let vpnName = active.count == 1 ? active[0].name : "your VPNs"
        let lines = apps.map {
            $0.connections > 1 ? "\u{2022}  \($0.name) (\($0.connections) connections)"
                               : "\u{2022}  \($0.name)"
        }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Quit and disconnect \(vpnName)?"
        alert.informativeText = "These apps are using the VPN right now:\n\n"
            + lines.joined(separator: "\n")
            + "\n\nQuitting disconnects the VPN, so whatever they\u{2019}re doing through it may be interrupted."
        alert.addButton(withTitle: "Disconnect and Quit")
        alert.addButton(withTitle: "Cancel")
        NSApp.activate()
        if alert.runModal() == .alertFirstButtonReturn { disconnectAndGo() } else { reply(false) }
    }
}

/// Receives Finder/Dock file-open events (the .ovpn document type) and buffers
/// them for the main window to import; brings the app forward so the outcome
/// is visible. Also owns two launch safety nets (see below).
final class AppDelegate: NSObject, NSApplicationDelegate, ObservableObject {

    @Observable
    final class FileOpenBuffer {
        private(set) var generation = 0
        private var urls: [URL] = []
        func add(_ new: [URL]) { urls.append(contentsOf: new); generation += 1 }
        func take() -> [URL] { defer { urls.removeAll() }; return urls }
    }

    let openBuffer = FileOpenBuffer()

    var recoverSystemProxy: (() -> Void)?

    /// Set by SimpleVPNApp once the stores exist. Called on every quit attempt;
    /// must call the reply exactly once: true = go ahead (tunnels already
    /// disconnected), false = the user cancelled.
    var quitHandler: ((@escaping (Bool) -> Void) -> Void)?

    /// True when THIS process is a second launch of this exact app installation
    /// — it exits immediately and must never run the quit handler (the tunnels
    /// belong to the first copy).
    private var isDuplicateInstance = false

    /// Quitting must never leave a tunnel behind: the tunnel lives in the
    /// system extension and would keep running after the app is gone. Every
    /// quit path (⌘Q, Dock, last-window-close) funnels through here, where the
    /// handler disconnects — after a confirmation if apps are mid-use.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard VPNController.permitsLiveCredentialBrokers, !isDuplicateInstance, let quitHandler else { return .terminateNow }
        quitHandler { proceed in
            NSApp.reply(toApplicationShouldTerminate: proceed)
        }
        return .terminateLater
    }

    /// The menu-bar icon state THIS process launched with (the scene is fixed
    /// per-launch — see menuBarIconAtLaunch in SimpleVPNApp). Behaviour must
    /// track the icon that's actually visible, not a setting that only takes
    /// effect next start.
    private lazy var menuBarIconAtLaunch = defaultsBool(menuBarIconDefaultsKey, initially: true)

    /// With a menu-bar icon, closing the window is just closing the window —
    /// the app (and its menu-bar presence) stays. Without one, a closed window
    /// would strand an invisible app, so closing the last window quits
    /// (which flows through applicationShouldTerminate → disconnect).
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        !menuBarIconAtLaunch
    }

    /// Opening SimpleVPN while it's already running means "show me the
    /// window" — the recovery path when both icons are off and the window was
    /// minimised. Un-minimise what exists; if nothing does, returning true
    /// lets SwiftUI recreate the main window.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        NSApp.activate()
        var restored = false
        for w in NSApp.windows where w.isMiniaturized { w.deminiaturize(nil); restored = true }
        return !(restored || hasVisibleWindows)
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        // simplevpn-sso:// URLs are SAML sign-in hand-offs for the in-app webview;
        // everything else is a .ovpn file open for the import pipeline.
        let sso = urls.filter { $0.scheme == "simplevpn-sso" }
        for u in sso { handleSSO(u) }
        let files = urls.filter { $0.scheme != "simplevpn-sso" }
        if !files.isEmpty { openBuffer.add(files) }
        NSApp.activate()
    }

    private func handleSSO(_ url: URL) {
        // simplevpn-sso://auth?u=<base64url of the real sign-in URL>
        guard let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let u = comps.queryItems?.first(where: { $0.name == "u" })?.value,
              let data = Data(base64URLEncoded: u),
              let s = String(data: data, encoding: .utf8),
              let target = URL(string: s) else { return }
        Task { @MainActor in SSOAuthModel.shared.request(target) }
    }

    /// A build launched from Xcode has the production bundle identifier, but it
    /// is a distinct installation from `/Applications/SimpleVPN.app`. Treating
    /// those builds as duplicates makes the installed app quit immediately
    /// during development (and can foreground an invisible test-host copy).
    static func isSameInstallation(ourBundleURL: URL?, otherBundleURL: URL?) -> Bool {
        guard let ourBundleURL, let otherBundleURL else { return false }
        return ourBundleURL.resolvingSymlinksInPath().standardizedFileURL
            == otherBundleURL.resolvingSymlinksInPath().standardizedFileURL
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // One running copy of this *installation*: a second `open -n` must not
        // fight the first over the tunnels. A developer/XCTest build has the
        // same bundle id, but is not the installed app and must not prevent the
        // installed app from launching. The test-host exception remains for a
        // test runner that happens to have launched the same installation.
        let isTestHost = !VPNController.permitsLiveCredentialBrokers
        let ourPID = ProcessInfo.processInfo.processIdentifier
        if !isTestHost, let bundleID = Bundle.main.bundleIdentifier,
           let other = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
               .first(where: {
                   $0.processIdentifier != ourPID
                       && Self.isSameInstallation(
                           ourBundleURL: Bundle.main.bundleURL,
                           otherBundleURL: $0.bundleURL)
               }) {
            isDuplicateInstance = true
            other.activate()
            NSApp.terminate(nil)
            return
        }

        // Dock icon preference (default: shown). Both icons off is allowed —
        // Settings warns about it — because relaunching from Applications
        // always brings the window back (see applicationShouldHandleReopen).
        NSApp.setActivationPolicy(defaultsBool(dockIconDefaultsKey, initially: true) ? .regular : .accessory)

        // Invalid launch (e.g. run straight from a DMG/quarantine → App Translocation):
        // the system extension and keychain group can't work from a randomized path.
        // Tell the user plainly and quit normally instead of misbehaving.
        if Bundle.main.bundlePath.contains("/AppTranslocation/") {
            let alert = NSAlert()
            alert.messageText = "Move SimpleVPN to Applications"
            alert.informativeText = "SimpleVPN is running from a temporary location and can't manage VPNs from here. Move SimpleVPN.app to the Applications folder and open it again."
            alert.alertStyle = .critical
            alert.addButton(withTitle: "Quit")
            alert.runModal()
            NSApp.terminate(nil)
            return
        }

        if !isTestHost { recoverSystemProxy?() }

        // Window-restoration safety net: macOS restores windows onto the display they
        // were last on. If that display identifier no longer exists ("invalid display
        // identifier" in SkyLight), the window is technically visible but appears
        // nowhere. Sweep restored windows and pull any screenless one back on-screen.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            for window in NSApp.windows
            where window.styleMask.contains(.titled) && window.isVisible && window.screen == nil {
                window.center()
                window.makeKeyAndOrderFront(nil)
            }
        }
    }
}

/// Menu-bar commands: a VPN menu with Manage… (⌘M-adjacent) and Disconnect (⇧⌘K).
extension FocusedValues {
    @Entry var selectedVPNTag: String?
}

private struct VPNCommands: Commands {
    @Bindable var vpn: VPNController
    let tunnels: SubprocessTunnelManager
    let nativeVPN: NativeVPNManager
    @FocusedValue(\.selectedVPNTag) private var selectedTag

    private var disconnectTarget: ConnectListing.DisconnectTarget? {
        .resolve(selection: selectedTag, profileIsActive: { vpn.isEngaged(id: $0) },
                 tunnelIsActive: tunnels.isActive, activeNativeID: UI.isActive(nativeVPN.status) ? nativeVPN.activeConfigID : nil)
    }

    let updater: SPUStandardUpdaterController
    let settingsRouter: SettingsRouter
    @Environment(\.openWindow) private var openWindow

    let creationRequests: VPNCreationRequests

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New VPN") {
                creationRequests.request()
                openWindow(id: "manage")
            }
            .keyboardShortcut("n", modifiers: [.command])
        }
        CommandGroup(replacing: .appInfo) {
            Button("About SimpleVPN") { openWindow(id: "about") }
            // The macOS-conventional home for updates: right under About.
            Button("Check for Updates\u{2026}") { updater.checkForUpdates(nil) }
        }
        CommandMenu("VPN") {
            Button("Import Configuration…") {
                openWindow(id: "main")
                vpn.importRequested = true       // ConnectionView presents the file panel
            }
            .keyboardShortcut("o", modifiers: [.command])
            Button("Manage VPNs…") { openWindow(id: "manage") }
                .keyboardShortcut("m", modifiers: [.command, .shift])
            Button("Network Tools…") { openWindow(id: "tools") }
                .keyboardShortcut("t", modifiers: [.command, .shift])
            Button("Routes…") { openWindow(id: "routes") }
                .keyboardShortcut("r", modifiers: [.command, .shift])
            // Every setting in every editor, searchable from anywhere — the
            // answer to "SimpleVPN has a setting for X, where is it?", which
            // used to require knowing which of six editors owned it.
            Button("Find a Setting\u{2026}") {
                openWindow(id: "manage")
                settingsRouter.requestFind()
            }
                .keyboardShortcut("f", modifiers: [.command, .shift])
            Divider()
            Button("Disconnect") {
                switch disconnectTarget {
                case .profile(let id): vpn.disconnect(id: id)
                case .tunnel(let id): tunnels.disconnect(id)
                case .native: nativeVPN.disconnect()
                case nil: break
                }
            }
            .keyboardShortcut("k", modifiers: [.command, .shift])
            .disabled(disconnectTarget == nil)
        }
    }
}

/// Raises the in-app "VPN Sign-In" window whenever an SSO request lands
/// (the simplevpn-sso:// handler feeding SSOAuthModel). Attached to every
/// long-lived surface — main window, Manage VPNs, the menu-bar label — because
/// the observer used to live only in the main window: an SSO connect started
/// from Manage VPNs or the menu bar with the main window closed sat at
/// "Connecting…" with nowhere to sign in. Duplicate fires are harmless
/// (openWindow on an open window just raises it).
private struct SSOWindowOpener: ViewModifier {
    @State private var sso = SSOAuthModel.shared
    @Environment(\.openWindow) private var openWindow

    func body(content: Content) -> some View {
        content.onChange(of: sso.generation) {
            if sso.pending != nil || sso.problem != nil { openWindow(id: "sso") }
        }
    }
}

extension View {
    func opensSSOWindow() -> some View { modifier(SSOWindowOpener()) }
}

// MenuBarView / MenuBarLabel live in MenuBarView.swift.
