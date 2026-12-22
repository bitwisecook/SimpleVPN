// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  ManageVPNsView.swift
//  Dedicated VPN-management window: create / import / edit / remove / export.
//  Uses sidebar + / − controls, a window toolbar, and row context menus.
//

import SwiftUI
import UniformTypeIdentifiers

struct ManageVPNsView: View {
    @Bindable var vpn: VPNController
    @Bindable var labels: LabelStore

    @Environment(CompositionStore.self) private var compositions
    @Environment(SubprocessTunnelStore.self) private var tunnels
    @Environment(SubprocessTunnelManager.self) private var tunnelManager
    @Environment(NativeVPNManager.self) private var nativeVPN
    @Environment(SettingsRouter.self) private var settingsRouter: SettingsRouter?
    @Environment(\.dismiss) private var dismissWindow
    @Environment(VPNCreationRequests.self) private var creationRequests
    @State private var newVPN: VPNSetupDraft?
    @State private var setupFile: URL?
    @State private var creationFailure: UserFacingError?
    private static let newVPNTag = "new-vpn:"
    @State private var selection: String?
    @State private var selectionBeforeAdding: String?
    @FocusState private var sidebarFocused: Bool
    /// The app-wide "Find a Setting…" sheet (⌘⇧F, or the toolbar).
    @State private var showFindSetting = false

    /// Every configured VPN across all backends — "only one VPN" for the
    /// save-closes-the-window behaviour.
    private var totalVPNCount: Int {
        ConnectListing.standaloneProfiles(vpn.profiles, tunnels: tunnels.tunnels).count + tunnels.tunnels.count + nativeVPN.configs.count
    }

    /// Sidebar selection is tagged so rows never collide with NE profile ids.
    ///
    /// THE STRINGS COME FROM `ConnectListing` because the connect window's sidebar
    /// uses the same ones, and a settings route travelling between the two windows is
    /// resolved by tag. They used to be two private constants in two files that
    /// happened to agree; agreeing by construction is cheaper than remembering to.
    private static let tunnelTag = ConnectListing.tunnelTag
    private static let nativeTag = ConnectListing.nativeTag
    @State private var showImporter = false
    @State private var showDiscover = false
    /// The provider whose server list is being added to the selected VPN, or nil.
    /// One at a time by construction — a second sheet cannot be opened while this
    /// holds a value, which is also the privacy rule (consenting to Mullvad is not
    /// consenting to Nord).
    @State private var addingServersFrom: VPNServiceProvider?
    /// Configuration files being offered to ONE VPN as more servers — dropped on its
    /// row, or chosen from the menu item that must exist beside the drag
    /// (Docs/Accessibility.md rule 7). Window-level because a drop lands on whatever
    /// row is under the pointer, which is not necessarily the selected one.
    @State private var serverFilesRequest: ServerConfigurationRequest?
    @State private var ciscoNote: String?
    @State private var exportDoc: OVPNDocument?
    @State private var exportName = "config"
    @State private var showExporter = false
    /// What the pending export leaves out, in the user's words (empty = nothing).
    /// A note in the file is not enough on its own — nobody opens the file they
    /// just saved — so the app says it too, once, when the file is written.
    @State private var exportOmission = ""
    /// The WireGuard VPN whose WITH-KEYS export is awaiting consent, or nil. Consent
    /// is asked BEFORE the save panel: asking after the user has already named a file
    /// makes the question read as a formality to be dismissed.
    @State private var wgKeyExportTarget: String?
    @State private var seeded = false
    /// The settings route this window has already resolved a profile for. A route is
    /// STICKY (see `SettingsRouter.route`), and two callers now act on it — the
    /// generation change and this window appearing — so the generation is latched
    /// here exactly as `SettingRevealScrollState` latches the reveal's own.
    @State private var routedGeneration = 0
    @State private var editingComposition: VPNComposition?
    @State private var ruleActivity: RuleActivityTarget?
    @State private var pendingRemoval: RemovalTarget?

    /// A removal is named before it is performed.  The same target model powers
    /// the toolbar − button, Delete, and each row's context menu so none of
    /// those paths can silently become less careful than the others.
    private enum RemovalTarget: Identifiable {
        case profile(id: String, name: String)
        case tunnel(id: String, name: String)
        case native(id: String, name: String)
        case composition(id: String, name: String)

        var id: String {
            switch self {
            case let .profile(id, _): "profile:" + id
            case let .tunnel(id, _): "tunnel:" + id
            case let .native(id, _): "native:" + id
            case let .composition(id, _): "composition:" + id
            }
        }

        var name: String {
            switch self {
            case let .profile(_, name), let .tunnel(_, name), let .native(_, name), let .composition(_, name): name
            }
        }

        var message: String {
            switch self {
            case .profile:
                "This removes its VPN configuration and saved sign-in details from this Mac."
            case .tunnel, .native:
                "This removes this connection from this Mac."
            case .composition:
                "This removes this saved group. Its individual VPNs are unchanged."
            }
        }
    }

    var body: some View {
        lifecycleContent
    }

    /// The split view is deliberately one compiler boundary. SwiftUI's nested
    /// generic return types grow with every modifier; keeping the presentation
    /// layers below separate prevents an unrelated addition from making the whole
    /// window exceed the type checker's complexity budget.
    private var splitViewContent: some View {
        NavigationSplitView {
            sidebarList
            .safeAreaInset(edge: .bottom, spacing: 0) { sidebarActions }
            // A persisted narrow split must not override the usable row width.
            .frame(minWidth: 240)
            .navigationSplitViewColumnWidth(min: 240, ideal: 260, max: 400)
            // One focus section per column (Tab: sidebar → editor), and the
            // list takes initial focus so arrow keys pick a VPN immediately.
            .focusSection()
            .focused($sidebarFocused)
        } detail: {
            // Every editor gets the same split-view width contract. Some editors
            // already happened to declare a minimum frame; the F5/OpenConnect
            // editor did not, so its multiline notices could still be measured at
            // a zero-width proposal and pull both panes off screen.
            detailPane.editorPaneWidthFloor()
        }
        .frame(minWidth: 760, minHeight: 560)
        .toolbar {
            // MOVE UP / MOVE DOWN — also available in each row’s context menu,
            // and the reason the drag is allowed to exist at all: a drag-only
            // order is unusable without a pointer (Docs/Accessibility.md rule
            // 7). Same words, same refusals and same announcement as the
            // context-menu items and as the drag, because all three are this
            // one `ReorderCommands`.
            //
            // NO KEY EQUIVALENT, and that is deliberate rather than an
            // oversight: the editor pane in THIS window shows the servers
            // table, whose own pair already claims ⌘⌥↑/⌘⌥↓, and
            // `Reorder.swift` states the rule — at most one pair per window may,
            // because two make the shortcut ambiguous. These stay Tab-reachable,
            // which is what rule 7 actually asks for; the main window's sidebar
            // has no servers table and is free to take the shortcut.
            // Separate native items retain titles in AppKit's overflow
            // menu; a custom HStack becomes one unnamed overflow action.
            ReorderToolbarItems(commands: order.commands(for: selection))
            // "Export .ovpn…" USED TO BE HERE, on every selection regardless
            // of kind — including F5 BIG-IP APM, which has no `.ovpn`
            // representation at all (`.ovpn` is OpenVPN's format; OpenConnect
            // takes command-line arguments and has no config file). So the
            // item either did nothing or wrote a file that is not a real
            // thing, on a control whose subject was ambiguous anyway: a
            // toolbar acts on the WINDOW, and this window has a sidebar.
            //
            // It is a right-click on the row now — unambiguous by
            // construction — and offered only where a format exists
            // (`exportItems`). Never a DISABLED item either: for an export
            // that can never exist for a kind, absence is correct; disabled
            // is for something that could work once configured.
            //
            // Discoverable AND keyboard-reachable: a toolbar button here
            // and ⌘⇧F in the VPN menu, both opening the same sheet.
            ToolbarItem(placement: .primaryAction) {
                Button("Find a setting", systemImage: "text.magnifyingglass") { showFindSetting = true }
                .labelStyle(.iconOnly)
                .controlSize(.regular)
                .help("Find a setting in any VPN editor (\u{2318}\u{21E7}F)")
                .accessibilityLabel("Find a setting")
            }
        }
        // Note for anyone looking for this window by title (tests, scripting):
        // an embedded editor's own `.navigationTitle` REPLACES the window's on
        // macOS, so selecting a VPN retitles this window to that VPN's name —
        // right for the user, useless as a handle. The scene id ("manage") is
        // the stable handle; AppKit publishes it as the window's AX identifier.
        .navigationTitle("Manage VPNs")
        .focusedSceneValue(\.selectedVPNTag, selection)
    }

    private var documentPresentationContent: some View {
        splitViewContent
        .fileImporter(isPresented: $showImporter,
                      allowedContentTypes: Self.importTypes,
                      allowsMultipleSelection: true) { result in
            if case let .success(urls) = result { importFiles(urls) }
        }
        .fileExporter(isPresented: $showExporter, document: exportDoc, contentType: UI.ovpnType, defaultFilename: exportName + ".ovpn") { result in
            // Only on a file that actually got written, and only when something
            // was held back.
            if case .success = result, !exportOmission.isEmpty {
                ToastCenter.shared.post(exportOmission, symbol: "key.slash", tint: .indigo, seconds: 10)
            }
        }
    }

    private var confirmationContent: some View {
        documentPresentationContent
        // THE CONSENT PATH, UNWEAKENED by the move off the editor pane. The confirming
        // button carries `.destructive`, and NOTHING carries
        // `.keyboardShortcut(.defaultAction)`: Return and Escape both cancel, so the
        // leaky outcome is unreachable without reading and aiming at it. The title and
        // message name exactly which secrets this VPN would put in the file.
        .confirmationDialog(wgConsentTarget?.exportConsentTitle ?? "",
                            isPresented: wireGuardConsentPresented,
                            titleVisibility: .visible) {
            if let id = wgKeyExportTarget, let c = wgConsentTarget {
                Button(c.exportConsentConfirmTitle, role: .destructive) {
                    wgKeyExportTarget = nil
                    exportWireGuard(id, includingSecrets: true)
                }
            }
            Button("Cancel", role: .cancel) { wgKeyExportTarget = nil }
        } message: {
            Text(wgConsentTarget?.exportConsentMessage ?? "")
        }
        .confirmationDialog("Remove \(pendingRemoval?.name ?? "VPN")?",
                            isPresented: removalConfirmationPresented,
                            titleVisibility: .visible) {
            Button("Remove", role: .destructive) { confirmRemoval() }
            Button("Cancel", role: .cancel) { pendingRemoval = nil }
        } message: {
            Text(pendingRemoval?.message ?? "")
        }
    }

    private var importPresentationContent: some View {
        confirmationContent
        .alert("Config Imported", isPresented: ciscoNotePresented) {
            Button("OK", role: .cancel) { ciscoNote = nil }
        } message: { Text(ciscoNote ?? "") }
        .fileDropTarget { urls in
            if selection == Self.newVPNTag { setupFile = urls.first }
            else { importFiles(urls) }
        }
        // Attached ONCE for the window: the rows and the menu item write into
        // `serverFilesRequest`, this presents the file panel and the sheet. A drop on
        // a row is caught by that row's own target first, so a configuration dropped
        // on a VPN adds servers while one dropped anywhere else still imports.
        .serverConfigurationImport(vpn: vpn, request: $serverFilesRequest)
        .importOutcomeAlert(vpn: vpn)
    }

    private var sheetPresentationContent: some View {
        importPresentationContent
        .sheet(isPresented: $showDiscover) {
            DiscoverEndpointView { candidate in createFromDiscovery(candidate) }
        }
        .sheet(item: $ruleActivity) { target in
            RuleActivityView(vpn: vpn, target: target).tracksWindowActivity()
        }
        .sheet(item: $editingComposition) { comp in
            CompositionEditor(vpn: vpn, store: compositions, draft: comp) {}
        }
        .sheet(isPresented: $showFindSetting) { GlobalSettingsSearchView() }
        .sheet(item: $addingServersFrom, content: addServersSheet)
        .sheet(item: $creationFailure) { UserFacingErrorSheet(error: $0) }
    }

    private var lifecycleContent: some View {
        sheetPresentationContent
        .onChange(of: settingsRouter?.findGeneration ?? 0) { showFindSetting = true }
        // A route arriving from a related-settings link in another editor, or from
        // the global search: this window owns profile SELECTION, so it resolves
        // "which VPN has this setting" and leaves the tab and the reveal to the
        // editor (SettingsEditorShell).
        .onChange(of: settingsRouter?.generation ?? 0) { selectProfileForRoute() }
        // AND ON APPEAR, for the route that arrives from ANOTHER WINDOW. The connect
        // list's "Fix This…" banner routes before opening this window, so by the time
        // this view exists the generation has already changed and the `onChange`
        // above never fires for it — the same shape of miss `SettingsRevealScroll`
        // documents for a cross-tab reveal. `selectProfileForRoute` acts at most once
        // per generation, so having two callers is free.
        .onAppear { selectProfileForRoute() }
        .onChange(of: order.allTags) { oldTags, newTags in
            guard seeded else { seedInitialSelection(); return }
            guard selection != Self.newVPNTag else { return }
            selection = ConnectListing.selection(afterRemovingFrom: oldTags, available: newTags, selected: selection)
        }
        .alert("No VPN for that setting", isPresented: unroutableAlertPresented) {
            Button("OK", role: .cancel) { settingsRouter?.unroutableMessage = nil }
        } message: { Text(settingsRouter?.unroutableMessage ?? "") }
        .onChange(of: creationRequests.generation) { consumeCreationRequest() }
        .task {
            await loadInitialState()
            consumeCreationRequest()
        }
    }

    private var wireGuardConsentPresented: Binding<Bool> {
        Binding(
            get: { wgKeyExportTarget != nil },
            set: { if !$0 { wgKeyExportTarget = nil } })
    }

    private var removalConfirmationPresented: Binding<Bool> {
        Binding(
            get: { pendingRemoval != nil },
            set: { if !$0 { pendingRemoval = nil } })
    }

    private var ciscoNotePresented: Binding<Bool> {
        Binding(
            get: { ciscoNote != nil },
            set: { if !$0 { ciscoNote = nil } })
    }

    private var unroutableAlertPresented: Binding<Bool> {
        Binding(
            get: { settingsRouter?.unroutableMessage != nil },
            set: { presented in
                if !presented { settingsRouter?.unroutableMessage = nil }
            })
    }

    private func loadInitialState() async {
        if await vpn.loadForWindow() {
            compositions.prune(existingProfileIDs: Set(vpn.profiles.map(\.id)))
        }
        seedInitialSelection()
    }

    private func seedInitialSelection() {
        guard !seeded else { return }
        // A route or a sidebar click can arrive while loadAll suspends. Never
        // replace that explicit selection with a late initial default.
        if selection != nil { seeded = true; return }
        let initial: String?
        if let wanted = settingsRouter?.route?.profileID {
            initial = sidebarTag(for: wanted)
        } else {
            let tags = order.allTags
            initial = vpn.selectedID.flatMap { tags.contains($0) ? $0 : nil } ?? tags.first
        }
        // loadAll can be superseded by another load revision. The rows' change
        // retries this initial choice when that newer load actually publishes.
        // Empty installations stay unseeded until a connection is available.
        guard let initial else { return }
        selection = initial
        seeded = true
        sidebarFocused = true
    }

    /// Keeping the selection lookup out of the already-large modifier chain also
    /// gives Swift's type checker a small, concrete expression to solve.
    private var selectedProfile: VPNController.Profile? {
        guard let selection else { return nil }
        return vpn.profiles.first { $0.id == selection }
    }

    @ViewBuilder
    private func addServersSheet(_ provider: VPNServiceProvider) -> some View {
        if let profile = selectedProfile {
            AddServersFromProviderSheet(vpn: vpn, profile: profile, provider: provider)
        }
    }

    /// THE ONE ARRANGEMENT, built the same way the main window builds it. Both
    /// sidebars go through `ConnectOrder.of`, which is what makes "in sync with the
    /// VPN configs window" true by construction rather than by two views being written
    /// to match. Built fresh on every read so it can never hold a stale position.
    private var order: ConnectOrder {
        ConnectOrder.of(vpn: vpn, tunnels: tunnels, native: nativeVPN)
    }

    /// The sidebar list. Extracted from `body` because SwiftUI type-checks a
    /// `NavigationSplitView` plus its toolbar as one expression, and the added
    /// toolbar item pushed it past what the compiler will do in reasonable time.
    private var sidebarList: some View {
                // Read once and passed down: each section would otherwise rebuild the
                // whole arrangement, and both would have to agree by luck.
                let order = self.order
                return List(selection: $selection) {
                    if newVPN != nil {
                        Label("New VPN", systemImage: "doc.badge.plus")
                            .tag(Self.newVPNTag)
                            .accessibilityLabel("New VPN, not yet added")
                    }
                    // THE HEADINGS THIS WINDOW USED TO HAVE: "VPNs", "Tunnels" and
                    // "Native (IKEv2 / IPsec)" — our three transports, named as though
                    // they were three kinds of thing the user owns. That is where the
                    // reported confusion came from ("why is APM a Tunnel and not a VPN?
                    // it sure behaves like a vpn"), and the answer to the follow-up ("is
                    // that a useful distinction?") is no. Both headings now answer what
                    // connecting the thing DOES — see `ConnectionScope`.
                    //
                    // "Compositions" stays, and is not the same kind of heading: a
                    // composition is a GROUP of VPNs rather than one connection, so it
                    // sits on a different axis and does not divide the list by anything
                    // about our code.
                    scopeSection(.wholeMac, order)
                    scopeSection(.localPort, order)
                    if !compositions.compositions.isEmpty {
                        Section("Compositions") {
                            ForEach(compositions.compositions) { comp in
                                compositionRow(comp)
                            }
                        }
                    }
                }
                // A selected row follows the standard macOS list contract:
                // Delete removes it. Without this, AppKit can send the key through
                // the reorderable List and move the focused row instead.
                .onDeleteCommand(perform: removeSelection)
    }

    /// One heading and everything under it, from all three stores. Row layouts are
    /// unchanged — they were lifted out of the three old sections verbatim so this is a
    /// regrouping and nothing else.
    ///
    /// ONE `ForEach` PER HEADING, and that is what makes the reorder possible rather
    /// than merely tidy. It used to be three — profiles, then tunnels, then native
    /// configs — and `onMove` reorders WITHIN a `ForEach`, so three of them would have
    /// let a VPN move only among its own store's rows: you could not drag an SSH tunnel
    /// above an OpenVPN profile, which is the whole point of a list that no longer
    /// shows which transport carries a connection. Rows now come from the arrangement
    /// as tags and each one is looked up in whichever store owns it.
    ///
    /// IT IS ALSO WHERE THE CROSS-SECTION REFUSAL COMES FROM. A `ForEach` is the unit
    /// AppKit will drop into, so the drag cannot leave this heading — and a row's
    /// heading says what connecting it does to this Mac (`ConnectionScope`), which is
    /// not something a drag may change.
    @ViewBuilder private func scopeSection(_ scope: ConnectionScope, _ order: ConnectOrder) -> some View {
        let tags = order.tags(in: scope)
        if !tags.isEmpty {
            Section {
                ForEach(tags, id: \.self) { tag in row(for: tag) }
                    // The PLATFORM'S reorder — routed through `ConnectOrder.move`,
                    // which hands it to the same `ReorderCommands` the buttons and the
                    // menu items use, so the announcement, the refusals and the index
                    // maths cannot fork into a second implementation.
                    .onMove { from, to in order.move(in: scope, from: from, to: to) }
            } header: {
                // The heading names itself and says what puts a row under it, spoken as
                // well as shown (Docs/Accessibility.md: nothing hover-only).
                Text(scope.sectionTitle)
                    .help(scope.explanation)
                    .accessibilityLabel(scope.spokenHeader)
            }
        }
    }

    /// The row for one arrangement tag, from whichever store owns it. The `.tag(…)` each
    /// one applies is load-bearing: a reorder moves rows and must change no tag, or a
    /// settings route from the other window would select nothing.
    ///
    /// THERE ARE THREE OF THESE AND ONE ROW. What differs between a profile, a subprocess
    /// tunnel and a native VPN is which store answers, what the caption's extra fact is,
    /// and what the context menu offers — so that is what these three pass in. The badge,
    /// the metrics, the caption rule, the dot's position, the maturity chip and the spoken
    /// sentence all come from `ConnectionRowLayout`, because when they were written out
    /// three times they drifted into three of everything under one heading. See
    /// `Docs/Drift.md`.
    @ViewBuilder private func row(for tag: String) -> some View {
        if let t = tunnelBinding(for: tag) {
            tunnelRow(t)
        } else if let c = nativeBinding(for: tag) {
            nativeRow(c)
        } else if let p = vpn.profiles.first(where: { $0.id == tag }) {
            profileRow(p)
        }
    }

    @ViewBuilder private func profileRow(_ p: VPNController.Profile) -> some View {
        ConnectionRowLayout(
            id: p.id, name: p.name, kind: p.kind, status: p.status,
            dot: .from(status: p.status),
            caption: ConnectionRowCaption.of(name: p.name, kind: p.kind,
                                             usesTeleport: vpn.usesTeleport(kind: p.kind, profileID: p.id)),
            labels: labels.labels(for: p.id),
            usesTeleport: vpn.usesTeleport(kind: p.kind, profileID: p.id)
        ) {
            // The two warnings only an NE profile can carry. Outside the combined
            // element on purpose — each is its own labelled, help-carrying badge.
            CertExpiryBadge(ovpn: vpn.ovpnText(id: p.id))
            InlineKeyStillStoredBadge(reason: vpn.inlineSecretMigrationFailures[p.id])
        }
            .tag(p.id)
            // DROP A SECOND CONFIGURATION ON A VPN YOU ALREADY HAVE. Nothing merges
            // without the sheet showing what it would do first, and a file that
            // differs in who this VPN trusts is never merged at all — it is offered
            // as its own VPN through the ordinary import.
            .serverConfigurationDropTarget(profile: p, request: $serverFilesRequest)
            .contextMenu {
                // Right-clicking a row is what a Mac user tries first, and VO-⇧-M
                // reaches it — but it is never the only path (the toolbar pair above is).
                ReorderMenuItems(commands: order.commands(for: p.id))
                Divider()
                // The named equivalent of the drop above, on the row it acts on, so
                // the subject is unambiguous. Absent for a kind with no configuration
                // to compare against, because there absence is the honest answer.
                if ServerConfigurationRequest.canTake(p.kind) {
                    Button(ConfigurationDropCopy.menuTitle) {
                        serverFilesRequest = ServerConfigurationRequest(profile: p)
                    }
                }
                routedSetupAction(id: p.id)
                exportItems(for: p)
                Button("Remove", role: .destructive) { requestRemoval(.profile(id: p.id, name: p.name)) }
            }
    }

    /// The export actions THIS object has, and no others.
    ///
    /// KIND-AWARE BY CONSTRUCTION. `.ovpn` is OpenVPN's format and `.conf` is
    /// WireGuard's; the other packet-tunnel kinds (Tailscale, Proxy Tunnel, SSH
    /// Network Tunnel) have no interchange format, so they get nothing — not a
    /// disabled item. This is also where WireGuard's TWO exports live now, and they
    /// are still two: the plain one CANNOT produce a file with a key in it, so there
    /// is no dialog for a hurried user to click through to a leak, and the one that
    /// can is separately named and separately confirmed
    /// (`WireGuardConfig.exportText(includingSecrets:)` owns that decision).
    @ViewBuilder private func exportItems(for p: VPNController.Profile) -> some View {
        configurationExportItems(id: p.id, name: p.name)
        if vpn.isWireGuard(p.id) {
            let c = wireGuardExportTarget(p.id)
            // Not disabled with a reason, because a reason on a context-menu item is
            // unreadable — the row simply doesn't offer what it can't write yet, and
            // the editor's own Peer Public Key row is where that gap is visible.
            if !c.usesTeleport, !c.peerPublicKey.trimmingCharacters(in: .whitespaces).isEmpty {
                Button("Export .conf\u{2026}") { exportWireGuard(p.id, includingSecrets: false) }
                if !c.presentSecretFields.isEmpty {
                    Button("Export .conf with Keys\u{2026}") { wgKeyExportTarget = p.id }
                }
            }
        } else if vpn.isTailscale(p.id) || vpn.isProxyTunnel(p.id) || vpn.isSSHNetworkTunnel(p.id) {
            // No interchange format exists for these. Absence is the honest answer.
            EmptyView()
        } else {
            Button("Export .ovpn\u{2026}") { export(p) }
            Button("Export .ovpn with Secrets…") { exportOVPNWithSecrets(p) }
                .disabled(ConfigTransfer.policyRefusal != nil)
                .help(ConfigTransfer.policyRefusal ?? "Include saved private key material")
        }
    }

    @ViewBuilder private func tunnelRow(_ t: SubprocessTunnelConfig) -> some View {
        let st = tunnelManager.status(t.id)
        // What this one gives you, when what it gives you is a port. The same string the
        // connect list's caption carries, from the same one place.
        let port = ConnectListing.portSummary(t)
        ConnectionRowLayout(
            id: t.id, name: t.name, kind: t.kind,
            dot: .from(subprocess: st),
            caption: st.isFailed
                ? ConnectionRowCaption.problem(kind: t.kind, st.failureText ?? "Failed")
                : ConnectionRowCaption.of(name: t.name, kind: t.kind, fact: port),
            // No `spokenNotes` for the failure: the caption already carries it, and the
            // sentence says the caption's fact.
            captionIsProblem: st.isFailed)
            .tag(Self.tunnelTag + t.id)
        .contextMenu {
            ReorderMenuItems(commands: order.commands(for: Self.tunnelTag + t.id))
            configurationExportItems(id: t.id, name: t.name)
            routedSetupAction(id: t.id)
            Divider()
            Button("Remove", role: .destructive) {
                requestRemoval(.tunnel(id: t.id, name: t.name))
            }
        }
    }

    @ViewBuilder private func nativeRow(_ c: NativeVPNConfig) -> some View {
        // Reflect real status, not just activeConfigID — an OS-side drop clears
        // activeConfigID, and connecting/failed now read distinctly.
        let isThis = nativeVPN.activeConfigID == c.id
        let status = isThis ? nativeVPN.status : .disconnected
        ConnectionRowLayout(
            id: c.id, name: c.name, kind: c.kind, status: status,
            dot: .from(status: status),
            // Nothing but the kind to say, so a VPN the + menu named after its kind gets
            // NO caption rather than "IKEv2" written twice — see `ConnectionRowCaption`.
            caption: ConnectionRowCaption.of(name: c.name, kind: c.kind))
            .tag(Self.nativeTag + c.id)
        .contextMenu {
            ReorderMenuItems(commands: order.commands(for: Self.nativeTag + c.id))
            configurationExportItems(id: c.id, name: c.name)
            routedSetupAction(id: c.id)
            Divider()
            Button("Remove", role: .destructive) { requestRemoval(.native(id: c.id, name: c.name)) }
        }
    }

    /// A composition row: single Connect/Disconnect for the whole group, plus edit/remove.
    ///
    /// NOT a `ConnectionRowLayout`, and that is a decision rather than an omission
    /// (`Docs/Drift.md`): a composition is a GROUP of VPNs, so it has no `VPNKind`, no
    /// maturity, no logo and no status dot of its own — everything the shared row is made
    /// of. It sits under its own heading for the same reason. What it DOES share is the
    /// height, because a sidebar whose rows are two sizes reads as two lists.
    @ViewBuilder private func compositionRow(_ comp: VPNComposition) -> some View {
        let active = vpn.isCompositionActive(comp)
        let connectTitle = comp.applicationRoutes == nil ? "Connect All" : "Connect"
        let disconnectTitle = comp.applicationRoutes == nil ? "Disconnect All" : "Disconnect"
        HStack(spacing: ConnectionRowMetrics.spacing) {
            HStack(spacing: ConnectionRowMetrics.spacing) {
                Image(systemName: "square.stack.3d.up")
                    .foregroundStyle(active ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(comp.name)
                    Text(comp.applicationRoutes == nil ? "\(comp.members.count) VPNs" : "Selected apps")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)
            // The same sentence shape, in the same order, from the same assembler — a
            // composition has no kind, so it passes none.
            .accessibilityLabel(ConnectionRowSentence.make(
                name: comp.name, kind: nil,
                fact: comp.applicationRoutes == nil ? "composition of \(comp.members.count) VPNs" : "app routing",
                dot: active ? .connected : .off))
            Spacer(minLength: ConnectionRowMetrics.gutter)
            // THE SAME CONTROL AS EVERY OTHER CONNECT/DISCONNECT IN THE APP. It used to
            // be a borderless `play.circle.fill` glyph with no accessibility VALUE — a
            // second dialect of the one action, in a window whose other rows all speak
            // the first, and a control that named itself without ever saying whether the
            // thing it acts on is running (rule 1, Docs/Accessibility.md).
            // The value's words come from `DotState`, the one status vocabulary — never
            // a phrase typed here.
            let groupDot: DotState = active ? .connected : .off
            if active {
                SidebarActionCircle(symbol: "stop.fill", tint: .red, help: comp.applicationRoutes == nil ? "Disconnect all" : "Disconnect app routing",
                                    label: comp.applicationRoutes == nil ? "Disconnect all of \(comp.name)" : "Disconnect \(comp.name)",
                                    value: groupDot.accessibilityDescription) {
                    vpn.disconnectComposition(comp)
                }
            } else {
                SidebarActionCircle(symbol: "play.fill", tint: .green, help: comp.applicationRoutes == nil ? "Connect all" : "Connect app routing",
                                    label: comp.applicationRoutes == nil ? "Connect all of \(comp.name)" : "Connect \(comp.name)",
                                    value: groupDot.accessibilityDescription) {
                    Task { await vpn.connectComposition(comp) }
                }
            }
            // Edit/Remove used to live only in the context menu, which plain
            // keyboard can't open — this menu is the Tab-reachable path.
            Menu {
                if comp.applicationRoutes == nil {
                    Button("Connect Through One Virtual Interface") {
                        Task { await vpn.connectThroughVirtualInterface(comp) }
                    }
                    .disabled(vpn.virtualCompositionProblem(comp) != nil)
                    .help(vpn.virtualCompositionProblem(comp) ?? "Keep one connection to this Mac and route traffic internally between the VPNs.")
                    .accessibilityValue(vpn.virtualCompositionProblem(comp) ?? "Available")
                }
                ruleActivityAction(for: comp)
                Button("Edit…") { editingComposition = comp }
                Button("Remove", role: .destructive) { requestRemoval(.composition(id: comp.id, name: comp.name)) }
            } label: {
                Image(systemName: "ellipsis.circle").frame(width: 28, height: 22).contentShape(Rectangle())
            }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                .accessibilityLabel("Actions for \(comp.name)")
        }
        .padding(.vertical, ConnectionRowMetrics.verticalPadding)
        .frame(minHeight: ConnectionRowMetrics.minHeight)
        .contextMenu {
            if comp.applicationRoutes == nil {
                Button("Connect Through One Virtual Interface") {
                    Task { await vpn.connectThroughVirtualInterface(comp) }
                }
                .disabled(vpn.virtualCompositionProblem(comp) != nil)
                .help(vpn.virtualCompositionProblem(comp) ?? "Route this composition through one virtual interface.")
                .accessibilityValue(vpn.virtualCompositionProblem(comp) ?? "Available")
            }
            Button(active ? disconnectTitle : connectTitle) {
                if active { vpn.disconnectComposition(comp) } else { Task { await vpn.connectComposition(comp) } }
            }
            ruleActivityAction(for: comp)
            Button("Edit…") { editingComposition = comp }
            Button("Remove", role: .destructive) { requestRemoval(.composition(id: comp.id, name: comp.name)) }
        }
    }

    @ViewBuilder private func ruleActivityAction(for comp: VPNComposition) -> some View {
        if let member = comp.members.first(where: { vpn.virtualMembers[$0.profileID] == comp.id }) {
            Button("Rule Activity…") { ruleActivity = RuleActivityTarget(id: member.profileID, compositionID: comp.id, name: comp.name) }
        }
    }

    // MARK: Routing to a setting

    /// Select a VPN that HAS the routed setting. The sidebar's selection is this
    /// window's own business — the editor can't select itself — so the route is
    /// resolved here and the editor picks up the tab and the reveal from the same
    /// (sticky) route.
    ///
    /// A route that already names a profile is honoured as-is; one that doesn't
    /// (every global-search hit) takes the first VPN of a kind whose editor shows
    /// the surface, keeping the current selection when it already qualifies — so
    /// following a Custom Routing relation never jumps you to a different VPN.
    private func selectProfileForRoute() {
        guard let router = settingsRouter, let route = router.route,
              let surface = SettingSurface(rawValue: route.surface),
              // At most once per route, so the `onAppear` caller can't re-select (or
              // re-raise the unroutable alert) every time this window is reopened
              // against a route that is deliberately sticky.
              router.generation != routedGeneration else { return }
        routedGeneration = router.generation
        if let wanted = route.profileID {
            // TRANSLATED, not assigned. A route names a profile by its own id; the
            // sidebar selects tunnels and native configs behind a prefix, so an
            // untranslated id matched no row and the editor never appeared. Nothing
            // routed to one before the connect list's banner started doing it.
            selection = sidebarTag(for: wanted) ?? wanted
            return
        }
        if let current = selection, tagMatches(current, surface: surface) { return }
        guard let tag = firstSelection(for: surface) else {
            router.unroutableMessage =
                "There's no \(surface.title) VPN configured yet, so \u{201C}\(AllSettings.byID[route.settingID]?.setting.name ?? route.settingID)\u{201D} has nothing to apply to. Add one with + first."
            router.clear()
            return
        }
        selection = tag
    }

    /// The sidebar selection tag for a profile id, across all three stores. VPN
    /// profiles are selected by their bare id; tunnels and native configs live behind
    /// a prefix. Returns nil when nothing by that id exists, so the caller can fall
    /// back rather than clearing a good selection.
    private func sidebarTag(for profileID: String) -> String? {
        if tunnels.tunnels.contains(where: { $0.id == profileID }) { return Self.tunnelTag + profileID }
        if vpn.profiles.contains(where: { $0.id == profileID }) { return profileID }
        if nativeVPN.configs.contains(where: { $0.id == profileID }) { return Self.nativeTag + profileID }
        return nil
    }

    /// Whether the currently-selected row's editor shows this surface.
    private func tagMatches(_ tag: String, surface: SettingSurface) -> Bool {
        guard let kind = kind(ofSelection: tag) else { return false }
        return surface.kinds.contains(kind)
    }

    /// The VPN kind behind a sidebar selection tag, across all four stores.
    private func kind(ofSelection tag: String) -> VPNKind? {
        if tag.hasPrefix(Self.tunnelTag) {
            return tunnelBinding(for: tag)?.kind
        }
        if tag.hasPrefix(Self.nativeTag) {
            return nativeBinding(for: tag)?.kind
        }
        guard vpn.profiles.contains(where: { $0.id == tag }) else { return nil }
        if vpn.isWireGuard(tag) { return .wireGuard }
        if vpn.isTailscale(tag) { return .tailscale }
        if vpn.isProxyTunnel(tag) { return .proxyTunnel }
        return .openVPN
    }

    /// The first sidebar row whose editor shows this surface, as a selection tag.
    private func firstSelection(for surface: SettingSurface) -> String? {
        // Custom Routing is every kind's second tab, so anything selectable will
        // do — prefer whatever is already selected (handled by the caller).
        let kinds = Set(surface.kinds)
        for p in vpn.profiles {
            guard let k = kind(ofSelection: p.id), kinds.contains(k) else { continue }
            return p.id
        }
        for t in tunnels.tunnels where kinds.contains(t.kind) {
            return Self.tunnelTag + t.id
        }
        for c in nativeVPN.configs where kinds.contains(c.kind) {
            return Self.nativeTag + c.id
        }
        return nil
    }

    /// The − button removes whatever the sidebar has selected — VPN profiles,
    /// tunnels and native configs alike. (Compositions aren't selectable; their
    /// row menu carries Remove.)
    private var canRemoveSelection: Bool {
        guard let sel = selection else { return false }
        if sel.hasPrefix(Self.tunnelTag) { return true }
        if sel.hasPrefix(Self.nativeTag) { return true }
        return vpn.profiles.contains { $0.id == sel }
    }

    private func removeSelection() {
        guard let target = removalTarget(for: selection) else { return }
        pendingRemoval = target
    }

    private func removalTarget(for selection: String?) -> RemovalTarget? {
        guard let selection else { return nil }
        if selection.hasPrefix(Self.tunnelTag) {
            let id = String(selection.dropFirst(Self.tunnelTag.count))
            return tunnels.tunnels.first(where: { $0.id == id }).map { .tunnel(id: $0.id, name: $0.name) }
        }
        if selection.hasPrefix(Self.nativeTag) {
            let id = String(selection.dropFirst(Self.nativeTag.count))
            return nativeVPN.configs.first(where: { $0.id == id }).map { .native(id: $0.id, name: $0.name) }
        }
        return vpn.profiles.first(where: { $0.id == selection }).map { .profile(id: $0.id, name: $0.name) }
    }

    private func requestRemoval(_ target: RemovalTarget) {
        pendingRemoval = target
    }

    private func confirmRemoval() {
        guard let target = pendingRemoval else { return }
        pendingRemoval = nil
        // Drop the disappearing identity before touching its owning store. This
        // prevents List from reusing the focused row for a reorder animation.
        selection = nil
        switch target {
        case let .tunnel(id, _):
            tunnelManager.disconnect(id)
            Task {
                do {
                    if let entry = tunnels.tunnels.first(where: { $0.id == id }), entry.kind.isSSLVPN || entry.kind == .ssh {
                        try await OpenConnectProfileStore.removeMirrors(for: id)
                        await vpn.loadAll()
                    }
                    tunnels.remove(id)
                    vpn.customRoutingCache[id] = nil
                    CustomRoutingFallbackStore().clear(id)
                } catch { vpn.report(error, profile: id) }
            }
        case let .native(id, _):
            Task {
                if !(await nativeVPN.remove(id)) { vpn.lastError = nativeVPN.lastError }
            }
        case let .profile(id, _):
            Task {
                do { try await vpn.remove(id: id) }
                catch { vpn.report(error, profile: id) }
            }
        case let .composition(id, _):
            Task {
                do {
                    try await vpn.removeVirtualComposition(id)
                    compositions.remove(id)
                }
                catch { vpn.lastError = error.localizedDescription }
            }
        }
    }

    // MARK: Discovery → concrete VPN

    private func createFromSetup(_ draft: VPNSetupSubmission) async throws {
        guard !ManagedPolicy.lockConfiguration else { throw VPNController.configLocked }
        var signInProfileID: String?
        if let format = draft.format {
            switch format {
            case .openVPN, .wireGuard:
                let outcome = await vpn.importProfile(text: draft.text, suggestedName: draft.name)
                switch outcome {
                case .imported(let id, _): selection = id
                case .duplicate(let id, _): selection = id
                case .invalid(let reason): throw vpn.err(reason)
                }
            case .cisco:
                guard case .unrecognized = CiscoImport.parse(draft.text, name: draft.name) else {
                    importCiscoText(draft.text, name: draft.name)
                    newVPN = nil
                    setupFile = nil
                    return
                }
                throw vpn.err("This configuration doesn’t contain a server SimpleVPN can use.")
            case .ssh:
                guard let host = draft.sshHost else {
                    throw vpn.err("Choose a server from this SSH configuration first.")
                }
                var config = SubprocessTunnelConfig()
                config.kind = .ssh
                let applied = SSHConfigImport.apply(host, to: &config)
                if !applied.limitations.isEmpty {
                    ToastCenter.shared.post("Check \(draft.name)\u{2019}s jump host: \(applied.limitations.joined(separator: ", ")).",
                                            symbol: "exclamationmark.triangle", tint: .orange, seconds: 12)
                }
                config.name = draft.name
                tunnels.save(config)
                selection = Self.tunnelTag + config.id
            }
        } else {
            // Free-form instructions never become executable configuration. Only
            // reviewed, typed fields cross into a saved profile.
            let host = draft.server?.host ?? ""
            let port = draft.discovery?.port ?? draft.server?.port
            switch draft.kind {
            case .openVPN:
                let transport = draft.discovery?.facts["proto"]?.hasPrefix("tcp") == true ? "tcp-client" : "udp"
                var config = "client\ndev tun\nproto \(transport)\nnobind\nremote-cert-tls server\n"
                if !host.isEmpty { config += "remote \(host) \(port ?? 1194)\n" }
                selection = try await vpn.importProfile(name: draft.name, ovpn: config, server: host)
            case .wireGuard:
                var config = WireGuardConfig(name: draft.name)
                config.usesTeleport = draft.usesTeleport
                config.persistentKeepalive = 25
                config.mtu = draft.usesTeleport ? 1280 : 1420
                if let server = draft.server {
                    config.endpoint = VPNSetupServer(host: server.host, port: port ?? 51820).address
                }
                let id = try await vpn.createWireGuard(from: config)
                if draft.usesTeleport {
                    do { try await vpn.pairTeleport(id: id, invite: draft.invitation) }
                    catch {
                        try await vpn.remove(id: id)
                        throw error
                    }
                }
                selection = id
            case .tailscale:
                var config = TailscaleConfig()
                config.signInBrowser = draft.signInBrowser
                if let server = draft.server {
                    config.preset = .headscale
                    config.controlURL = "https://" + server.address
                }
                if !draft.headscaleURL.isEmpty {
                    config.preset = .headscale
                    config.controlURL = draft.headscaleURL
                }
                let id = try await vpn.createTailscale(name: draft.name, configuration: config)
                if !draft.invitation.isEmpty {
                    do { try vpn.setTailscaleAuthKey(draft.invitation, for: id) }
                    catch {
                        try await vpn.remove(id: id)
                        throw error
                    }
                }
                selection = id
                if draft.startSignIn { signInProfileID = id }
            case .proxyTunnel:
                var config = ProxyTunnelConfig()
                if let server = draft.server { config.upstream = "socks5://" + server.address }
                selection = try await vpn.createProxyTunnel(name: draft.name, configuration: config)
            case .sshNetworkTunnel:
                var config = SSHNetworkTunnelConfig()
                config.server = host
                config.port = port ?? 0
                selection = try await vpn.createSSHNetworkTunnel(name: draft.name, configuration: config)
            case .ikev2, .ipsec, .l2tp:
                var config = NativeVPNConfig()
                config.name = draft.name; config.kind = draft.kind
                config.server = host; config.remoteID = host
                if let facts = draft.discovery?.facts {
                    config.ikeEncryption = Self.mapIKEEncryption(facts["encryption"])
                    config.ikeIntegrity = Self.mapIKEIntegrity(facts["integrity"])
                    config.ikeDHGroup = facts["dhGroup"] ?? ""
                }
                nativeVPN.save(config)
                selection = Self.nativeTag + config.id
            default:
                var config = SubprocessTunnelConfig()
                config.name = draft.name; config.kind = draft.kind
                config.server = draft.kind.isSSLVPN && !host.isEmpty
                    ? "https://" + VPNSetupServer(host: host, port: port).address : host
                config.port = port
                tunnels.save(config)
                selection = Self.tunnelTag + config.id
            }
        }
        newVPN = nil
        setupFile = nil
        if let signInProfileID {
            AccessibilityAnnouncer.sayNow("Added \(draft.name). Starting sign-in.")
            if !(await vpn.connectWithSavedCredentials(id: signInProfileID)) {
                vpn.tailscaleSignInResults[signInProfileID] = .failed
                creationFailure = UserFacingError.classify(
                    vpn.err(vpn.lastError ?? "Could not start sign-in. Try connecting again."))
            }
            return
        }
        if draft.usesTeleport {
            AccessibilityAnnouncer.sayNow("Added \(draft.name). Teleport is paired. Choose Connect.")
        } else if draft.kind == .openVPN, let id = selection {
            switch vpn.connectReadiness(for: id) {
            case .ready:
                AccessibilityAnnouncer.sayNow("VPN added. Choose Connect.")
            case .needsSignIn:
                AccessibilityAnnouncer.sayNow("VPN added. Enter your sign-in details, then choose Connect.")
            case .needsCode:
                AccessibilityAnnouncer.sayNow("VPN added. Enter your verification code, then choose Connect.")
            case .blocked:
                AccessibilityAnnouncer.sayNow("VPN added. Review its settings before connecting.")
            }
        } else {
            AccessibilityAnnouncer.sayNow("Added \(draft.name).")
        }
    }

    /// Discovery and the guided setup share creation, defaults and error handling.
    private func createFromDiscovery(_ candidate: DiscoveryCandidate) {
        guard let kind = candidate.kind else { return }
        let submission = VPNSetupSubmission(name: "\(kind.displayName) — \(candidate.host)",
            kind: kind, text: "", format: nil,
            server: .init(host: candidate.host, port: candidate.port), sshHost: nil,
            discovery: candidate, usesTeleport: false)
        Task {
            do { try await createFromSetup(submission) }
            catch { creationFailure = UserFacingError.classify(error) }
        }
    }

    private static func mapIKEEncryption(_ name: String?) -> String {
        switch name {
        case "AES-CBC": "aes256"
        case "AES-GCM-16", "AES-GCM-12", "AES-GCM-8": "aes256gcm"
        case "ChaCha20-Poly1305": "chacha20poly1305"
        default: ""   // 3DES/unknown → let macOS negotiate its defaults
        }
    }
    private static func mapIKEIntegrity(_ name: String?) -> String {
        switch name {
        case "SHA256-128": "sha256"
        case "SHA384-192": "sha384"
        case "SHA512-256": "sha512"
        default: ""
        }
    }

    /// The tunnel config for a tagged selection, if it names one.
    private func tunnelBinding(for selection: String) -> SubprocessTunnelConfig? {
        guard selection.hasPrefix(Self.tunnelTag) else { return nil }
        let id = String(selection.dropFirst(Self.tunnelTag.count))
        return tunnels.tunnels.first { $0.id == id }
    }

    private func nativeBinding(for selection: String) -> NativeVPNConfig? {
        guard selection.hasPrefix(Self.nativeTag) else { return nil }
        let id = String(selection.dropFirst(Self.nativeTag.count))
        return nativeVPN.configs.first { $0.id == id }
    }

    /// File types the single Import action accepts. Deliberately broad — the
    /// content sniffer (ConfigDetector) does the real routing, so a WireGuard
    /// config saved as .txt or a .pcf with no registered UTType still gets in.
    private static let importTypes: [UTType] = {
        var t: [UTType] = [UI.ovpnType, .data, .plainText, .xml]
        for ext in ["conf", "pcf", "wg", "cfg"] {
            if let ut = UTType(filenameExtension: ext) { t.append(ut) }
        }
        return t
    }()

    private func importFiles(_ urls: [URL]) {
        Task { for url in urls { await importFile(url) } }
    }

    /// Read a file, sniff which engine it belongs to, and route it — the single
    /// pipeline behind both the Import… menu item and drag-and-drop.
    private func importFile(_ url: URL) async {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            vpn.importOutcome = .invalid(reason: "Couldn't read \(url.lastPathComponent).")
            return
        }
        let name = url.deletingPathExtension().lastPathComponent

        switch ConfigDetector.detect(text: text, filename: url.lastPathComponent) {
        case .openVPN:
            switch await vpn.importProfile(text: text, suggestedName: name) {
            case .imported(let id, _): selection = id
            case let outcome:         vpn.importOutcome = outcome
            }

        case .wireGuard:
            let c = WireGuardConfig.parse(text, name: name)
            do { selection = try await vpn.createWireGuard(from: c) }
            catch { vpn.importOutcome = .invalid(reason: error.localizedDescription) }

        case .cisco:
            importCiscoText(text, name: name)
        }
    }

    /// Route a Cisco .pcf / AnyConnect XML config to the right store.
    private func importCiscoText(_ text: String, name: String) {
        switch CiscoImport.parse(text, name: name) {
        case .anyConnect(let configs):
            for c in configs { tunnels.save(c) }
            if let first = configs.first { selection = Self.tunnelTag + first.id }
            ciscoNote = "Imported \(configs.count) Cisco AnyConnect server\(configs.count == 1 ? "" : "s"). Connect uses OpenConnect — install it with: brew install openconnect."
        case .pcf(let config, let secret, let note):
            do {
                try CiscoImport.storePCF(config, groupSecret: secret, save: nativeVPN.save)
            } catch {
                ciscoNote = "The VPN could not be imported because its group secret could not be saved to the Mac keychain."
                return
            }
            selection = Self.nativeTag + config.id
            ciscoNote = note ?? "Imported the Cisco IPsec profile “\(config.name)”. It uses the native IPsec transport."
        case .unrecognized:
            vpn.importOutcome = .invalid(reason: "That file isn't a recognisable Cisco .pcf or AnyConnect XML profile.")
        }
    }

    private var sidebarActions: some View {
        SidebarActionBar {
            AddVPNButton { beginAddingVPN() }
            Button("Remove the selected VPN", systemImage: "minus") { removeSelection() }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                .frame(width: 32, height: 32)
                .contentShape(Rectangle())
                .disabled(!canRemoveSelection)
                .help("Remove the selected VPN")
                .accessibilityLabel("Remove the selected VPN")
                .accessibilityValue(canRemoveSelection ? "" : "Select a VPN to remove")
            Spacer()
            Menu("More VPN Actions", systemImage: "ellipsis") {
                Button("Import Configuration…") { showImporter = true }
                Button("Discover from Address…") { showDiscover = true }
                Divider()
                Menu(ProviderPickerCopy.sectionTitle) { providerMenu }
                Button(ConfigurationDropCopy.menuTitle) {
                    if let p = selectedProfileForServerFiles {
                        serverFilesRequest = ServerConfigurationRequest(profile: p)
                    }
                }
                .disabled(selectedProfileForServerFiles == nil)
                .help(serverFilesMenuReason ?? "Add servers to the selected VPN")
                Divider()
                if let selected = vpn.compositionProfiles.first(where: { selection == $0.id || selection == Self.nativeTag + $0.id || selection == Self.tunnelTag + $0.id }) {
                    routedSetupAction(id: selected.id)
                    if vpn.virtualMemberProblem(for: selected) == nil {
                        Button("Route Apps Through This VPN…") { editingComposition = appComposition(for: selected) }
                    }
                }
                Button("Create a Composition…") {
                    if vpn.compositionProfiles.count == 1, let only = vpn.compositionProfiles.first {
                        editingComposition = routedComposition(for: only)
                    } else { editingComposition = VPNComposition() }
                }
                .disabled(vpn.compositionProfiles.isEmpty)
                .help("Route one or more VPNs through a virtual interface or connect multiple VPNs separately.")
            }
            .labelStyle(.iconOnly)
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .frame(width: 32, height: 32)
            .accessibilityLabel("More VPN Actions")
        }
    }

    private func routedComposition(for profile: VPNController.Profile) -> VPNComposition {
        let role: VPNComposition.Role
        switch profile.kind {
        case .wireGuard:
            let cfg = vpn.wireGuardConfig(for: profile.id)
            role = cfg.usesTeleport || cfg.allowedIPs.contains { TailscaleNetworkSettings.parse($0)?.isDefaultRoute == true } ? .full : .split
        case .tailscale: role = vpn.tailscaleConfig(for: profile.id).useExitNode ? .full : .split
        case .proxyTunnel: role = vpn.proxyTunnelConfig(for: profile.id).includeDefaultRoute ? .full : .split
        case .sshNetworkTunnel: role = vpn.sshNetworkTunnelConfig(for: profile.id).includeDefaultRoute ? .full : .split
        default: role = .split
        }
        return VPNComposition(name: "\(profile.name) Routing", members: [.init(profileID: profile.id, role: role)], sharedInterface: true)
    }

    @ViewBuilder private func routedSetupAction(id: String) -> some View {
        if let profile = vpn.compositionProfiles.first(where: { $0.id == id }), vpn.virtualMemberProblem(for: profile) == nil {
            Button("Set Up a Routed Connection…") { editingComposition = routedComposition(for: profile) }
        }
    }

    private func appComposition(for profile: VPNController.Profile) -> VPNComposition {
        VPNComposition(name: "\(profile.name) Apps", members: [.init(profileID: profile.id, role: .split)], applicationRoutes: [])
    }

    private func beginAddingVPN() {
        if selection != Self.newVPNTag { selectionBeforeAdding = selection }
        if newVPN == nil { newVPN = VPNSetupDraft() }
        selection = Self.newVPNTag
    }

    private func consumeCreationRequest() {
        if creationRequests.take() { beginAddingVPN() }
    }

    private func cancelNewVPN() {
        newVPN = nil
        setupFile = nil
        selection = ConnectListing.selection(afterRemovingFrom: [], available: order.allTags, selected: selectionBeforeAdding)
        selectionBeforeAdding = nil
    }

    /// The selected VPN, when it is one servers can be added to from a file.
    private var selectedProfileForServerFiles: VPNController.Profile? {
        guard let id = selection, let p = vpn.profiles.first(where: { $0.id == id }),
              ServerConfigurationRequest.canTake(p.kind) else { return nil }
        return p
    }

    /// Why the `+` menu's file item cannot run, in the two ways it cannot: nothing is
    /// selected, or what is selected has no configuration file to compare against.
    private var serverFilesMenuReason: String? {
        guard let id = selection, let p = vpn.profiles.first(where: { $0.id == id }) else {
            return ConfigurationDropCopy.needsAVPN
        }
        return ServerConfigurationRequest.canTake(p.kind)
            ? nil : ConfigurationDropCopy.wrongKindOfVPN(p.name)
    }

    /// The four companies, as menu items. The keyboard path for the same thing the
    /// no-VPNs page offers as rows — `Docs/Accessibility.md`: nothing may be
    /// reachable only one way.
    @ViewBuilder private var providerMenu: some View {
        let target = selection.flatMap { id in vpn.profiles.first { $0.id == id } }
        ForEach(VPNServiceProviderCatalog.all) { provider in
            Button(ProviderPickerCopy.actionTitle(provider)) {
                if provider.blocked == nil { addingServersFrom = provider } else { showImporter = true }
            }
            // Disabled with a REASON in the help, both for Proton (which cannot be
            // read at all) and for "you have not chosen which VPN these go on" —
            // which is the commoner case and the one a bare grey row would leave
            // somebody guessing about.
            .disabled(provider.blocked != nil || target == nil)
            .help(provider.blocked
                  ?? (target == nil
                      ? "Choose a VPN in the list first \u{2014} these add servers to one you already have."
                      : ProviderPickerCopy.detail(provider)))
        }
    }

    /// Which editor the selected row gets. Tag prefixes route the non-NE
    /// stores; among NE profiles the VPNKind decides, because a Tailscale
    /// profile shares the transport with OpenVPN but nothing in the OpenVPN
    /// editor (raw .ovpn, certificates, engine overrides) applies to it.
    @ViewBuilder private var detailPane: some View {
        if selection == Self.newVPNTag, let draft = newVPN {
            NewVPNSetupView(draft: draft, incomingFile: $setupFile, onCreate: createFromSetup, onCancel: cancelNewVPN)
                .id(draft.id)
        } else if let id = selection, let t = tunnelBinding(for: id) {
            SubprocessTunnelView(vpn: vpn, store: tunnels, manager: tunnelManager, draft: t).id(id)
        } else if let id = selection, let c = nativeBinding(for: id) {
            NativeVPNView(vpn: vpn, manager: nativeVPN, draft: c).id(id)
        } else if let id = selection, vpn.isWireGuard(id) {
            WireGuardView(vpn: vpn, profileID: id).id(id)
        } else if let id = selection, vpn.isTailscale(id) {
            TailscaleView(vpn: vpn, profileID: id).id(id)
        } else if let id = selection, vpn.isProxyTunnel(id) {
            ProxyTunnelView(vpn: vpn, profileID: id).id(id)
        } else if let id = selection, vpn.isSSHNetworkTunnel(id) {
            SSHNetworkTunnelView(vpn: vpn, profileID: id).id(id)
        } else if let id = selection, vpn.profiles.contains(where: { $0.id == id }) {
            // No `onSaved:` any more — under live save this window would have closed
            // itself the first time focus left a field. Leaving is the close button's
            // job; the sidebar is how you move between VPNs.
            EditVPNView(vpn: vpn, labels: labels, profileID: id, embedded: true)
                .id(id)   // fresh editor state per VPN
        } else {
            ContentUnavailableView("No VPN Selected", systemImage: "network",
                                   description: Text("Select a VPN, or use + to import or create one."))
        }
    }

    /// Export the selected VPN's configuration — WITHOUT its private key.
    ///
    /// `exportableOVPNText` is not `ovpnText`: it never reassembles the secret
    /// blocks, and it puts a note in the file naming what was left out and how to
    /// put it back. This used to hand `ovpnText` straight to the exporter, which
    /// wrote the user's client private key to whatever file they chose, in the
    /// clear, with no warning. See `OVPNSecretMaterial.exportText` for why omitting
    /// beats asking.
    @ViewBuilder private func configurationExportItems(id: String, name: String) -> some View {
        Menu("Export Settings") {
            Button("With Secret Placeholders…") { exportConfiguration(id: id, name: name, mode: .placeholders) }
            Button("With Secrets…") { exportConfiguration(id: id, name: name, mode: .include) }
        }
        .disabled(ConfigTransfer.policyRefusal != nil)
        .help(ConfigTransfer.policyRefusal ?? "Export this VPN's settings")
    }

    private func exportConfiguration(id: String, name: String, mode: ConfigSecretMode) {
        guard ConfigTransfer.policyRefusal == nil else { return }
        let panel = NSSavePanel()
        panel.title = "Export \(name)"
        panel.message = mode == .include ? "This file will contain secrets in plain text. Keep it private."
            : "Secret values will be replaced with placeholders."
        panel.allowedContentTypes = [.yaml, .json]
        panel.nameFieldStringValue = name + ".yaml"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task {
            do {
                let snapshot = try await ConfigTransfer.exportSnapshot(vpn: vpn, tunnels: tunnels,
                    nativeVPN: nativeVPN, labels: labels, mode: mode, profileID: id)
                try ConfigSecretTransfer.write(ConfigDocument.text(from: snapshot,
                    format: .forFileName(url.lastPathComponent), secretMode: mode), to: url)
            } catch { vpn.lastError = "Couldn't export settings: \(error.localizedDescription)" }
        }
    }

    private func permitsRawExport(_ id: String) -> Bool {
        guard !vpn.hasPacketPolicy(for: id) else {
            vpn.lastError = "Use Export Settings to include this VPN’s required packet event handlers."
            return false
        }
        return true
    }

    private func exportOVPNWithSecrets(_ p: VPNController.Profile) {
        guard permitsRawExport(p.id) else { return }
        guard ConfigTransfer.policyRefusal == nil, let stored = vpn.storedOVPNText(id: p.id) else { return }
        let panel = NSSavePanel()
        panel.title = "Export OpenVPN with Secrets"
        panel.message = "This file will contain private keys in plain text. Keep it private."
        panel.nameFieldStringValue = p.name + ".ovpn"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let text = OVPNSecretMaterial.merge(stored,
                secrets: try KeychainCredentialStore.ovpnInlineSecretsForExport(profile: p.id))
            try ConfigSecretTransfer.write("# Contains secrets — keep this file private.\n" + text, to: url)
        }
        catch { vpn.lastError = "Couldn't export configuration: \(error.localizedDescription)" }
    }

    private func export(_ p: VPNController.Profile) {
        guard permitsRawExport(p.id) else { return }
        guard let text = vpn.exportableOVPNText(id: p.id) else {
            vpn.lastError = "No configuration to export"; return
        }
        exportOmission = OVPNSecretMaterial.exportOmissionNotice(vpn.storedOVPNText(id: p.id) ?? "")
        exportDoc = OVPNDocument(text: text); exportName = p.name; showExporter = true
    }

    // MARK: WireGuard .conf export (moved off the editor pane — see `exportItems`)

    /// What a WireGuard export would be OF: the STORED config with its keys read
    /// back from the keychain. Reading storage rather than an open editor's draft is
    /// what makes this an action on the OBJECT — it gives the same file whether the
    /// editor is open or not, and under live-save the stored config is what the user
    /// has typed anyway.
    private func wireGuardExportTarget(_ id: String) -> WireGuardConfig {
        vpn.wireGuardConfig(for: id).withSecretsFromKeychain()
    }

    /// The config the pending consent dialog is about, or nil.
    private var wgConsentTarget: WireGuardConfig? {
        wgKeyExportTarget.map { wireGuardExportTarget($0) }
    }

    /// The ONE WireGuard export path. `includingSecrets` is decided by which menu
    /// item was chosen and, for `true`, only after the confirmation below — the
    /// file's own text is `WireGuardConfig.exportText(includingSecrets:)`, which is
    /// where the headers and the redaction live so a test can hold them.
    private func exportWireGuard(_ id: String, includingSecrets: Bool) {
        guard permitsRawExport(id) else { return }
        let toExport: WireGuardConfig
        do { toExport = try vpn.wireGuardConfig(for: id).withSecretsForExport() }
        catch { vpn.lastError = "Couldn't read the keys for export: \(error.localizedDescription)"; return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(toExport.name.isEmpty ? vpn.displayName(for: id) : toExport.name).conf"
        panel.allowedContentTypes = [UTType(filenameExtension: "conf") ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try ConfigSecretTransfer.write(toExport.exportText(includingSecrets: includingSecrets), to: url)
        } catch {
            vpn.lastError = error.localizedDescription
            return
        }
        // Say what happened, either way — a note inside a file nobody reopens tells
        // nobody anything, and "it contains your keys" is worth repeating outside the
        // dialog the user just dismissed. The toast is the pane-independent home for
        // this now that the export is a menu item rather than a button with a caption
        // under it.
        let notice = includingSecrets
            ? "Wrote \(url.lastPathComponent) WITH this VPN\u{2019}s \(WireGuardConfig.humanList(toExport.presentSecretFields)) in it. Delete the file once the other client has \(toExport.presentSecretFields.count == 1 ? "it" : "them")."
            : (toExport.exportOmissionNotice.isEmpty
               ? "Wrote \(url.lastPathComponent)."
               : toExport.exportOmissionNotice)
        ToastCenter.shared.post(notice,
                                symbol: includingSecrets ? "key.fill" : "key.slash",
                                tint: includingSecrets ? .red : .indigo,
                                seconds: 10)
    }
}

/// Shown when SimpleVPN could NOT move this VPN's private key into the keychain,
/// so the key is still stored alongside the configuration. A failed migration that
/// nobody can see is a private key sitting in the preferences with nobody aware of
/// it, which is the whole problem the migration exists to fix.
private struct InlineKeyStillStoredBadge: View {
    let reason: String?

    var body: some View {
        if let reason {
            Label {
                Text("Private key stored with the configuration")
            } icon: {
                Image(systemName: "key.slash.fill")
            }
            .labelStyle(.iconOnly)
            .foregroundStyle(.orange)
            .help(reason)
            .accessibilityLabel("Private key still stored with the configuration")
            .accessibilityValue(reason)
        }
    }
}

/// Small warning badge when any certificate embedded in the profile is expired
/// or expires within 30 days — surfaced in the list so it's seen before the
/// connection fails.
private struct CertExpiryBadge: View {
    let ovpn: String?

    var body: some View {
        if let state = worstExpiry {
            Label {
                Text(state == .expired ? "Certificate expired" : "Certificate expiring")
            } icon: {
                Image(systemName: state == .expired
                      ? "exclamationmark.seal.fill" : "clock.badge.exclamationmark")
            }
            .labelStyle(.iconOnly)
            .foregroundStyle(state == .expired ? AnyShapeStyle(.red) : AnyShapeStyle(.orange))
            .help(state == .expired ? "A certificate in this VPN has expired"
                                    : "A certificate in this VPN expires within 30 days")
            .accessibilityLabel(state == .expired ? "Certificate expired"
                                                  : "Certificate expiring soon")
        }
    }

    private enum State { case expired, expiring }

    private var worstExpiry: State? {
        guard let ovpn else { return nil }
        var expiring = false
        for slot in [CertSlot.ca, .cert] {
            guard let block = OVPNInline.block(for: slot, in: ovpn) else { continue }
            for cert in CertificateImport.certificates(inPEM: block.content) {
                switch CertificateSummary(certificate: cert).expiryState {
                case .expired: return .expired
                case .expiringSoon: expiring = true
                case .ok: break
                }
            }
        }
        return expiring ? .expiring : nil
    }
}
