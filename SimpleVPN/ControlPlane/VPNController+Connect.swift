// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  VPNController+Connect.swift
//  The connect/disconnect half of VPNController: every path that starts or stops
//  a tunnel funnels through here — the detail pane, the sidebar play button, the
//  menu bar, compositions, the CLI and intents alike — plus the credential
//  plumbing those paths draw on: transient (mid-typing) credentials, the
//  configured credential source (manual / 1Password / Apple Passwords / Touch
//  ID), the per-VPN auth shape, pause/resume with its watchdogs, and reconnect.
//  Stored state lives in VPNController.swift (extensions cannot hold it).
//

import Foundation
import AppKit
@preconcurrency import NetworkExtension
import os

extension VPNController {

    /// Re-run the connect a failure came from (the sheet's Try Again). Clearing
    /// first is also what dismisses the sheet, so the caller passes the id it
    /// captured rather than reading it back out of the failure.
    func retryConnect(id: String) async {
        clearFailure()
        do {
            try await connectUsingConfiguredSource(
                id: id, typedOTP: transientCredentials(for: id).otp)
        } catch is CancellationError {
            // The user backed out — an outcome, not a failure.
        } catch {
            Self.log.error("retry failed for \(id, privacy: .public): \(error.localizedDescription, privacy: .public)")
            report(error, profile: id)
        }
    }

    // MARK: Transient sign-in fields


    /// The form starts with any edits already in memory, then uses
    /// the saved credentials, else empty.
    func transientCredentials(for id: String) -> TransientCredentials {
        if let existing = transientCreds[id] { return existing }
        var fresh = TransientCredentials()
        if let saved = savedCredentials(id: id) {
            fresh.username = saved.username
            fresh.password = saved.password
        }
        return fresh
    }


    /// Route ALL credential edits through here: updates the shared state and —
    /// when Remember is on and the profile allows saving — persists to the
    /// keychain shortly after typing stops. "Remember" means remembered, not
    /// "remembered only if you happened to connect before quitting".
    func setTransientCredentials(_ creds: TransientCredentials, for id: String) {
        guard !locallyRemovedProfileIDs.contains(id) else { return }
        transientCreds[id] = creds
        credentialSaveTasks[id]?.cancel()
        credentialSaveTasks[id] = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(600))
            guard !Task.isCancelled else { return }
            self?.credentialSaveTasks[id] = nil
            self?.persistIfRemembered(id: id)
        }
    }

    private func persistIfRemembered(id: String) {
        let c = transientCredentials(for: id)
        guard remembersPassword(for: id),
              !c.username.isEmpty, !c.password.isEmpty else { return }
        do {
            try saveOrdinarySignIn(id: id, username: c.username, password: c.password)
        } catch {
            Self.log.error("saveCredentials failed for \(id, privacy: .public): \(error.localizedDescription, privacy: .public)")
        }
    }

    /// Every ordinary password write, including the editor and Connect, observes the
    /// same protection decision. The protected item also covers a preferences save in flight.
    func saveOrdinarySignIn(id: String, username: String, password: String) throws {
        guard !locallyRemovedProfileIDs.contains(id), allowsPasswordSave(id: id),
              !authConfig(for: id).protectWithBiometrics,
              !BiometricCredentialStore.exists(profile: id) else { return }
        if let saved = savedCredentials(id: id),
           saved.username == username && saved.password == password { return }
        try KeychainCredentialStore.saveCredentials(profile: id, .init(username: username, password: password))
    }

    // MARK: Credential source (manual / 1Password / Apple Passwords / KeePassXC)

    /// The one user-facing answer to “will this password be kept?”  Old
    /// profiles predate the explicit opt-in field, but a password already in
    /// the keychain is durable evidence of that earlier decision.  New profiles
    /// have neither and start false.
    func remembersPassword(for id: String) -> Bool {
        if authConfig(for: id).rememberCredentials { return true }
        guard credentialSource(for: id).kind == .manual else { return false }
        return savedCredentials(id: id)?.password.isEmpty == false
    }


    func credentialSource(for id: String) -> CredentialSource {
        if let cached = credentialSources[id] { return cached }
        let proto = managers[id]?.protocolConfiguration as? NETunnelProviderProtocol
        return CredentialSource.decode(from: proto?.providerConfiguration?["credsource"] as? Data)
    }

    func setCredentialSource(_ source: CredentialSource, for id: String) async throws {
        guard !ManagedPolicy.lockConfiguration else { throw Self.configLocked }
        preparedOnePasswordSignIns.removeValue(forKey: id)
        guard let mgr = managers[id],
              let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol else { throw err("The VPN is no longer available.") }
        var conf = proto.providerConfiguration ?? [:]
        if let blob = source.encodedBlob() { conf["credsource"] = blob }
        else { conf.removeValue(forKey: "credsource") }
        proto.providerConfiguration = conf
        mgr.protocolConfiguration = proto
        try await mgr.saveToPreferences()
        try await mgr.loadFromPreferences()
        credentialSources[id] = source
        // Changing the source retires any "type it this time" escape: the user
        // has just answered the question that flag was standing in for.
        setTypedSignInOnce(false, for: id)
        Self.log.log("credential source for \(id, privacy: .public): \(source.kind.rawValue, privacy: .public)")
    }

    /// The provider a profile's configured source implies. Manual returns nil —
    /// the caller uses the typed/remembered credentials instead, and so does an
    /// active "type it this time".
    ///
    /// Every vendor-backed source resolves through `LocalVaultRegistry`, so a new
    /// password app is one adapter rather than another case here (that switch is
    /// exactly what had to be unpicked when Keeper turned out to have a local
    /// path after all). Apple Passwords is deliberately a transient delivery here:
    /// AuthenticationServices returns the one authorized selection into the visible
    /// fields; SimpleVPN cannot enumerate or fetch its private catalogue.
    func managerProvider(for id: String) -> CredentialProvider? {
        guard !typedSignInOnce.contains(id) else { return nil }
        let source = credentialSource(for: id)
        switch source.kind {
        case .manual:
            // Touch ID-protected saved credentials act as a manager: one
            // fingerprint releases username + password (+ the one-time code,
            // when a TOTP secret is stored).
            if authConfig(for: id).protectWithBiometrics, BiometricCredentialStore.exists(profile: id) {
                let name = profiles.first { $0.id == id }?.name ?? "the VPN"
                return BiometricCredentialProvider(reason: "unlock the sign-in for \(name)")
            }
            return nil
        case .applePasswords:
            // The stored kind remembers the person's chosen workflow, while a
            // nil provider keeps the actual values in the ordinary transient
            // fields and makes Connect consume those exact in-memory values.
            return nil
        case .onePassword, .keePassXC, .keeper, .bitwarden, .dashlane,
             .keePassFile, .passwordStore, .lastPass, .protonPass, .passbolt:
            // The adapter owns the vendor's quirks (1Password's account
            // fallback, Keeper's and Bitwarden's channel choice) — this seam only asks for a
            // fetcher. A source that names nothing to fetch yields nil, which
            // routes to the typed fields rather than a doomed lookup.
            return LocalVaultRegistry.adapter(for: source.kind)?.provider(for: source)
        }
    }

    /// "Type it each time" means it. Choosing that row must actually remove what
    /// was kept for this VPN — both stores — or the promise on screen ("nothing
    /// is saved") is false the moment it is made. The transient (mid-typing)
    /// copy stays: the user may be in the middle of connecting.
    func forgetSavedSignIn(id: String) {
        credentialSaveTasks.removeValue(forKey: id)?.cancel()
        KeychainCredentialStore.deleteCredentials(profile: id)
        BiometricCredentialStore.delete(profile: id)
        var auth = authConfig(for: id)
        guard auth.protectWithBiometrics || auth.rememberCredentials else { return }
        auth.rememberCredentials = false
        auth.protectWithBiometrics = false
        authConfigs[id] = auth
        Task { try? await setAuthConfig(auth, for: id) }
    }

    /// The source that will ACTUALLY be used, which is what every readiness
    /// decision must gate on. It differs from the stored choice in two ways, and
    /// both used to be places where a Connect button lit up for a lookup that
    /// could not happen:
    ///   • "type it this time" is on (the recovery path), or
    ///   • the chosen password app has nothing linked to fetch, so the typed
    ///     fields are what the connect will really use.
    func effectiveCredentialKind(for id: String) -> CredentialSourceKind {
        let stored = credentialSource(for: id).kind
        guard stored != .manual else { return .manual }
        return managerProvider(for: id) == nil ? .manual : stored
    }

    /// Whether the Touch ID store can satisfy this profile's whole sign-in
    /// unattended (creds present; the code too when one is required).
    func biometricCanServe(id: String) -> Bool {
        guard authConfig(for: id).protectWithBiometrics else { return false }
        let info = BiometricCredentialStore.info(profile: id)
        guard info.exists else { return false }
        return !requiresOTP(for: id) || info.hasTOTP
    }

    /// Set or replace the authenticator (TOTP) secret inside an existing
    /// protected item. Reading the current username/password back takes one
    /// Touch ID prompt — changing what the fingerprint guards should cost one.
    func updateProtectedTOTP(id: String, secret: String?) async throws {
        guard BiometricCredentialStore.exists(profile: id) else { return }
        let name = profiles.first { $0.id == id }?.name ?? "the VPN"
        let provider = BiometricCredentialProvider(reason: "update the sign-in for \(name)")
        let raw = try await provider.resolve(profile: id, fields: [.username, .password])
        guard !locallyRemovedProfileIDs.contains(id), BiometricCredentialStore.exists(profile: id) else { return }
        try BiometricCredentialStore.save(profile: id, .init(
            username: raw.username ?? "", password: raw.password ?? "",
            totpSecret: secret?.isEmpty == true ? nil : secret))
        Self.log.log("protected TOTP secret \(secret == nil ? "cleared" : "updated", privacy: .public) for \(id, privacy: .public)")
    }

    /// Flip Touch ID protection for a profile's saved credentials, migrating the
    /// secret between the plain and protected stores. Turning protection OFF
    /// needs the secret back, which itself takes one Touch ID prompt (unless the
    /// live session state already has it).
    func setBiometricProtection(_ on: Bool, for id: String, totpSecret: String? = nil) async throws {
        guard !ManagedPolicy.lockConfiguration else { throw Self.configLocked }
        guard !locallyRemovedProfileIDs.contains(id) else { return }
        credentialSaveTasks.removeValue(forKey: id)?.cancel()
        var auth = authConfig(for: id)
        let name = profiles.first { $0.id == id }?.name ?? "the VPN"
        if on {
            // Source the secret from what's live (typed) or saved.
            let c = transientCredentials(for: id)
            let saved = savedCredentials(id: id)
            let username = !c.username.isEmpty ? c.username : (saved?.username ?? "")
            let password = !c.password.isEmpty ? c.password : (saved?.password ?? "")
            guard !username.isEmpty, !password.isEmpty else {
                throw err("Enter (or save) the username and password first, then turn on Touch ID protection.")
            }
            try BiometricCredentialStore.save(profile: id, .init(
                username: username, password: password, totpSecret: totpSecret))
            // The plain-keychain copy would defeat the point of the gate.
            KeychainCredentialStore.deleteCredentials(profile: id)
            transientCreds[id] = nil
            // Touch ID is a stronger form of remembering this sign-in, not an
            // exception to the user's "Save password" choice. Keeping these
            // facts together means every surface can truthfully show Save
            // password as on while its protected variant is selected.
            auth.rememberCredentials = true
            auth.protectWithBiometrics = true
            try await setAuthConfig(auth, for: id)
            Self.log.log("biometric protection ON for \(id, privacy: .public)")
        } else {
            guard BiometricCredentialStore.exists(profile: id) else {
                auth.protectWithBiometrics = false
                try await setAuthConfig(auth, for: id)
                return
            }
            let provider = BiometricCredentialProvider(reason: "move the sign-in for \(name) out of Touch ID protection")
            let raw = try await provider.resolve(profile: id, fields: [.username, .password])
            // A protected credential was necessarily saved. Preserve that
            // choice when moving it back to the ordinary keychain.
            auth.rememberCredentials = true
            auth.protectWithBiometrics = false
            guard !locallyRemovedProfileIDs.contains(id) else { return }
            try await setAuthConfig(auth, for: id)
            guard !locallyRemovedProfileIDs.contains(id) else { return }
            if allowsPasswordSave(id: id) {
                try KeychainCredentialStore.saveCredentials(profile: id, .init(
                    username: raw.username ?? "", password: raw.password ?? ""))
            }
            var live = transientCredentials(for: id)
            live.username = raw.username ?? live.username
            live.password = raw.password ?? live.password
            transientCreds[id] = live
            BiometricCredentialStore.delete(profile: id)
            Self.log.log("biometric protection OFF for \(id, privacy: .public)")
        }
    }

    // MARK: Authentication shape (per-VPN OTP requirement + password template)


    func authConfig(for id: String) -> VPNAuthConfig {
        if let cached = authConfigs[id] { return cached }
        let proto = managers[id]?.protocolConfiguration as? NETunnelProviderProtocol
        return VPNAuthConfig.decode(from: proto?.providerConfiguration?["auth"] as? Data)
    }

    func setAuthConfig(_ auth: VPNAuthConfig, for id: String) async throws {
        guard !ManagedPolicy.lockConfiguration else { throw Self.configLocked }
        guard let mgr = managers[id],
              let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol else { throw err("The VPN is no longer available.") }
        var conf = proto.providerConfiguration ?? [:]
        if let blob = auth.encodedBlob() {
            conf["auth"] = blob
        } else {
            conf.removeValue(forKey: "auth")
        }
        proto.providerConfiguration = conf
        mgr.protocolConfiguration = proto
        try await mgr.saveToPreferences()
        try await mgr.loadFromPreferences()
        authConfigs[id] = auth
        Self.log.log("auth config saved for \(id, privacy: .public): requiresOTP=\(auth.requiresOTP)")
    }

    // MARK: Connect / disconnect

    /// Connect from a PROVIDER — the shape every existing caller uses. Resolves it into
    /// an `AuthPlan` and hands that to the real funnel below, so there is exactly one
    /// place a plan is executed.
    ///
    /// A provider always resolves to `.value`: that is what `CredentialProvider` IS,
    /// and it is why the other two deliveries could never be expressed through it. See
    /// `AuthPlan`'s header.
    func connect(id: String, using provider: CredentialProvider,
                 request: CredentialRequest, remember: Bool) async throws {
        Self.log.log("connect: \(id, privacy: .public) source=\(provider.id, privacy: .public)")
        let raw = try await provider.resolve(profile: id, fields: request.fields)
        try await connect(id: id, plan: .value(raw), request: request, remember: remember)
    }

    /// THE ONE FUNNEL. Executes a plan.
    ///
    /// Taking a plan rather than a fetcher is what removed the double resolve:
    /// `connectUsingConfiguredSource` used to resolve its provider, wrap the result in a
    /// `ManualCredentialProvider` purely to satisfy this signature, and let this method
    /// resolve THAT — a wrapper whose only job was smuggling a value through a protocol
    /// that wanted a fetcher, and which silently dropped `passkeyAssertion` because it
    /// had no field for it.
    func connect(id: String, plan: AuthPlan,
                 request: CredentialRequest, remember: Bool) async throws {
        // The control-plane guard chain (MDM, future Tcl) — every connect path
        // funnels through this method, so this one check covers the detail pane,
        // sidebar, menu bar, compositions, CLI and intents alike.
        if let why = controlDenied(.connect(profile: id)) { throw err(why) }
        guard managers[id]?.protocolConfiguration is NETunnelProviderProtocol else {
            throw err("no such profile")
        }

        guard virtualManager(for: id) == nil, let reservation = connectionReservations.reserve(owner: "profile." + id, members: [id]) else {
            throw err("This VPN is starting or belongs to an active virtual connection.")
        }
        defer { connectionReservations.finish(reservation) }

        // First connect of an OpenVPN profile is the moment to ask macOS to approve the
        // system extension — not app launch. A brand-new user should meet the app, not a
        // security dialog for a capability they haven't asked for yet. Every connect path
        // funnels through here, so this covers the sidebar play button and the menu bar
        // as well as the detail pane.
        if let ensureExtensionReady, !(await ensureExtensionReady()) {
            throw err("SimpleVPN needs its network extension approved before it can connect. Open System Settings ▸ General ▸ Login Items & Extensions ▸ Network Extensions and allow SimpleVPN.")
        }
        if hasPacketPolicy(for: id) { try await SystemExtensionManager.requireCurrentProvider() }
        let raw: RawCredentials
        switch plan {
        case .value(let values):
            raw = values
        // NEITHER of these reaches this method today, and that is a statement rather
        // than an omission. A `.possession` plan is executed by the engine that owns
        // the name — the SSH engine sets `SSH_OPTIONS_IDENTITY_AGENT` from its own
        // stored socket path — and never goes near `startTunnel(options:)`. A `.typedByDevice`
        // plan is executed by the connect FORM, which is the only place a focused field
        // exists; by the time it gets here the code is already a typed value. The switch
        // is exhaustive so that a future producer has to come and decide, rather than
        // finding a `default` that quietly did the wrong thing.
        case .possession(let possession):
            throw err("This VPN signs in with \(possession.loggableSummary), which its "
                      + "engine handles itself \u{2014} there is nothing for SimpleVPN to send.")
        case .typedByDevice:
            throw err("Waiting for your security key. Touch it, then connect.")
        }
        let signIn = try openVPNSignIn(id: id, raw: raw, request: request)
        let engine = signIn.credentials

        if remember, !engine.username.isEmpty {
            if authConfig(for: id).protectWithBiometrics {
                // A settings-only import can request protection before a password
                // exists. Populate it on explicit sign-in, after editing is done.
                if !locallyRemovedProfileIDs.contains(id), allowsPasswordSave(id: id),
                   !BiometricCredentialStore.exists(profile: id), let password = raw.password, !password.isEmpty {
                    try BiometricCredentialStore.save(profile: id, .init(username: engine.username, password: password))
                    transientCreds[id] = nil
                }
            } else {
                try saveOrdinarySignIn(id: id, username: engine.username, password: raw.password ?? "")
            }
        }
        // Session secrets ride startTunnel options — in-memory through the NE
        // session. The extension runs as root in the system context and cannot
        // read the user's keychain, so options are the only reliable handoff.
        let secrets = KeychainCredentialStore.loadProfileSecrets(profile: id)
        var options: [String: NSObject] = [
            "username": engine.username as NSString,
            "password": engine.password as NSString,
        ]
        if let p = secrets?.proxyPassword { options["proxyPassword"] = p as NSString }
        if let p = secrets?.privateKeyPassword { options["privateKeyPassword"] = p as NSString }
        // The static-challenge response rides its own option so the bridge can
        // hand it to the engine as ProvideCreds.response.
        if let response = signIn.response {
            options["challengeResponse"] = response as NSString
        }
        // A password manager can also supply the private-key passphrase; it wins
        // over the keychain copy so the mapped 1Password field takes effect.
        if let p = raw.privateKeyPassphrase, !p.isEmpty { options["privateKeyPassword"] = p as NSString }

        // The profile's secret inline blocks — `<key>`, `<tls-crypt>`, … — which are
        // NOT in providerConfiguration (see OVPNSecretMaterial). openvpn3 takes the
        // configuration as a string, so the extension splices them back into it and
        // the material only ever exists in memory there. Same handoff as every other
        // per-profile secret, for the same reason: the extension runs as root in the
        // system context and cannot read the user's keychain.
        let configurationGate = openVPNConfigurationGate(for: id)
        await configurationGate.acquire()
        defer { configurationGate.release() }
        guard !locallyRemovedProfileIDs.contains(id), let mgr = managers[id],
              let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol else {
            throw err("The VPN is no longer available.")
        }
        let required = OVPNSecretMaterial.markedTags(in: proto.providerConfiguration?["ovpn"] as? String ?? "")
        var inlineSecrets = ovpnSecrets(for: id)
        if !required.isEmpty || !inlineSecrets.isEmpty {
            do {
                inlineSecrets = try await Task.detached {
                    try KeychainCredentialStore.ovpnInlineSecretsForExport(profile: id)
                }.value
            } catch { throw OpenVPNConfigurationEdit.Failure.unavailable }
            guard required.isSubset(of: inlineSecrets.keys) else {
                throw OpenVPNConfigurationEdit.Failure.missing
            }
        }
        if !inlineSecrets.isEmpty {
            options["ovpnInlineSecrets"] = inlineSecrets as NSDictionary
            // Tag names only — the contents are the secret, the names are not.
            Self.log.log("connect: re-inserting \(inlineSecrets.keys.sorted().joined(separator: ","), privacy: .public) for \(id, privacy: .public)")
        }

        // Org policy travels with every session so the extension enforces it at
        // connect regardless of the persisted config (a profile saved before the
        // policy was pushed can't be used to leak). This is the real enforcement
        // point — the UI gates are only cosmetic.
        if ManagedPolicy.forceKeepInsideVPN { options["policyKeepInside"] = true as NSNumber }
        if ManagedPolicy.disableDivertRules { options["policyNoDiverts"] = true as NSNumber }

        // "Allow local network access": the networks this Mac is on right now, for the
        // engine's own carve-out (openvpn3 asks the tun builder for them and makes
        // net_gateway routes itself). Computed HERE because this process is
        // unsandboxed; re-computed per connect, never cached.
        if overrides(for: id).allowLocalLanAccess == true {
            let local = LocalNetworkCarveOut.live()
            if !local.isEmpty { options[LocalNetworkCarveOut.optionKey] = local as NSArray }
        }

        mgr.isEnabled = true
        do {
            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()
        } catch {
            // A silent stop here looked identical to "nothing happened" in the
            // 15:08 diagnostics — every stage failure must name itself.
            Self.log.error("connect prefs save/load failed for \(id, privacy: .public): \(error.localizedDescription, privacy: .public)")
            throw error
        }
        guard let session = mgr.connection as? NETunnelProviderSession else {
            Self.log.error("connect: no NETunnelProviderSession for \(id, privacy: .public)")
            throw err("The VPN configuration isn't ready — try removing and re-importing it.")
        }
        guard connectionReservations.isCurrent(reservation), virtualManager(for: id) == nil, !Task.isCancelled else { throw CancellationError() }
        do {
            try startWithInitialGateway(session, profile: id, options: options)
            Self.log.log("startTunnel dispatched for \(id, privacy: .public) (status now \(Self.statusText(mgr.connection.status), privacy: .public))")
        } catch {
            // Without this line a failed start is invisible in a log capture —
            // the error only reaches the UI alert.
            Self.log.error("startTunnel failed for \(id, privacy: .public): \(error.localizedDescription, privacy: .public)")
            throw error
        }
        // The notification observer is matched at fire time, but the transition to
        // .connecting can precede this line — pull current statuses now so the
        // watchdog is guaranteed to start counting.
        resyncStatuses()
        // Part of this connect attempt: is a Wi-Fi sign-in page in the way? The
        // engine would otherwise retry silently against a network that answers
        // every request with a login page. Tell the user in seconds, not after
        // the 45 s watchdog. (Probe runs only on user-initiated connects.)
        Task { [weak self] in
            guard let self else { return }
            await self.recheckCaptivePortal()
            guard self.captivePortalSuspected,
                  self.profiles.first(where: { $0.id == id })?.status != .connected else { return }
            let name = self.profiles.first { $0.id == id }?.name ?? "The VPN"
            ToastCenter.shared.post(
                "This Wi-Fi wants you to sign in before \(name) can connect.",
                symbol: "wifi.exclamationmark", tint: .indigo, seconds: 12,
                actionTitle: "Open Sign-In Page") { [weak self] in
                    guard let self else { return }
                    NSWorkspace.shared.open(self.captivePortalURL ?? ConnectionDiagnostics.captivePortalProbeURL)
                }
        }
        appliedOverrides[id] = overrides(for: id)   // what this session runs with
        appliedOVPN[id] = ovpnText(id: id) ?? ""
    }

    func openVPNSignIn(id: String, raw: RawCredentials, request: CredentialRequest) throws -> (credentials: EngineCredentials, response: String?) {
        let engine: EngineCredentials
        let response: String?
        if hasStaticChallenge(id) {
            // A static challenge travels separately. Other profiles may use a password template.
            engine = EngineCredentials(username: raw.username ?? "", password: raw.password ?? "")
            let otp = raw.otp?.trimmingCharacters(in: .whitespaces) ?? ""
            response = otp.isEmpty ? nil : otp
        } else {
            engine = request.assemble(from: raw)
            response = nil
        }
        guard isAutologin(id) || (!engine.username.isEmpty && !engine.password.isEmpty) else {
            throw err("Missing OpenVPN username or password.")
        }
        return (engine, response)
    }

    /// Unified connect from the shared credential state (the store every surface
    /// edits). Persists username+password iff the shared Remember preference is on
    /// and the profile allows saving; the OTP is consumed and cleared.
    func connectWithTransientCredentials(id: String) async throws {
        // Tailscale has no username/password to collect — it signs in with a
        // setup key or a browser; WireGuard signs in with its stored keys.
        // Every connect entry point funnels here or to one of the two below,
        // so the branches belong at each of them.
        if isTailscale(id) { try await connectTailscale(id: id); return }
        if isProxyTunnel(id) { try await connectProxyTunnel(id: id); return }
        if isWireGuard(id) { try await connectWireGuard(id: id); return }
        if isSSHNetworkTunnel(id) { try await connectSSHNetworkTunnel(id: id); return }
        let c = transientCredentials(for: id)
        let auth = effectiveAuthConfig(for: id)
        let provider = ManualCredentialProvider(username: c.username, password: c.password, otp: c.otp)
        try await connect(id: id, using: provider, request: auth.request,
                          remember: remembersPassword(for: id) && allowsPasswordSave(id: id))
        transientCreds[id]?.otp = ""
        // A typed connect that worked retires the "type it this time" escape:
        // the next connect goes back to the source the user actually chose, and
        // finds out for itself whether it is available again.
        setTypedSignInOnce(false, for: id)
    }

    private func allowsPasswordSave(id: String) -> Bool {
        allowsPasswordSaveEvaluator?(id) ?? true
    }

    func profileEvaluation(for id: String) -> ProfileEvaluation? {
        profileEvaluationProvider?(id)
    }


    /// Autologin profiles authenticate with their certificate alone — there is
    /// no username or password to collect, gate on, or save.
    func isAutologin(_ id: String) -> Bool {
        profileEvaluation(for: id)?.autologin ?? false
    }

    /// The profile declares `static-challenge`: the server demands a challenge
    /// response (the one-time code) alongside — not inside — the password.
    func hasStaticChallenge(_ id: String) -> Bool {
        !(profileEvaluation(for: id)?.staticChallenge.isEmpty ?? true)
    }

    /// The auth shape connect flows and forms should READ: the persisted config
    /// with requiresOTP forced on when the profile itself declares a static
    /// challenge — the server will demand the code regardless of the toggle,
    /// and this is also what fixes profiles imported before the challenge was
    /// wired up. Writes still go through setAuthConfig with the raw config.
    func effectiveAuthConfig(for id: String) -> VPNAuthConfig {
        var auth = authConfig(for: id)
        if hasStaticChallenge(id) { auth.requiresOTP = true }
        return auth
    }

    func requiresOTP(for id: String) -> Bool {
        effectiveAuthConfig(for: id).requiresOTP
    }

    /// The ONE readiness decision every Connect affordance reads — the detail
    /// Connect button, the sidebar play button and the menu row — so a control
    /// is never enabled in one place and disabled in another. (Tailscale used to
    /// be connectable from the detail pane yet stuck on "Sign-in needed" in the
    /// sidebar because each view recomputed this for itself.)
    func connectReadiness(for id: String) -> ConnectReadiness {
        connectInputs(for: id).readiness
    }

    /// Gather the plain facts `ConnectReadiness` turns on. Kept separate from the
    /// (pure, testable) decision so the keychain/evaluator lookups happen once,
    /// and only for the kinds that need them.
    func connectInputs(for id: String) -> ConnectInputs {
        var inputs = ConnectInputs()
        inputs.kind = profiles.first { $0.id == id }?.kind ?? .openVPN

        // Tailscale, Proxy Tunnels and WireGuard decide on their own settings —
        // no typed credentials, so skip the evaluator/keychain work entirely.
        if inputs.kind == .tailscale { return inputs }
        if inputs.kind == .proxyTunnel {
            let config = proxyTunnelConfig(for: id)
            inputs.proxyHasProblem = config.connectProblem != nil
            inputs.proxyRequiresAuth = config.requiresAuth
            if config.requiresAuth {
                let creds = proxyTunnelCredentials(for: id)
                inputs.proxyCredentialsComplete = ProxyTunnelStartConfig.authenticationProblem(config: config, username: creds.username, password: creds.password) == nil
            }
            return inputs
        }
        if inputs.kind == .wireGuard {
            inputs.wireGuardHasProblem = wireGuardConfig(for: id).connectProblem != nil
            inputs.wireGuardHasKey = wireGuardConfig(for: id).usesTeleport
                ? teleportSession(for: id) != nil : wireGuardHasPrivateKey(id)
            return inputs
        }
        if inputs.kind == .sshNetworkTunnel {
            let config = sshNetworkTunnelConfig(for: id)
            inputs.sshNetHasProblem = config.connectProblem != nil
            let secrets = sshNetworkTunnelSecrets(for: id)
            inputs.sshNetHasCredential = switch config.authMethod {
            case .agent: true   // the agent holds the key; connecting is what asks it
            case .password: !secrets.password.isEmpty
            case .privateKey: !secrets.privateKeyPEM.isEmpty
            case .certificate: !secrets.privateKeyPEM.isEmpty && !secrets.certificatePEM.isEmpty
            }
            return inputs
        }

        inputs.autologin = isAutologin(id)
        inputs.managerKind = effectiveCredentialKind(for: id)
        if inputs.managerKind != .manual {
            let source = credentialSource(for: id)
            let hasEntry = !source.reference.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            let hasAccount = source.kind != .onePassword
                || !OnePasswordAccountMemory.effectiveAccount(for: source)
                    .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            inputs.managerSourceConfigured = hasEntry && hasAccount
        }
        inputs.requiresOTP = effectiveAuthConfig(for: id).requiresOTP
        inputs.hasLockedUsername = !(profileEvaluation(for: id)?.userlockedUsername.isEmpty ?? true)
        let c = transientCredentials(for: id)
        inputs.typedUsername = !c.username.trimmingCharacters(in: .whitespaces).isEmpty
        inputs.typedPassword = !c.password.isEmpty
        inputs.typedOTP = !c.otp.trimmingCharacters(in: .whitespaces).isEmpty

        // Touch ID facts only matter for a manual, protected source (a manager
        // source resolves its own secret); reading them otherwise is a needless
        // keychain hit on every redraw.
        inputs.biometricProtected = authConfig(for: id).protectWithBiometrics
        if inputs.managerKind == .manual, inputs.biometricProtected {
            let info = BiometricCredentialStore.info(profile: id)
            inputs.biometricStored = info.exists
            inputs.biometricHasTOTP = info.hasTOTP
        }
        return inputs
    }

    enum QuickConnectOutcome: Equatable {
        case started, needsInput, failed
    }

    @discardableResult
    func connectWithSavedCredentials(id: String) async -> Bool {
        await quickConnect(id: id) == .started
    }

    /// How a VPN connects with nothing typed. The ONE answer: `quickConnect` follows
    /// it and `canReconnectUnattended` judges it, so they cannot disagree about where
    /// a kind keeps its sign-in.
    private enum SavedSignIn {
        /// Tailscale, Proxy Tunnel, WireGuard and SSH Network Tunnel read their own
        /// stored settings and keys. `connectReadiness` says whether those are complete.
        case engine(VPNKind)
        case autologin
        case manager(CredentialProvider)
        case saved(KeychainCredentialStore.Credentials)
        case needsInput
    }

    private func savedSignIn(for id: String) -> SavedSignIn {
        if isTailscale(id) { return .engine(.tailscale) }
        if isProxyTunnel(id) { return .engine(.proxyTunnel) }
        if isWireGuard(id) { return .engine(.wireGuard) }
        if isSSHNetworkTunnel(id) { return .engine(.sshNetworkTunnel) }
        if isAutologin(id) { return .autologin }   // the certificate is the sign-in
        if let provider = managerProvider(for: id) {
            return authSatisfaction(for: id).connectsUnattended ? .manager(provider) : .needsInput
        }
        let auth = effectiveAuthConfig(for: id)
        guard !typedSignInOnce.contains(id), credentialSource(for: id).kind == .manual,
              !auth.protectWithBiometrics, !auth.requiresOTP,
              let saved = savedCredentials(id: id), !saved.password.isEmpty else { return .needsInput }
        return .saved(saved)
    }

    /// A connection error has already been reported. Only a missing sign-in
    /// should open and focus the credential fields.
    func quickConnect(id: String) async -> QuickConnectOutcome {
        do {
            switch savedSignIn(for: id) {
            case .engine(.tailscale): try await connectTailscale(id: id)
            case .engine(.proxyTunnel): try await connectProxyTunnel(id: id)
            case .engine(.wireGuard): try await connectWireGuard(id: id)
            case .engine: try await connectSSHNetworkTunnel(id: id)
            case .autologin:
                try await connect(id: id, using: ManualCredentialProvider(username: "", password: "", otp: ""),
                                  request: .usernamePassword, remember: false)
            case .manager(let provider):
                try await connect(id: id, using: provider, request: effectiveAuthConfig(for: id).request, remember: false)
            case .saved(let saved):
                let provider = ManualCredentialProvider(username: saved.username, password: saved.password, otp: "")
                try await connect(id: id, using: provider, request: .usernamePassword, remember: false)
            case .needsInput: return .needsInput
            }
            return .started
        } catch {
            report(error, profile: id)
            return .failed
        }
    }

    /// Connect honoring the profile's configured credential source. For a
    /// manager source, resolves the item (prompting Touch ID / keychain as the
    /// manager sees fit) and overlays the typed OTP only if the manager didn't
    /// supply one. Manual sources fall back to the shared credential state.
    func connectUsingConfiguredSource(id: String, typedOTP: String) async throws {
        if isTailscale(id) { try await connectTailscale(id: id); return }
        if isProxyTunnel(id) { try await connectProxyTunnel(id: id); return }
        if isWireGuard(id) { try await connectWireGuard(id: id); return }
        if isSSHNetworkTunnel(id) { try await connectSSHNetworkTunnel(id: id); return }
        guard managerProvider(for: id) != nil else {
            try await connectWithTransientCredentials(id: id)
            return
        }
        // ONE resolve, and the plan crosses the seam. This used to resolve here, wrap
        // the result in a `ManualCredentialProvider`, and let `connect` resolve the
        // wrapper — see `VPNController+Auth.swift`'s header.
        let plan = try await authPlan(for: id, typedOTP: typedOTP)
        // A first Connect to a newly dragged 1Password item may learn from that
        // one approved response that the item carries a verification code. Read
        // the now-settled shape after planning so those same returned values are
        // assembled correctly; never make a second password-manager request.
        let request = effectiveAuthConfig(for: id).request
        try await connect(id: id, plan: plan, request: request, remember: false)
    }

    // MARK: Compositions (multiple VPNs connected together)


    /// Connect every member of a composition, in dependency order: a member that
    /// runs "over" another waits for that one to reach `.connected` first (bounded).
    /// Members needing a fresh OTP are collected in `compositionNeedsAttention`.
    private func needsSharedInterface(_ composition: VPNComposition) -> Bool {
        if composition.usesSharedRouter { return true }
        let ids = Set(composition.members.map(\.profileID))
        return nativeConfigStore?.configs.contains { ids.contains($0.id) } == true ||
            subprocessSessionStore?.configurationStore?.tunnels.contains { ids.contains($0.id) && ($0.kind.isSSLVPN || ($0.kind == .ssh && $0.sshMode == .netTunnel)) } == true
    }

    func connectComposition(_ composition: VPNComposition) async {
        compositionNeedsAttention = []
        if needsSharedInterface(composition) {
            await connectThroughVirtualInterface(composition)
            return
        }
        guard composition.validationProblem == nil else {
            lastError = composition.validationProblem
            return
        }
        guard !composition.fullTunnelConflict else {
            lastError = "Choose one full tunnel for this composition."
            return
        }
        guard composition.members.allSatisfy({ member in profiles.contains { $0.id == member.profileID } }) else {
            lastError = "A VPN in this composition is missing."
            return
        }
        // Ordering alone does not select an underlay. Until the connector can
        // bind a carrier to a specific internal engine, never promise VPN-on-VPN
        // or let a failed/missing dependency fall back to physical dialing.
        guard !composition.members.contains(where: { $0.dependsOn != nil }) else {
            lastError = "Chained VPNs need a routed connection between their tunnels. This connection method does not provide one yet."
            return
        }
        compositionRouteRoles = Dictionary(uniqueKeysWithValues: composition.members.map {
            ($0.profileID, $0.role == .full ? GatewayRole.full : .split)
        })
        for member in composition.startOrder {
            guard !Task.isCancelled else { return }
            let ok = await connectWithSavedCredentials(id: member.profileID)
            if !ok { compositionNeedsAttention.append(member.profileID) }
        }
        if let owner = composition.members.first(where: { $0.role == .full })?.profileID {
            if await waitForConnected(id: owner, timeout: 15) {
                await setDefaultGateway(to: owner)
            } else if !compositionNeedsAttention.contains(owner) {
                compositionNeedsAttention.append(owner)
            }
        } else {
            await setDefaultGateway(to: nil)
        }
        if !compositionNeedsAttention.isEmpty {
            let names = compositionNeedsAttention.compactMap { id in profiles.first { $0.id == id }?.name }
                .joined(separator: ", ")
            lastError = "These VPNs in \(composition.name) still need a code, sign-in or connection: \(names)."
        }
    }

    func disconnectComposition(_ composition: VPNComposition) {
        connectionReservations.cancel(owner: "virtual." + composition.id)
        if let manager = virtualManagers[composition.id], UI.isActive(manager.connection.status) || virtualStarts[composition.id] != nil {
            manager.connection.stopVPNTunnel()
            resyncStatuses()
            return
        }
        guard !needsSharedInterface(composition) else { resyncStatuses(); return }
        let order = composition.validationProblem == nil ? composition.startOrder : composition.members
        for member in order.reversed() {
            disconnect(id: member.profileID)
            compositionRouteRoles[member.profileID] = nil
        }
    }

    /// True while any member of the composition is active.
    func isCompositionActive(_ composition: VPNComposition) -> Bool {
        if needsSharedInterface(composition) {
            return connectionReservations.isStarting(owner: "virtual." + composition.id)
                || virtualStarts[composition.id] != nil
                || virtualManagers[composition.id].map { UI.isActive($0.connection.status) } == true
        }
        return composition.members.contains { m in
            profiles.first { $0.id == m.profileID }.map { UI.isActive($0.status) } ?? false
        }
    }

    private func waitForConnected(id: String, timeout: Int) async -> Bool {
        for _ in 0..<(timeout * 10) {
            guard !Task.isCancelled else { return false }
            if profiles.first(where: { $0.id == id })?.status == .connected { return true }
            do { try await Task.sleep(for: .milliseconds(100)) } catch { return false }
        }
        return false
    }

    // MARK: Pause / Resume
    //
    // The engine pauses under a kept TLS session (resume needs no re-auth), so
    // NEVPNStatus stays .connected throughout — paused is app-side state.

    // ONE pause behaviour (the old "hold/block" mode is gone): the tunnel stays
    // signed in, its routes/DNS come out so traffic uses the physical interface,
    // and resume puts them back. The extension still speaks "pause:<mode>", so
    // the wire format is unchanged — the app just only ever asks for bypass.


    @discardableResult func pause(id: String) async -> Bool {
        if let why = controlDenied(.pause(profile: id)) { lastError = why; return false }
        guard let reply = await sendMessage("pause:bypass", to: id), reply == "ok" else {
            lastError = "Pause failed — the tunnel didn't acknowledge."
            return false
        }
        pausedProfiles.insert(id)
        Self.log.log("paused \(id, privacy: .public)")
        return true
    }

    @discardableResult func resume(id: String) async -> Bool {
        if let why = controlDenied(.resume(profile: id)) { lastError = why; return false }
        let acknowledged = (await sendMessage("resume", to: id)) == "ok"
        pausedProfiles.remove(id)
        guard acknowledged else {
            await recoverFailedResume(id: id, why: "the tunnel didn't acknowledge resuming")
            return false
        }
        Self.log.log("resumed \(id, privacy: .public)")
        // Acknowledged is NOT the same as recovered. Resuming re-applies the tunnel's
        // network settings, which makes NetworkExtension re-negotiate the session — that
        // brief pass through .reasserting is the "flash" — and if the re-apply or the
        // engine restart fails, NE tears the tunnel down a moment later. Watch for it.
        startResumeWatchdog(id: id)
        return true
    }

    /// Resume is only really done once the session is back up. Nothing else notices a
    /// teardown that arrives AFTER an "ok", which is how a failed resume used to end up
    /// looking like an ordinary Connect button with no explanation.
    private func startResumeWatchdog(id: String) {
        resumeWatchdogs[id]?.cancel()
        resumeWatchdogs[id] = Task { [weak self] in
            try? await Task.sleep(for: Self.resumeSettleWindow)
            guard !Task.isCancelled, let self else { return }
            let status = self.profiles.first { $0.id == id }?.status
            guard status == .disconnected || status == .invalid else { return }
            await self.recoverFailedResume(id: id, why: "resuming dropped the connection")
        }
    }

    /// AUTH_FAILED right after a successful session, on an OTP profile, is almost
    /// always a one-time code being REUSED: the previous connect consumed it, and
    /// LinOTP-style servers refuse a second use inside the same ~30-second window.
    /// Toggling a connection setting forces exactly that disconnect→reconnect, so
    /// without this the user reads it as "the setting broke my VPN" (it did, twice,
    /// today). Say what actually happened and what to do.
    func explainOTPReuseIfLikely(id: String) {   // was private — internal for the +File split
        guard incidents[id]?.category == .auth,
              requiresOTP(for: id),
              let lastUp = lastConnectedAt[id],
              Date().timeIntervalSince(lastUp) < 90 else { return }
        let name = profiles.first { $0.id == id }?.name ?? "The VPN"
        ToastCenter.shared.post(
            "\(name) rejected the sign-in \u{2014} the verification code was probably just used by the previous connection. Wait for your authenticator's next code, then connect again.",
            symbol: "clock.badge.exclamationmark", seconds: 12)
    }

    func cancelResumeWatchdog(id: String) {   // was private — internal for the +File split
        resumeWatchdogs[id]?.cancel()
        resumeWatchdogs[id] = nil
    }

    /// Both halves of the fix: SAY what happened, and where it's safe to, put it right.
    ///
    /// The reconnect is guarded by `canReconnectUnattended` for a specific reason — a
    /// profile needing a fresh one-time code can't be brought back without the user, and
    /// silently prompting for Touch ID or an OTP in the middle of what looked like
    /// "unpause" would be a worse surprise than saying so plainly.
    private func recoverFailedResume(id: String, why: String) async {
        let name = profiles.first { $0.id == id }?.name ?? "The VPN"
        Self.log.error("resume recovery for \(id, privacy: .public): \(why, privacy: .public)")

        // Persistent half, so the VPN's own pane still explains this later.
        TunnelIncidentStore.write(TunnelIncident(
            profile: id, category: .tunSetup, event: "RESUME_FAILED",
            info: "Resuming \(name) \(why). macOS re-applies the tunnel's settings when a "
                + "paused VPN resumes, and this time it didn't come back.",
            fatal: false))

        if canReconnectUnattended(id: id) {
            ToastCenter.shared.post(
                "\(name): \(why) — reconnecting\u{2026}",
                symbol: "arrow.triangle.2.circlepath", tint: .yellow, seconds: 6)
            await reconnect(id: id)
        } else {
            // Be explicit that this needs them, and why we didn't just do it.
            ToastCenter.shared.post(
                "\(name): \(why). It needs your sign-in again, so it wasn't reconnected for you.",
                symbol: "exclamationmark.triangle.fill", seconds: 12,
                actionTitle: "Connect") { [weak self] in
                    guard let self else { return }
                    Task { try? await self.connectUsingConfiguredSource(id: id, typedOTP: "") }
                }
        }
    }

    /// Disconnect and immediately reconnect (used to apply saved settings changes).
    /// Never called automatically — only from the user's explicit Reconnect action.
    func reconnect(id: String) async {
        let lease: Installation.Lease?
        do { lease = isTailscale(id) ? try tailscaleIdentityLease(id) : nil }
        catch { report(error, profile: id); return }
        defer { withExtendedLifetime(lease) {} }
        // Don't tear down a working tunnel we can't bring back unattended: a
        // profile needing a fresh OTP (a one-time code can't be reused) or a
        // password that was never saved would be left silently disconnected — and
        // possibly exposed. The config change is already persisted, so it applies
        // on the next manual connect; leave the live session running until then.
        guard canReconnectUnattended(id: id) else {
            let name = profiles.first { $0.id == id }?.name ?? "this VPN"
            lastError = "Saved. It’ll take effect next time you connect \(name) — this VPN needs a code or sign-in that can’t be reused automatically, so it wasn’t reconnected for you."
            return
        }
        disconnect(id: id)
        // Wait (bounded) for the tunnel to fully stop before starting again.
        for _ in 0..<100 {   // ≤10 s
            if profiles.first(where: { $0.id == id })?.status == .disconnected { break }
            try? await Task.sleep(for: .milliseconds(100))
        }
        // Prefer the in-memory credentials that actually brought this tunnel up
        // (a typed password that Remember didn't persist) over saved ones, so an
        // apply-triggered reconnect doesn't fail a no-save profile.
        if let c = transientCreds[id], !c.password.isEmpty, !requiresOTP(for: id) {
            do { try await connectWithTransientCredentials(id: id) }
            catch { lastError = error.localizedDescription }
            return
        }
        await connectWithSavedCredentials(id: id)
    }

    /// Whether `reconnect` can bring the profile back without user interaction —
    /// used to avoid dropping a live tunnel we couldn't restore.
    func canReconnectUnattended(id: String) -> Bool {   // was private — internal for the ExtensionDoctor
        switch savedSignIn(for: id) {
        case .engine: return connectReadiness(for: id) == .ready
        case .autologin: return true
        case .manager:
            let auth = effectiveAuthConfig(for: id)
            // Touch ID, and 1Password's own approval prompt, belong to an explicit
            // Connect click, never to a repair, resume, or launch-time reconnect.
            // Otherwise reopening SimpleVPN can make 1Password ask before the person
            // has decided to connect anything.
            if auth.protectWithBiometrics { return false }
            if credentialSource(for: id).kind == .onePassword { return false }
            return !auth.requiresOTP || credentialSource(for: id).kind.suppliesOTP
        case .saved: return true
        case .needsInput:
            // `reconnect` first reuses what was typed for the live session. A
            // one-time code can't be reused, and a manager source keeps its own.
            let auth = effectiveAuthConfig(for: id)
            guard !auth.protectWithBiometrics, !auth.requiresOTP, managerProvider(for: id) == nil,
                  let typed = transientCreds[id] else { return false }
            return !typed.password.isEmpty
        }
    }

    /// Stop every active tunnel and wait (bounded) for teardown, so the
    /// extension isn't cut off mid-stop. The quit path calls this — a tunnel
    /// lives in the system extension and would happily outlive the app, which
    /// is how "I quit and it was still connected" happened.
    func disconnectAllAndWait() async {
        let managed = Set(profiles.filter {
            $0.kind != .tailscale || tailscaleBrokerLeases.current($0.id) != nil
        }.map(\.id))
        for p in profiles where managed.contains(p.id) && p.status != .disconnected && p.status != .invalid {
            disconnect(id: p.id)
        }
        for _ in 0..<50 {   // ≤5 s
            let stillActive = profiles.contains { managed.contains($0.id) && $0.status != .disconnected && $0.status != .invalid }
            if !stillActive { break }
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    func disconnect(id: String) {
        if let why = controlDenied(.disconnect(profile: id)) { lastError = why; return }
        let lease: Installation.Lease?
        do { lease = isTailscale(id) ? try tailscaleIdentityLease(id) : nil }
        catch { report(error, profile: id); return }
        defer { withExtendedLifetime(lease) {} }
        if tailscaleStartingIDs.contains(id) { tailscaleCancelledStarts.insert(id) }
        connectionReservations.cancel(member: id)
        clearTailscaleSignIn(id: id)
        if disconnectVirtualMember(id) { return }
        // Cancelling a connect that was already grinding away is the same evidence the
        // watchdog collects — the user just got there first. Remember the network so the
        // next attempt from here is forewarned. Short cancels (changed my mind) don't
        // count: they say nothing about reachability.
        if profiles.first(where: { $0.id == id })?.status == .connecting,
           let started = connectAttemptStarted[id],
           Date().timeIntervalSince(started) >= Self.cancelCountsAsUnreachable {
            Task {
                await NetworkMemory.shared.refresh()
                NetworkMemory.shared.rememberFailure(profile: id)
            }
        }
        managers[id]?.connection.stopVPNTunnel()
        resyncStatuses()
    }
}
