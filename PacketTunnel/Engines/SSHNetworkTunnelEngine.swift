// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  SSHNetworkTunnelEngine.swift
//  The SSH Network Tunnel: a utun with routes, the gVisor netstack behind it, and
//  ONE SSH `direct-tcpip` channel per flow. The netstack half is the same Go
//  engine the Proxy Tunnel uses (Vendor/proxy-engine/src) — this file supplies
//  the other half, the libssh session that dials each flow.
//
//  ┌ NEPacketTunnelFlow ┐   raw IP    ┌ gVisor netstack ┐  per flow  ┌ libssh ┐
//  │  (this file pumps) │ ─────────── │  PXPacketIn /   │ ────────── │ direct │
//  └────────────────────┘   packets   │  packetOut      │  socketpair│ -tcpip │
//                                     └─────────────────┘   fd       └────────┘
//
//  WHY A SOCKETPAIR PER FLOW. The Go side asks for a flow and gets back a socket
//  descriptor (see flowdial.go for the full argument). That means Go holds a real
//  net.Conn — its existing pipe/copy/half-close/counters all work untouched — and
//  the backpressure between the guest and the SSH session is the kernel's socket
//  buffer rather than a queue we would have to invent, size and debug.
//
//  THREADING. libssh sessions are single-threaded, so `sshQueue` (serial) is the
//  ONLY thing that touches one, with exactly one documented exception:
//  `wakeActivityWait`. The same queue owns every flow outright — its channel, its
//  socketpair descriptor, its buffers — so a descriptor has one reader, one writer
//  and one closer, and its number cannot be recycled under anybody. There is no
//  thread per flow: a parked read each runs GCD's pool out at about ninety flows,
//  and every flow after that is accepted and then never sends.
//
//  NO POLLING, AND NOTHING THAT BLOCKS. The reader loop waits in ONE poll() on the
//  session's socket, every flow's descriptor and the wake pipe. Idle costs nothing.
//  Everything else on the queue is non-blocking, because whatever blocks there
//  blocks every flow: a channel is ASKED for and its answer collected by a later
//  turn of the loop (`settleDials`), so a dial to an address that never answers
//  delays nobody. Only a dial has to wake the loop. The 200 ms ceiling is a
//  liveness backstop, not a poll interval.
//
//  BACKPRESSURE is what the loop chooses to watch. A flow whose channel window is
//  full is not read (the guest's socket fills, and the netstack stops it); a flow
//  whose guest is not reading has its channel left unread (the SSH window closes).
//

//  ISOLATION. This target is `nonisolated` by default, which is what this file
//  needs: the dial callback arrives on a Go goroutine and must not hop to another
//  executor to answer. The retroactive `@unchecked Sendable` conformances for
//  SSHChannel/SSHSession live HERE and not in Shared/ on purpose — the app target
//  compiles the same bridge, and a second retroactive conformance there would
//  clash.
//
//  KILL-SWITCH SHAPE, DELIBERATE: when the session drops, the tunnel's network
//  settings are NOT torn down. The utun keeps its routes, so traffic destined for
//  the tunnel is REFUSED (every dial answers -3) instead of falling back to the
//  physical path. A VPN that leaks while reconnecting is worse than one that
//  stalls, so this is a stall on purpose. Flows fail fast and are never queued.
//

import Foundation
import NetworkExtension
import os

// The bridge types cross queues by reference. They are `@unchecked` because the
// invariant that makes them safe is a DISCIPLINE (every call on `sshQueue`), not
// something the type system can see — see the file header.
extension SSHChannel: @retroactive @unchecked Sendable {}
extension SSHSession: @retroactive @unchecked Sendable {}

protocol SSHNetworkTunnelEngineDelegate: AnyObject {
    /// A failure the session cannot recover from (bad settings, refused sign-in,
    /// a host key that doesn't match). NOT a transport drop — those reconnect.
    func sshNetworkTunnelEngine(_ engine: SSHNetworkTunnelEngine, didFailWithError error: Error)
    /// Engine diagnostics for os_log.
    func sshNetworkTunnelEngine(_ engine: SSHNetworkTunnelEngine, didLog line: String)
}

final class SSHNetworkTunnelEngine: @unchecked Sendable {

    private static let log = Logger(subsystem: "com.bragi0.SimpleVPN.PacketTunnel", category: "sshnet")

    // MARK: - Tunables

    /// A flow's whole budget for getting a channel open, INCLUDING its wait behind
    /// other work on the session queue. Deliberately under the Go engine's own
    /// 30 s dial timeout so the reset the guest sees is ours, attributed to the
    /// SSH server, rather than the netstack's anonymous one. A connection given less
    /// than this to connect gives its flows no longer.
    private static let dialBudgetSeconds = 15.0

    /// The reader loop's idle ceiling. Not a poll interval — the wake pipe returns
    /// the poll the instant anything needs the queue — just a backstop so a
    /// silently-dead socket is noticed.
    private static let pollCeilingMs: Int32 = 200

    /// Per-flow copy chunk. Small enough that one chunk's write can never hold the
    /// session queue for long (head-of-line fairness between flows), large enough
    /// not to pay the queue hop per kilobyte.
    private static let chunkSize = 16 * 1024

    /// Chunks one flow may move, each way, before the loop turns to the next.
    private static let chunksPerTurn = 8

    /// Socketpair buffer, each direction, each end. Generous because it IS the
    /// window between the guest's TCP and the SSH channel: too small and a fast
    /// download stalls on turns of the loop rather than on bandwidth.
    private static let socketBufferBytes: Int32 = 256 * 1024

    /// Reconnect backoff, then jittered ±20% and repeated indefinitely at the cap.
    /// Indefinite because the alternative — giving up — drops the tunnel, and a
    /// dropped tunnel is a leak (see the kill-switch note in the file header).
    private static let backoffSeconds: [Double] = [1, 2, 4, 8, 15, 30]

    /// Refusal codes handed back to the Go dialler. MUST match the constants in
    /// Vendor/proxy-engine/src/flowdial.go.
    enum FlowRefusal: Int32 {
        case generic = -1
        case noSession = -2
        case sessionDown = -3
        case serverRefused = -4
        case timedOut = -5
    }

    // MARK: - State

    private weak var provider: NEPacketTunnelProvider?
    private weak var delegate: (any SSHNetworkTunnelEngineDelegate)?

    /// Every libssh call, and every flow. Serial, and the only toucher of `session`.
    private let sshQueue = DispatchQueue(label: "com.bragi0.SimpleVPN.sshnet.session")

    private let lock = NSLock()
    private var start: SSHNetworkTunnelStartConfig?
    private var signingBroker: SSHAgentSigningBroker?
    private var session: SSHSession?          // touched ONLY on sshQueue
    /// The same session, for `wakeActivityWait` alone: the one call allowed off
    /// sshQueue still needs a reference that isn't being replaced as it is read.
    private var wakeTarget: SSHSession?       // guarded by `lock`
    private var sessionUp = false             // guarded by `lock`
    private var stopping = false              // guarded by `lock`
    private var pumpRunning = false           // guarded by `lock`
    private var reconnectCount = 0            // guarded by `lock`
    /// On sshQueue. Not wall-clock time, which can be set backwards.
    private var lastKeepalive = ContinuousClock.now
    /// Changed only on sshQueue; `lock` lets `status()` count them.
    private var flows: [ObjectIdentifier: Flow] = [:]
    private var opening: [PendingDial] = []   // on sshQueue
    private var refusedFlows: Int64 = 0       // guarded by `lock`
    private var openedFlows: Int64 = 0        // guarded by `lock`
    private var lastSessionError = ""         // guarded by `lock`

    /// Scoped callback contexts fence late calls without disturbing another engine.
    private static let callbacks = EngineCallbackRegistry<SSHNetworkTunnelEngine>()
    private var handle: UInt64 = 0
    private var callbackContext: UInt64 = 0
    private var starting = false

    private let physicalInterfaceIndex: UInt32
    private let memberPacket: (@Sendable (Data) -> Void)?
    private let memberFailed: (@Sendable (Error) -> Void)?
    private let packetPolicy: SVPPacketPolicy?

    init(provider: NEPacketTunnelProvider, delegate: any SSHNetworkTunnelEngineDelegate, packetPolicy: SVPPacketPolicy) {
        self.physicalInterfaceIndex = 0
        self.memberPacket = nil
        self.memberFailed = nil
        self.packetPolicy = packetPolicy
        self.provider = provider
        self.delegate = delegate
    }

    init(interfaceIndex: UInt32, received: @escaping @Sendable (Data) -> Void,
         failed: @escaping @Sendable (Error) -> Void) {
        self.physicalInterfaceIndex = interfaceIndex
        self.memberPacket = received
        self.memberFailed = failed
        self.packetPolicy = nil
    }

    // MARK: - One live flow

    /// One netstack flow: our end of the socketpair, and the SSH channel it is
    /// spliced to. Every member belongs to sshQueue.
    private final class Flow: @unchecked Sendable {
        let id: ObjectIdentifier
        let channel: SSHChannel
        /// OUR end of the socketpair. Go holds a dup of the other end.
        let fd: Int32
        let target: String
        /// Bytes the channel produced that the socketpair would not take yet. The
        /// channel is not read again until they drain, which is the server→guest
        /// direction's backpressure.
        var toGuest = Data()
        /// Bytes the guest sent that the channel's window would not take yet. The
        /// guest is not read again until they drain: the same, the other way.
        var toServer = Data()
        /// The guest will send no more (or the server will accept no more).
        var guestFinished = false
        /// The channel's EOF still has to go out, after `toServer`.
        var needsEOF = false

        init(channel: SSHChannel, fd: Int32, target: String) {
            self.channel = channel
            self.fd = fd
            self.target = target
            self.id = ObjectIdentifier(channel)
        }

        /// What this flow is waiting for on its descriptor. Nothing at all is a
        /// real answer, and must be given as fd -1: poll() reports a hang-up whether
        /// or not it was asked for, and nobody would be consuming it.
        var interest: pollfd {
            var events: Int32 = 0
            if !guestFinished, toServer.isEmpty { events |= POLLIN }
            if !toGuest.isEmpty { events |= POLLOUT }
            return pollfd(fd: events == 0 ? -1 : fd, events: Int16(events), revents: 0)
        }
    }

    /// A flow the server hasn't agreed to yet. The Go goroutine that asked waits on
    /// it; everything else happens on sshQueue.
    private final class PendingDial: @unchecked Sendable {
        let host: String
        let port: Int32
        let deadline: DispatchTime
        var channel: SSHChannel?   // on sshQueue
        var target: String { "\(host):\(port)" }

        private let lock = NSLock()
        private let ready = DispatchSemaphore(value: 0)
        private var answer: Int32?

        init(host: String, port: Int32, deadline: DispatchTime) {
            self.host = host
            self.port = port
            self.deadline = deadline
        }

        /// Hand back a descriptor or a refusal. FALSE when the dial already has its
        /// answer, which leaves a descriptor in `value` still the caller's to close.
        @discardableResult
        func finish(_ value: Int32) -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard answer == nil else { return false }
            answer = value
            ready.signal()
            return true
        }

        /// The answer. sshQueue enforces the deadline; the extra second here is only
        /// for a queue that has stopped turning altogether.
        func wait() -> Int32 {
            if ready.wait(timeout: deadline + .seconds(1)) == .timedOut {
                finish(FlowRefusal.timedOut.rawValue)
            }
            return lock.withLock { answer ?? FlowRefusal.timedOut.rawValue }
        }
    }

    // MARK: - Lifecycle

    /// Open the session and register the flow dialler, then hand the netstack up.
    ///
    /// Returns an error only for failures that are the USER'S to fix: bad settings,
    /// a refused sign-in, a host key that doesn't match. A transport problem
    /// reconnects instead, because the tunnel is already established by then and
    /// tearing it down would be the leak.
    func start(config: SSHNetworkTunnelStartConfig) -> Error? {
        if let problem = config.problem {
            return SSHNetworkTunnelEngineError.engine(kind: "badRequest", message: problem)
        }
        let canStart = lock.withLock {
            guard !starting, !stopping, handle == 0 else { return false }
            starting = true
            start = config
            return true
        }
        guard canStart else { return SSHNetworkTunnelEngineError.engine(kind: "alreadyRunning", message: "This SSH tunnel is already connected.") }
        defer { lock.withLock { starting = false } }

        if config.usesAgent {
            do {
                let broker = try SSHAgentSigningBroker()
                let accepted = lock.withLock { () -> Bool in
                    guard !stopping else { return false }; signingBroker=broker; return true
                }
                if !accepted { broker.stop(); return SSHNetworkTunnelEngineError.engine(kind: "other", message:"The connection was cancelled.") }
            } catch { return error }
        }

        Self.log.log("sshnet start: \(config.redactedDescription(), privacy: .public)")

        // The session FIRST: a sign-in or host-key failure must be reported as a
        // start failure, before any netstack exists to be torn down again.
        var openError: Error?
        sshQueue.sync {
            openError = openSession(config)
        }
        if let openError {
            Self.log.error("sshnet session failed: \(openError.localizedDescription, privacy: .public)")
            return openError
        }
        lock.lock(); sessionUp = true; lock.unlock()

        // Register the dialler BEFORE PXStart — PXStart refuses an ssh:// upstream
        // without one, which is the guard that turns "every flow refuses and
        // nobody knows why" into one settings error.
        let context = Self.callbacks.register(self)
        lock.withLock { callbackContext = context }

        let reply = config.engineJSONString().withCString {
            PXCreateInstance($0, context, Self.packetOut, Self.stateChanged, Self.logLine, Self.flowDial)
        }
        let response = Self.takeString(reply)
        if let error = Self.engineError(from: response,
                                       fallback: "The SSH tunnel's network stack could not start.") {
            Self.callbacks.remove(context)
            teardownSession(reason: "netstack failed to start")
            return error
        }

        let created = EngineCallbackRegistry<SSHNetworkTunnelEngine>.handle(from: response)
        let accepted = lock.withLock {
            guard !stopping, created != 0 else { return false }
            handle = created
            return true
        }
        guard accepted else {
            Self.callbacks.remove(context)
            if created != 0 { _ = Self.takeString(PXStopInstance(created)) }
            teardownSession(reason: "start cancelled")
            return SSHNetworkTunnelEngineError.engine(kind: "other", message: "The SSH tunnel start was cancelled.")
        }
        startReaderLoop()
        return nil
    }

    /// Tear everything down. Safe to call more than once, and safe after a failed
    /// start.
    func stop(completion: @escaping @Sendable () -> Void = {}) {
        let (current, context) = lock.withLock {
            stopping = true
            pumpRunning = false
            let pair = (handle, callbackContext)
            handle = 0; callbackContext = 0
            return pair
        }
        lock.withLock { signingBroker }?.stop()
        Self.callbacks.remove(context)
        // Before the netstack, whose own shutdown should not find goroutines still
        // waiting on dials that can no longer succeed.
        sshQueue.async { [self] in refuseDials(.noSession) }
        wakeSession()
        if current != 0 { _ = Self.takeString(PXStopInstance(current)) }
        teardownSession(reason: "stopping")
        sshQueue.async { [self] in
            lock.withLock { start = nil; signingBroker = nil }
            completion()
        }

        // Callbacks last: a packet already inside the Go writer would otherwise
        // land on a torn-down flow.
        Self.log.log("sshnet stopped")
    }

    /// Open and authenticate. MUST run on sshQueue.
    func agentRequest() -> SSHAgentSigningRequest? { lock.withLock { signingBroker }?.snapshot() }
    func waitForAgentRequest(_ receive: @escaping SSHAgentSigningBroker.RequestHandler) {
        guard let broker = lock.withLock({ signingBroker }) else { receive(nil); return }
        broker.nextRequest(receive)
    }
    func agentReply(_ response: SSHAgentSigningResponse) -> Bool { lock.withLock { signingBroker }?.reply(response) == true }

    private func openSession(_ config: SSHNetworkTunnelStartConfig) -> Error? {
        let s = SSHSession()
        s.physicalInterfaceIndex = physicalInterfaceIndex
        guard let (host, port) = Self.hostAndPort(from: config.upstream) else {
            return SSHNetworkTunnelEngineError.engine(
                kind: "badRequest", message: "This tunnel's server address can't be used.")
        }
        // The bridge's BOOL+NSError** methods import as `throws`, so libssh's own
        // reason arrives as the thrown error's description — which is the only
        // useful thing in a failed handshake.
        do {
            try s.connect(toHost: host, port: port,
                          timeout: Int32(config.connectTimeoutSeconds),
                          kexAlgorithms: config.keyExchange.isEmpty ? nil : config.keyExchange,
                          compression: false)
        } catch {
            return SSHNetworkTunnelEngineError.engine(kind: "network",
                                                      message: error.localizedDescription)
        }

        // ── HOST KEY BEFORE AUTH, AND PIN ONLY ──
        // Before, because a host key checked after authentication is a host key
        // checked after the credential has already been handed to whoever
        // answered. Pin only, because this process cannot prompt (no UI, no user
        // session) and cannot read or write known_hosts (root, sandboxed, and the
        // bridge points libssh's known-hosts options at /dev/null). The app
        // resolved trust and passed the ONE fingerprint we accept.
        let status = s.checkHostKey(withKnownHosts: nil, pin: config.expectedHostKeySHA256)
        guard status == .match else {
            let presented = s.hostKeyFingerprintSHA256 ?? "(none presented)"
            s.disconnect()
            let why: String
            switch status {
            case .mismatch:
                why = "The SSH server's host key doesn't match the one SimpleVPN expected"
                    + " — refusing to sign in. It offered \(s.hostKeyType ?? "a key") SHA256:\(presented)."
            case .notFound, .unavailable:
                // Treated as refusals too: "couldn't check" is never permission to
                // proceed, and this process has no second way to ask.
                why = "SimpleVPN couldn't verify the SSH server's identity, so it didn't hand over your sign-in."
            case .match:
                why = ""   // unreachable
            @unknown default:
                why = "SimpleVPN couldn't verify the SSH server's identity."
            }
            return SSHNetworkTunnelEngineError.engine(kind: "hostKey", message: why)
        }
        Self.log.log("sshnet host key verified: pin matched \(config.expectedHostKeySHA256, privacy: .public)")

        // Sign in. Password, key or certificate only — agent and Kerberos cannot
        // work from here (SSH_AUTH_SOCK and the ticket cache belong to the user's
        // session), which is why the editor offers neither and says why.
        do {
            if config.usesAgent {
                guard let broker=lock.withLock({ signingBroker }) else { throw NSError(domain:"SimpleVPN.SSHAgent",code:1) }
                try s.useAgentSocketDescriptor(broker.descriptor())
                try s.authAgent(forUser: config.username)
            } else if !config.privateKeyPEM.isEmpty {
                try s.authKey(forUser: config.username,
                              privateKeyPEM: config.privateKeyPEM,
                              certificatePEM: config.certificatePEM.isEmpty ? nil : config.certificatePEM,
                              passphrase: config.password.isEmpty ? nil : config.password)
            } else {
                try s.authPassword(forUser: config.username, password: config.password)
            }
        } catch {
            s.disconnect()
            return SSHNetworkTunnelEngineError.engine(kind: "auth",
                                                      message: error.localizedDescription)
        }

        // Non-blocking from here: a channel read must never block the shared queue.
        s.enterDataMode()
        session = s
        lock.withLock { wakeTarget = s }
        lastKeepalive = .now
        Self.log.log("sshnet session up to \(host, privacy: .public):\(port)")
        return nil
    }

    /// Close the session and every flow riding it. Safe on any queue.
    private func teardownSession(reason: String) {
        lock.withLock { sessionUp = false }
        // `self` strongly: these descriptors have no other owner, so this must run
        // even if the engine is being let go.
        sshQueue.async { [self] in
            refuseDials(.sessionDown)
            // Every flow's socketpair closes FIRST, so Go's copy loops see EOF and
            // the guest's connections RESET rather than hanging. A hung flow is
            // worse than a reset one: the app never learns anything.
            let live = lock.withLock { let all = Array(flows.values); flows.removeAll(); return all }
            for flow in live { close(flow.fd) }
            for flow in live { flow.channel.close() }
            lock.withLock { wakeTarget = nil }
            session?.disconnect()
            session = nil
            Self.log.log("sshnet session torn down (\(reason, privacy: .public)), \(live.count) flow(s) reset")
        }
        wakeSession()
    }

    /// Make the reader loop's wait return, so work just queued on sshQueue runs now.
    /// Call it AFTER queueing: woken first, the loop can requeue itself ahead of that
    /// work and go back to waiting with the wake already spent.
    private func wakeSession() {
        lock.withLock { wakeTarget }?.wakeActivityWait()
    }

    // MARK: - The reader loop (event driven, never polled)

    private func startReaderLoop() {
        lock.lock()
        if pumpRunning || stopping { lock.unlock(); return }
        pumpRunning = true
        lock.unlock()
        sshQueue.async { [weak self] in self?.readerStep() }
    }

    /// One iteration: drain what libssh has, wait for more, reschedule.
    ///
    /// Written as a self-rescheduling step rather than a `while` loop so `stop()`
    /// and every queued flow write interleave between iterations instead of
    /// waiting for a loop to notice.
    private func readerStep() {
        lock.lock()
        let go = pumpRunning && !stopping
        let up = sessionUp
        lock.unlock()
        guard go else { return }

        guard up, let s = session else {
            // Reconnecting: nothing to read. Come back when the session returns —
            // the reconnect path restarts this loop, so just stop here.
            return
        }

        settleDials()
        let unfinished = serviceFlows()
        guard sendKeepaliveIfDue(s) else { return }

        let watched = lock.withLock { Array(flows.values) }
        var interests = watched.map(\.interest)
        let rc = s.waitForActivity(withTimeoutMs: unfinished ? 0 : Self.pollCeilingMs,
                                   watching: &interests, count: UInt(interests.count))
        if rc < 0 {
            handleSessionLoss(reason: "the connection to the SSH server was lost")
            return
        }
        // A writable descriptor needs nothing here: the next turn flushes to it.
        for (flow, interest) in zip(watched, interests)
        where interest.fd >= 0 && interest.events & Int16(POLLIN) != 0
            && interest.revents & ~Int16(POLLOUT) != 0 {
            readGuest(flow)
        }
        sshQueue.async { [weak self] in self?.readerStep() }
    }

    /// Move what every open flow can move without waiting. MUST run on sshQueue.
    /// Returns true when a flow used up its turn with more still to come, so the loop
    /// must come straight back: those bytes are inside libssh, not on the socket.
    private func serviceFlows() -> Bool {
        let live = lock.withLock { Array(flows.values) }
        guard !live.isEmpty else { return false }

        var unfinished = false
        var buf = [UInt8](repeating: 0, count: Self.chunkSize)
        for flow in live {
            sendToServer(flow)
            // A flow with bytes the socketpair wouldn't take is NOT read further:
            // that is the server→guest backpressure, and reading more would only
            // grow an unbounded buffer inside this process.
            if !flush(flow) || !flow.toGuest.isEmpty { continue }
            var chunks = 0
            while true {
                if chunks == Self.chunksPerTurn { unfinished = true; break }
                let n = buf.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return flow.channel.read(base, maxLength: Self.chunkSize)
                }
                if n < 0 {
                    finish(flow, reason: "channel read failed")
                    break
                }
                chunks += 1
                flow.toGuest.append(contentsOf: buf[0..<n])
                if !flush(flow) || !flow.toGuest.isEmpty { break }   // gone, or full
                if n == Self.chunkSize { continue }
                // Drained. EOF is only reported once everything before it is read,
                // so this is the server closing its half.
                if flow.channel.isEOF() { finish(flow, reason: "server closed the connection") }
                break
            }
        }
        return unfinished
    }

    /// The guest→server direction for one flow that has something to say. MUST run on
    /// sshQueue.
    private func readGuest(_ flow: Flow) {
        var buf = [UInt8](repeating: 0, count: Self.chunkSize)
        for _ in 0..<Self.chunksPerTurn where !flow.guestFinished && flow.toServer.isEmpty {
            let n = recv(flow.fd, &buf, buf.count, 0)
            if n < 0, errno == EINTR { continue }
            if n < 0, errno == EAGAIN || errno == EWOULDBLOCK { return }
            if n <= 0 {
                // HALF-CLOSE, NOT CLOSE. `sendEOF` says "this direction is done" and
                // leaves the other one readable, so the loop can still deliver a
                // response — including one the server only STARTS writing once it sees
                // the request end (every request/response protocol that ends its
                // request with a FIN). The flow is retired when the SERVER's EOF
                // arrives, or as soon as a write shows Go has closed its end.
                flow.guestFinished = true
                flow.needsEOF = true
            } else {
                flow.toServer.append(contentsOf: buf[0..<n])
            }
            sendToServer(flow)
        }
    }

    /// Hand the channel what the guest sent, and then the guest's EOF.
    private func sendToServer(_ flow: Flow) {
        while !flow.toServer.isEmpty {
            let chunk = min(flow.toServer.count, Self.chunkSize)
            let n = flow.toServer.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return flow.channel.write(base, length: chunk)
            }
            if n == 0 { return }         // window full; the server will reopen it
            if n < 0 {
                // The server takes no more, but what it already sent still belongs
                // to the guest: stop this direction and let the other run out.
                flow.toServer.removeAll()
                flow.guestFinished = true
                return
            }
            flow.toServer.removeFirst(n)
        }
        if flow.needsEOF, flow.channel.sendEOF() { flow.needsEOF = false }
    }

    /// Push a flow's pending bytes into its socketpair without blocking. Returns
    /// false when the flow is finished (peer gone).
    private func flush(_ flow: Flow) -> Bool {
        while !flow.toGuest.isEmpty {
            let sent = flow.toGuest.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.send(flow.fd, base, raw.count, 0)
            }
            if sent > 0 {
                flow.toGuest.removeFirst(sent)
                continue
            }
            if sent < 0, errno == EAGAIN || errno == EWOULDBLOCK {
                return true   // buffer full; keep the remainder and poll for room
            }
            // EPIPE/ECONNRESET: Go closed its end (the guest went away).
            finish(flow, reason: "the app closed the connection")
            return false
        }
        return true
    }

    /// Retire a flow. MUST run on sshQueue (it closes the channel).
    private func finish(_ flow: Flow, reason: String) {
        lock.lock()
        let known = flows.removeValue(forKey: flow.id) != nil
        lock.unlock()
        guard known else { return }
        close(flow.fd)
        flow.channel.close()
        Self.log.debug("sshnet flow \(flow.target, privacy: .public) ended: \(reason, privacy: .public)")
    }

    /// False when the server has stopped answering and the session has been given up.
    /// The bridge decides that (see `sendKeepalive`): any packet from the server
    /// counts as life, so a busy session is never judged on one slow reply.
    private func sendKeepaliveIfDue(_ s: SSHSession) -> Bool {
        let interval = lock.withLock { start?.keepaliveSeconds ?? 0 }
        guard interval > 0, lastKeepalive.duration(to: .now) >= .seconds(interval) else { return true }
        lastKeepalive = .now
        if s.sendKeepalive() { return true }
        handleSessionLoss(reason: "the SSH server stopped answering keepalives")
        return false
    }

    // MARK: - Reconnect

    /// The session dropped. Reset every flow, keep the tunnel's routes, and
    /// reconnect with backoff — indefinitely.
    private func handleSessionLoss(reason: String) {
        lock.lock()
        if stopping || !sessionUp { lock.unlock(); return }
        reconnectCount += 1
        let attempt = reconnectCount
        lastSessionError = reason
        lock.unlock()

        Self.log.error("sshnet session lost: \(reason, privacy: .public) (reconnect #\(attempt))")
        // NOT setTunnelNetworkSettings(nil): the utun keeps its routes so traffic
        // is refused rather than escaping to the physical path while we reconnect.
        // See the kill-switch note in the file header — this is deliberate.
        teardownSession(reason: reason)
        if let memberFailed {
            memberFailed(SSHNetworkTunnelEngineError.engine(kind: "network", message: "The SSH member lost its authenticated session."))
            return
        }
        scheduleReconnect(attempt: attempt)
    }

    private func scheduleReconnect(attempt: Int) {
        let base = Self.backoffSeconds[min(attempt - 1, Self.backoffSeconds.count - 1)]
        // ±20% jitter so a fleet of Macs coming back from sleep does not arrive at
        // one server in lockstep.
        let delay = base * Double.random(in: 0.8...1.2)
        Self.log.log("sshnet reconnecting in \(String(format: "%.1f", delay), privacy: .public)s")
        sshQueue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let stop = self.stopping
            let config = self.start
            self.lock.unlock()
            guard !stop, let config else { return }

            if let error = self.openSession(config) {
                // A refused sign-in or a mismatched host key will not fix itself,
                // and retrying it forever would hammer the server with a
                // credential it has already rejected. Everything else is transport.
                if let e = error as? SSHNetworkTunnelEngineError, e.isPermanent {
                    Self.log.error("sshnet giving up: \(error.localizedDescription, privacy: .public)")
                    self.lock.lock(); self.lastSessionError = error.localizedDescription; self.lock.unlock()
                    self.delegate?.sshNetworkTunnelEngine(self, didFailWithError: error)
                    return
                }
                self.lock.lock(); self.reconnectCount += 1; let next = self.reconnectCount
                self.lastSessionError = error.localizedDescription; self.lock.unlock()
                self.scheduleReconnect(attempt: next)
                return
            }
            self.lock.lock(); self.sessionUp = true; self.lastSessionError = ""; self.lock.unlock()
            Self.log.log("sshnet session restored")
            self.startReaderLoopAfterReconnect()
        }
    }

    private func startReaderLoopAfterReconnect() {
        lock.lock(); pumpRunning = false; lock.unlock()
        startReaderLoop()
    }

    // MARK: - Flow dialling (called from Go goroutines)

    /// Open one flow. Returns our socketpair peer's fd for Go to adopt, or a
    /// NEGATIVE `FlowRefusal`.
    ///
    /// FAIL FAST, NEVER QUEUE: while the session is down this answers -3
    /// immediately, so the guest's connection is reset and the app can retry or
    /// report. A queue here would turn a 30 s outage into 30 s of apparently-hung
    /// applications, and would then dump a thundering herd at the server.
    fileprivate func dialFlow(host: String, port: Int32) -> Int32 {
        let (config, up) = lock.withLock { (stopping ? nil : start, sessionUp) }
        guard let config else { return FlowRefusal.noSession.rawValue }
        if !up {
            lock.withLock { refusedFlows += 1 }
            return FlowRefusal.sessionDown.rawValue
        }
        let budget = min(Self.dialBudgetSeconds, Double(max(1, config.connectTimeoutSeconds)))
        let dial = PendingDial(host: host, port: port, deadline: .now() + budget)
        sshQueue.async { [weak self] in
            if let self { begin(dial) } else { dial.finish(FlowRefusal.noSession.rawValue) }
        }
        wakeSession()

        // Go adopts the descriptor by DUPPING it and closing this number — so we must
        // not touch it again from here (see flowdial.go's adoption note).
        let answer = dial.wait()
        if answer < 0 { lock.withLock { refusedFlows += 1 } }
        return answer
    }

    /// Ask the server for a dial's channel. MUST run on sshQueue.
    private func begin(_ dial: PendingDial) {
        guard lock.withLock({ sessionUp && !stopping }), let session else {
            dial.finish(FlowRefusal.sessionDown.rawValue)
            return
        }
        // Already out of time, having waited behind other work: the server need
        // never hear of it.
        guard DispatchTime.now() < dial.deadline else {
            dial.finish(FlowRefusal.timedOut.rawValue)
            return
        }
        guard let channel = try? session.beginDirectTCPIP(toHost: dial.host, port: dial.port) else {
            refuse(dial)
            return
        }
        dial.channel = channel
        opening.append(dial)
    }

    /// Collect the server's answers, and give up on dials it has not answered in
    /// time. MUST run on sshQueue.
    private func settleDials() {
        guard !opening.isEmpty else { return }
        let now = DispatchTime.now()
        opening.removeAll { dial in
            guard let channel = dial.channel else { return true }
            switch channel.openState {
            case .open:
                connect(dial, channel)
            case .opening:
                guard now >= dial.deadline else { return false }
                // LATE COMPLETION: the server may still say yes. The bridge keeps an
                // unanswered channel and closes it if that happens; otherwise every
                // timeout could leave a connection open AT THE SERVER.
                channel.close()
                dial.finish(FlowRefusal.timedOut.rawValue)
                Self.log.error("sshnet dial to \(dial.target, privacy: .public) timed out")
            default:
                channel.close()
                refuse(dial)
            }
            return true
        }
    }

    private func refuse(_ dial: PendingDial) {
        lock.withLock { lastSessionError = "the SSH server refused a forward to \(dial.target)" }
        dial.finish(FlowRefusal.serverRefused.rawValue)
    }

    /// Answer every outstanding dial at once: the session is going away, and will
    /// free the channels itself. MUST run on sshQueue.
    private func refuseDials(_ refusal: FlowRefusal) {
        for dial in opening {
            dial.channel?.close()
            dial.finish(refusal.rawValue)
        }
        opening.removeAll()
    }

    /// The server agreed: make the flow and give Go its end.
    private func connect(_ dial: PendingDial, _ channel: SSHChannel) {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
            Self.log.error("sshnet socketpair failed: \(String(cString: strerror(errno)), privacy: .public)")
            channel.close()
            dial.finish(FlowRefusal.generic.rawValue)
            return
        }
        Self.configure(socket: pair[0])
        Self.configure(socket: pair[1])
        // OUR end only; Go sets its own. On the descriptor and not per call, because
        // Darwin ignores MSG_DONTWAIT when SENDING: with it, one guest that stopped
        // reading its download blocked the send, and with it every flow there is.
        _ = fcntl(pair[0], F_SETFL, O_NONBLOCK)
        let flow = Flow(channel: channel, fd: pair[0], target: dial.target)
        lock.withLock { flows[flow.id] = flow; openedFlows += 1 }
        if !dial.finish(pair[1]) {
            close(pair[1])
            finish(flow, reason: "the dial had already given up")
        }
    }

    /// Socket options for both ends of a flow's socketpair.
    private static func configure(socket fd: Int32) {
        var size = Self.socketBufferBytes
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        // SO_NOSIGPIPE: a write to a peer that has gone away must return EPIPE, not
        // raise SIGPIPE and kill the whole extension.
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    }

    // MARK: - Status

    /// The netstack's own counters, plus this file's session facts.
    func status() -> SSHNetworkTunnelStatus {
        var s = SSHNetworkTunnelStatus()
        if let json = Self.takeString(PXStatusInstance(lock.withLock { handle })),
           let px = ProxyTunnelStatus.decode(json: json) {
            s.netstack = px
        }
        lock.lock()
        s.sessionUp = sessionUp
        s.reconnects = reconnectCount
        s.activeChannels = flows.count
        s.openedFlows = openedFlows
        s.refusedFlows = refusedFlows
        s.lastSessionError = lastSessionError
        lock.unlock()
        return s
    }

    /// Telemetry sample for the app's 1 Hz poll. `serverEndpoint` is the SSH
    /// server — which for this kind is literally where the traffic goes.
    func stats(profile: String, connectedSince: Double, reconnects: Int,
               config: SSHNetworkTunnelConfig) -> TunnelStats {
        let s = status()
        var out = TunnelStats(
            profile: profile,
            timestamp: Date().timeIntervalSince1970,
            connectedSince: connectedSince,
            reconnects: max(reconnects, s.reconnects),
            bytesIn: s.netstack.bytesDown,
            bytesOut: s.netstack.bytesUp,
            serverEndpoint: config.server,
            tunnelIPv4: SSHNetworkTunnelNetworkSettings.tunnelIPv4,
            dnsServers: SSHNetworkTunnelNetworkSettings.resolvers(for: config),
            proxies: [])
        out.serverProto = "ssh"
        out.serverPort = String(config.effectivePort)
        out.mtu = config.mtu
        return out
    }

    // MARK: - Packet pump (flow ↔ netstack)

    /// flow → engine. One outstanding read at a time; the handler re-arms itself.
    /// Started by the provider once the tunnel network settings are applied.
    func startPacketPump() {
        readMore()
    }

    private func readMore() {
        guard let flow = provider?.packetFlow else { return }
        flow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.packetPolicy?.routeOutbound(packets) { packet in _ = self.send(packet) }
            self.lock.lock(); let running = !self.stopping; self.lock.unlock()
            if running { self.readMore() }
        }
    }

    /// engine → flow. Called from a Go goroutine; NEPacketTunnelFlow's write is
    /// thread-safe, so no hop is needed (and a hop would add latency per packet).
    func send(_ packet: Data) -> Bool {
        let current = lock.withLock { stopping ? 0 : handle }
        guard current != 0, !packet.isEmpty, packet.count <= 65_535 else { return false }
        return packet.withUnsafeBytes { PXPacketInInstance(current, $0.baseAddress, Int32(packet.count)) > 0 }
    }

    fileprivate func deliver(_ packet: Data) {
        guard !lock.withLock({ stopping }) else { return }
        if let memberPacket { memberPacket(packet); return }
        guard let flow = provider?.packetFlow, let packet = packetPolicy?.routeInbound(packet),
              let first = packet.first else { return }
        let proto: Int32 = (first >> 4) == 6 ? AF_INET6 : AF_INET
        flow.writePackets([packet], withProtocols: [NSNumber(value: proto)])
    }

    fileprivate func handleLog(_ line: String) {
        delegate?.sshNetworkTunnelEngine(self, didLog: line)
    }

    // MARK: - C boundary helpers

    /// Split "ssh://user@host:port" into host and port. The engine's Go parser
    /// accepts the same shape; this is the Swift half of that one format.
    static func hostAndPort(from upstream: String) -> (String, Int32)? {
        guard let comps = URLComponents(string: upstream), let host = comps.host, !host.isEmpty else {
            return nil
        }
        return (host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")), Int32(comps.port ?? 22))
    }

    private static func takeString(_ p: UnsafeMutablePointer<CChar>?) -> String? {
        guard let p else { return nil }
        defer { PXFree(p) }
        return String(cString: p)
    }

    private static func engineError(from json: String?, fallback: String) -> Error? {
        guard let json, let data = json.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return SSHNetworkTunnelEngineError.engine(kind: "other", message: fallback)
        }
        if let e = obj["error"] as? [String: Any] {
            return SSHNetworkTunnelEngineError.engine(kind: (e["kind"] as? String) ?? "other",
                                                     message: (e["message"] as? String) ?? fallback)
        }
        if obj["ok"] as? Bool == true { return nil }
        return SSHNetworkTunnelEngineError.engine(kind: "other", message: fallback)
    }

    // MARK: - C callbacks
    //
    // `@convention(c)` by inference: none captures anything, which is what lets
    // them be handed to the Go side as function pointers.

    private static let flowDial: PXInstanceFlowDialCallback = { context, host, port in
        guard let host, let engine = callbacks.lookup(context) else { return FlowRefusal.noSession.rawValue }
        return engine.dialFlow(host: String(cString: host), port: port)
    }

    private static let packetOut: PXInstancePacketCallback = { context, bytes, length in
        guard let bytes, length > 0 else { return }
        let data = Data(bytes: bytes, count: Int(length))
        callbacks.lookup(context)?.deliver(data)
    }

    private static let stateChanged: PXInstanceStringCallback = { context, text in
        guard let text, callbacks.lookup(context) != nil else { return }
        log.log("sshnet netstack state: \(String(cString: text), privacy: .public)")
    }

    private static let logLine: PXInstanceStringCallback = { context, text in
        guard let text else { return }
        callbacks.lookup(context)?.handleLog(String(cString: text))
    }
}

// MARK: - Errors

/// Failures the SSH network tunnel can produce. Messages are plain prose so
/// UserFacingError's generic classifier makes a usable sheet without a bespoke
/// branch.
enum SSHNetworkTunnelEngineError: LocalizedError {
    case engine(kind: String, message: String)

    var errorDescription: String? {
        switch self {
        case .engine(let kind, let message):
            switch kind {
            case "badRequest":
                return "This SSH tunnel's settings are not usable. \(message)"
            case "alreadyRunning":
                return "This SSH tunnel is already connected."
            default:
                return message.isEmpty ? "The SSH tunnel reported a problem." : message
            }
        }
    }

    /// Whether retrying could ever help. A refused sign-in or a host key that
    /// doesn't match will not fix itself, and retrying forever would hammer the
    /// server with a credential it has already rejected — or keep offering trust
    /// to something that may be an interception.
    var isPermanent: Bool {
        switch self {
        case .engine(let kind, _): kind == "auth" || kind == "hostKey" || kind == "badRequest"
        }
    }

    /// How this failure is filed for the incident card.
    var incidentEvent: String {
        switch self {
        case .engine(let kind, _): "SSHNET_\(kind.uppercased())"
        }
    }

    var incidentCategory: IncidentCategory {
        switch self {
        case .engine(let kind, _):
            switch kind {
            case "badRequest": .tunSetup
            case "auth": .auth
            // A host key IS this protocol's server identity, so it files the same
            // way a bad TLS certificate does — the app's failure diagnostics
            // already treat that category as "verify the server, not the network".
            case "hostKey": .tlsIdentity
            default: .network
            }
        }
    }
}

/// Adapts the same authenticated libssh session and TCP/IP stack used by an
/// independent SSH Network Tunnel. Only the capture owner reads the host utun.
final class VirtualSSHNetworkPort: VirtualChildPacketPort, @unchecked Sendable {
    private let engine: SSHNetworkTunnelEngine
    private let config: SSHNetworkTunnelConfig
    private let payload: SSHNetworkTunnelStartConfig
    private let index: UInt32
    private let work = DispatchQueue(label: "com.bragi0.SimpleVPN.sshnet-member")

    init(config: SSHNetworkTunnelConfig, options: [String: Data], interfaceIndex: UInt32,
         received: @escaping @Sendable (Data) -> Void, failed: @escaping @Sendable (Error) -> Void) throws {
        self.config = config
        self.index = interfaceIndex
        let auth = try config.sharedCredentials(options: options)
        self.payload = SSHNetworkTunnelStartConfig(config: config, password: auth.password,
            privateKeyPEM: auth.key, certificatePEM: auth.certificate, expectedHostKeySHA256: config.normalizedPin)
        self.engine = SSHNetworkTunnelEngine(interfaceIndex: interfaceIndex, received: received, failed: failed)
    }

    func start(completion: @escaping @Sendable (Result<VirtualPortNegotiation, Error>) -> Void) {
        work.async {
            guard self.index != 0, self.config.virtualMemberProblem == nil else {
                completion(.failure(SSHNetworkTunnelEngineError.engine(kind: "badRequest", message: "The shared SSH VPN requires a bound carrier and a trusted server."))); return
            }
            if let error = self.engine.start(config: self.payload) { completion(.failure(error)); return }
            completion(.success(.init(addresses: [SSHNetworkTunnelNetworkSettings.tunnelIPv4 + "/32",
                                                   SSHNetworkTunnelNetworkSettings.tunnelIPv6 + "/128"],
                allowed: self.config.sharedDestinations, endpoints: [self.config.carrierEndpoint],
                dns: SSHNetworkTunnelNetworkSettings.resolvers(for: self.config),
                searchDomains: self.config.searchDomains, mtu: self.config.mtu)))
        }
    }

    func send(_ packet: Data) -> Bool { engine.send(packet) }

    func agentMessage(_ request: String, reply: @escaping @Sendable (Data?) -> Void) {
        if request == "sshnetstatus" { reply(try? JSONEncoder().encode(engine.status())); return }
        guard config.authMethod == .agent else { reply(nil); return }
        switch request {
        case "sshnetagent:wait":
            engine.waitForAgentRequest { reply(try? JSONEncoder().encode($0)) }
        case "sshnetagent:request":
            reply(try? JSONEncoder().encode(engine.agentRequest()))
        default:
            let prefix = "sshnetagent:reply:"
            guard request.hasPrefix(prefix), request.utf8.count <= 400_000,
                  let response = try? JSONDecoder().decode(SSHAgentSigningResponse.self, from: Data(request.dropFirst(prefix.count).utf8)) else { reply(nil); return }
            reply(Data((engine.agentReply(response) ? "ok" : "error:Signing request expired.").utf8))
        }
    }

    func stop(completion: @escaping @Sendable () -> Void) { engine.stop(completion: completion) }
}
