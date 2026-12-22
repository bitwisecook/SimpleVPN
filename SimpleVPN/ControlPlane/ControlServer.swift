// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  ControlServer.swift
//  Hosts the control surface for OUT-OF-PROCESS interfaces (the `simplevpn` CLI
//  today; anything local later) on a UNIX-domain socket. Protocol: JSON lines —
//  one ControlRequestEnvelope per line in, one ControlReplyEnvelope per line out,
//  plus bare ControlEvent objects pushed after a {"watch":true} subscription.
//
//  SECURITY: the socket lives in the user's Application Support with mode 0600.
//  getpeereid verifies the effective user on every accepted socket. Credential material never
//  crosses this socket: the wire vocabulary simply has no command that carries a
//  secret (typed-credential connect is in-process only — executeTypedConnect).
//
//  ISOLATION (the PFRouteMonitor lesson): accept/read/write run on a private
//  dispatch queue, so every member here is explicitly `nonisolated`, the
//  lock-guarded mutable state is `nonisolated(unsafe)`, and handlers are
//  @Sendable. Each parsed request hops to the MainActor dispatcher and the reply
//  hops back to the queue for writing — the dispatcher is the only main-actor
//  touchpoint.
//

import Foundation
import Darwin

final class ControlServer: @unchecked Sendable {
    // @unchecked Sendable: all mutable state is guarded by `lock`; sources hold weak self.
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.bragi0.SimpleVPN.control-server")
    nonisolated(unsafe) private var acceptSource: DispatchSourceRead?
    nonisolated(unsafe) private var listenFD: Int32 = -1
    nonisolated(unsafe) private var socketLockFD: Int32 = -1
    nonisolated(unsafe) private var connections: [Int32: Connection] = [:]
    /// Main-actor entry — resolved per request via a MainActor hop.
    nonisolated(unsafe) private weak var dispatcher: ControlPlaneDispatcher?

    /// One accepted client: its read source, partial-line buffer, and (when it
    /// subscribed) the watch task streaming events back. `buffer` and `watchTask`
    /// are guarded by the OUTER `lock`; everything else is touched only on `queue`.
    /// `nonisolated(unsafe)` opts them out of the target's MainActor default
    /// (member-level, because a class-level `nonisolated` wouldn't propagate — the
    /// PFRouteMonitor lesson).
    private nonisolated final class Connection: @unchecked Sendable {
        let fd: Int32
        nonisolated(unsafe) var buffer = Data()
        nonisolated(unsafe) var watchTask: Task<Void, Never>?

        nonisolated(unsafe) var source: DispatchSourceRead?
        /// Exists only while the client is slower than we are.
        nonisolated(unsafe) var writeSource: DispatchSourceWrite?
        /// Whole frames in order; `sent` bytes of the front are already gone.
        nonisolated(unsafe) var outbound = Data()
        nonisolated(unsafe) var sent = 0
        nonisolated(unsafe) var lastProgress = DispatchTime.now()
        /// The descriptor outlives BOTH sources: closing it under one of them could
        /// hand its number to somebody else's file.
        nonisolated(unsafe) var openSources = 0

        init(fd: Int32) { self.fd = fd }

        var pending: Int { outbound.count - sent }

        func sourceCancelled() {
            openSources -= 1
            if openSources == 0 { close(fd) }
        }

        func tearDown() {
            source?.cancel()
            source = nil
            writeSource?.cancel()
            writeSource = nil
            outbound = Data()
            sent = 0
        }
    }

    /// How long a client may accept nothing at all before it is dropped, and how much
    /// may wait for it meanwhile. Both bound what one stuck `watch` can cost.
    private let stallTimeout: DispatchTimeInterval
    private let maximumPendingBytes: Int
    nonisolated(unsafe) private var socketPath = ""

    nonisolated init(stallTimeout: DispatchTimeInterval = .seconds(30), maximumPendingBytes: Int = 8 << 20) {
        self.stallTimeout = stallTimeout
        self.maximumPendingBytes = maximumPendingBytes
    }
    deinit { stop() }

    // MARK: Lifecycle

    /// Bind + listen + accept. Idempotent; safe to call at app launch.
    @MainActor
    func start(dispatcher: ControlPlaneDispatcher, path: String = ControlSocket.path()) {
        lock.lock()
        defer { lock.unlock() }
        guard listenFD < 0 else { return }
        do {
            try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                                    withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch { return }
        // A test host or second installation must not unlink a live listener.
        let owner = open(path + ".lock", O_RDWR | O_CREAT | O_EXLOCK | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard owner >= 0 else { return }
        defer { if socketLockFD != owner { close(owner) } }
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let ok = withUnsafeMutableBytes(of: &addr.sun_path) { raw -> Bool in
            let bytes = Array(path.utf8)
            guard bytes.count < raw.count else { return false }   // sun_path is 104 bytes
            raw.copyBytes(from: bytes)
            return true
        }
        guard ok,
              (withUnsafePointer(to: &addr) {
                  $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                      bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                  }
              }) == 0,
              chmod(path, 0o600) == 0, configureDescriptor(fd), listen(fd, 8) == 0 else {
            close(fd)
            return
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        let onAccept: @Sendable () -> Void = { [weak self] in self?.acceptOne(fd) }
        source.setEventHandler(handler: onAccept)
        // Typed @Sendable: a bare closure here inherits this method's main-actor
        // isolation and traps when `stop()` runs it on `queue`.
        let onCancel: @Sendable () -> Void = { close(fd) }
        source.setCancelHandler(handler: onCancel)

        self.dispatcher = dispatcher
        listenFD = fd
        socketLockFD = owner
        socketPath = path
        acceptSource = source
        source.resume()
    }

    nonisolated func stop() {
        let (doomedAccept, doomedConnections): (DispatchSourceRead?, [Int32: Connection]) = lock.withLock {
            if socketLockFD >= 0 {
                unlink(socketPath)
                close(socketLockFD)
                socketLockFD = -1
            }
            defer { acceptSource = nil; listenFD = -1; connections = [:] }
            return (acceptSource, connections)
        }
        doomedAccept?.cancel()
        for (_, c) in doomedConnections {
            c.watchTask?.cancel()
            queue.async { c.tearDown() }
        }
    }

    // MARK: Accept / read (on `queue`)

    nonisolated private func configureDescriptor(_ fd: Int32) -> Bool {
        let flags = fcntl(fd, F_GETFL, 0)
        return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0
            && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0
    }

    nonisolated private func acceptOne(_ listenFD: Int32) {
        let fd = accept(listenFD, nil, nil)
        guard fd >= 0 else { return }
        var uid = uid_t(), gid = gid_t()
        guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid(), configureDescriptor(fd) else {
            close(fd)
            return
        }

        var noSignal: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal,
                         socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            close(fd)
            return
        }
        let connection = Connection(fd: fd)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        let onRead: @Sendable () -> Void = { [weak self, weak connection] in
            if let connection { self?.readSome(connection) }
        }
        let onCancel: @Sendable () -> Void = { connection.sourceCancelled() }
        source.setEventHandler(handler: onRead)
        source.setCancelHandler(handler: onCancel)
        connection.source = source
        connection.openSources = 1
        let active = lock.withLock {
            guard self.listenFD == listenFD else { return false }
            connections[fd] = connection
            return true
        }
        source.resume()
        if !active { connection.tearDown() }
    }

    nonisolated private func readSome(_ client: Connection) {
        var scratch = [UInt8](repeating: 0, count: 16_384)
        let n = scratch.withUnsafeMutableBytes { raw in
            recv(client.fd, raw.baseAddress, raw.count, 0)
        }
        if n < 0 && (errno == EAGAIN || errno == EINTR) { return }
        guard n > 0 else { dropConnection(client); return }

        let lines: [Data]? = lock.withLock {
            guard let c = connections[client.fd], c === client else { return [] }
            c.buffer.append(contentsOf: scratch[0..<n])
            // A runaway line with no newline is a misbehaving client, not a request.
            if c.buffer.count > 1_048_576 { return nil }
            var out: [Data] = []
            while let nl = c.buffer.firstIndex(of: 0x0A) {
                out.append(c.buffer.subdata(in: c.buffer.startIndex..<nl))
                c.buffer.removeSubrange(c.buffer.startIndex...nl)
            }
            return out
        }
        guard let lines else { dropConnection(client); return }
        for line in lines where !line.isEmpty { handle(line, from: client) }
    }

    nonisolated private func dropConnection(_ client: Connection) {
        let doomed: Connection? = lock.withLock {
            guard connections[client.fd] === client else { return nil }
            return connections.removeValue(forKey: client.fd)
        }
        guard let doomed else { return }
        doomed.watchTask?.cancel()
        queue.async { doomed.tearDown() }
    }

    // MARK: Requests (hop to MainActor, reply on `queue`)

    nonisolated private func handle(_ line: Data, from client: Connection) {
        guard let request = try? JSONDecoder().decode(ControlRequestEnvelope.self, from: line) else {
            // Not decodable → we may not even have an id to echo. Best effort.
            let id = (try? JSONDecoder().decode(BareID.self, from: line))?.id ?? 0
            send(ControlReplyEnvelope(id: id, reply: .failed("bad request — expected {\"id\":n,\"cmd\":…}/{\"id\":n,\"query\":…}/{\"id\":n,\"watch\":true}")), to: client)
            return
        }
        Task { @MainActor [weak self] in
            guard let self, self.isCurrent(client), let dispatcher = self.dispatcher else { return }
            if request.watch == true {
                self.startWatch(on: client, dispatcher: dispatcher)
                self.send(ControlReplyEnvelope(id: request.id, reply: .ok), to: client)
            } else if let command = request.command {
                let reply = await dispatcher.execute(command)
                self.send(ControlReplyEnvelope(id: request.id, reply: reply), to: client)
            } else if let query = request.query {
                self.send(ControlReplyEnvelope(id: request.id, reply: dispatcher.query(query)), to: client)
            } else {
                self.send(ControlReplyEnvelope(id: request.id, reply: .failed("empty request")), to: client)
            }
        }
    }

    nonisolated private struct BareID: Decodable { var id: Int }

    @MainActor
    private func startWatch(on client: Connection, dispatcher: ControlPlaneDispatcher) {
        let stream = dispatcher.subscribe()
        let task = Task { [weak self, weak client] in
            for await event in stream {
                guard let self, let client, !Task.isCancelled else { return }
                self.sendEvent(event, to: client)
            }
        }
        let obsolete: Task<Void, Never>? = lock.withLock {
            guard connections[client.fd] === client else { return task }
            let previous = client.watchTask
            client.watchTask = task
            return previous
        }
        obsolete?.cancel()
    }

    nonisolated private func isCurrent(_ client: Connection) -> Bool {
        lock.withLock { connections[client.fd] === client }
    }

    // MARK: Writes (serialized on `queue`)

    nonisolated private func send(_ envelope: ControlReplyEnvelope, to client: Connection) {
        guard let data = try? JSONEncoder().encode(envelope) else { return }
        write(data, to: client)
    }

    nonisolated private func sendEvent(_ event: ControlEvent, to client: Connection) {
        guard let data = try? JSONEncoder().encode(event) else { return }
        write(data, to: client)
    }

    nonisolated private func write(_ payload: Data, to client: Connection) {
        let line = payload + Data([0x0A])
        let work: @Sendable () -> Void = { [weak self] in
            guard let self, self.isCurrent(client) else { return }
            guard client.pending + line.count <= self.maximumPendingBytes else { self.dropConnection(client); return }
            client.outbound.append(line)
            // Behind a frame that is still going out, order is the queue's job.
            if client.writeSource == nil { self.flush(client) }
        }
        queue.async(execute: work)
    }

    /// Send what the socket will take now and leave the rest for its write source,
    /// so a slow client delays nobody else. Runs on `queue`.
    nonisolated private func flush(_ client: Connection) {
        guard isCurrent(client) else { return }
        while client.pending > 0 {
            let n = client.outbound.withUnsafeBytes { raw in
                Darwin.send(client.fd, raw.baseAddress!.advanced(by: client.sent), client.pending, 0)
            }
            if n > 0 {
                client.sent += n
                client.lastProgress = .now()
            } else if n < 0 && errno == EINTR {
                continue
            } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                // Reclaim what has gone, but not on every few-KB step of a long reply.
                if client.sent > client.outbound.count / 2 {
                    client.outbound = client.outbound.subdata(in: client.sent..<client.outbound.count)
                    client.sent = 0
                }
                waitUntilWritable(client)
                return
            } else {
                dropConnection(client)
                return
            }
        }
        client.outbound = Data()
        client.sent = 0
        client.writeSource?.cancel()
        client.writeSource = nil
    }

    nonisolated private func waitUntilWritable(_ client: Connection) {
        guard client.writeSource == nil else { return }
        let source = DispatchSource.makeWriteSource(fileDescriptor: client.fd, queue: queue)
        let onWritable: @Sendable () -> Void = { [weak self, weak client] in
            if let client { self?.flush(client) }
        }
        let onCancel: @Sendable () -> Void = { client.sourceCancelled() }
        source.setEventHandler(handler: onWritable)
        source.setCancelHandler(handler: onCancel)
        client.openSources += 1
        client.writeSource = source
        client.lastProgress = .now()
        source.resume()
        checkForStall(client, waiting: source)
    }

    /// Drop a client that has taken nothing for `stallTimeout`. Slow is fine.
    nonisolated private func checkForStall(_ client: Connection, waiting source: DispatchSourceWrite) {
        let deadline = client.lastProgress + stallTimeout
        let check: @Sendable () -> Void = { [weak self, weak client, weak source] in
            guard let self, let client, let source, client.writeSource === source else { return }
            if client.lastProgress + self.stallTimeout <= .now() {
                self.dropConnection(client)
            } else {
                self.checkForStall(client, waiting: source)
            }
        }
        queue.asyncAfter(deadline: deadline, execute: check)
    }
}
