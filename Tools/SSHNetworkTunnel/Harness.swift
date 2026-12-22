// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  Drives the production SSHNetworkTunnelEngine against a real loopback sshd.
//  The extension's engine is not reachable from SimpleVPNTests (that bundle tests
//  the app), so this executable compiles the engine's own source and stands in for
//  the Go netstack at the flow-dial callback. Run by check.py.

import Foundation
import NetworkExtension

struct CheckFailure: Error, CustomStringConvertible {
    let description: String
    init(_ text: String) { description = text }
}

func check(_ condition: Bool, _ text: @autoclosure () -> String) throws {
    if !condition { throw CheckFailure(text()) }
}

func now() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1e9 }

final class Shared<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T
    init(_ value: T) { stored = value }
    var value: T { lock.withLock { stored } }
    func update(_ body: (inout T) -> Void) { lock.withLock { body(&stored) } }
}

func wait(_ seconds: Double, until condition: () -> Bool) -> Bool {
    let end = now() + seconds
    while now() < end { if condition() { return true }; usleep(10_000) }
    return condition()
}

/// A thread per blocking client, never GCD: a GCD pool limit in the HARNESS would
/// look exactly like the engine defect this check exists to catch.
func onThread(_ body: @escaping @Sendable () -> Void) {
    let thread = Thread(block: body)
    thread.stackSize = 256 * 1024
    thread.start()
}

func parallel(_ count: Int, _ body: @escaping @Sendable (Int) -> Void) {
    let group = DispatchGroup()
    for i in 0..<count {
        group.enter()
        onThread { body(i); group.leave() }
    }
    group.wait()
}

/// The packet half of the policy, which never runs here (no packets are fed in).
extension SVPPacketPolicy {
    func routeOutbound(_ packets: [Data], send: (Data) -> Void) { packets.forEach(send) }
    func routeInbound(_ packet: Data) -> Data? { packet }
}

// MARK: - Descriptors

func openDescriptors() -> Int {
    (0..<Int32(4096)).filter { fcntl($0, F_GETFD) != -1 }.count
}

func timeout(_ fd: Int32, _ seconds: Int) {
    var t = timeval(tv_sec: seconds, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, socklen_t(MemoryLayout<timeval>.size))
}

@discardableResult
func sendAll(_ fd: Int32, _ bytes: [UInt8]) -> Int {
    var sent = 0
    while sent < bytes.count {
        let n = bytes.withUnsafeBytes { Darwin.send(fd, $0.baseAddress! + sent, bytes.count - sent, 0) }
        if n < 0, errno == EINTR { continue }
        if n <= 0 { break }
        sent += n
    }
    return sent
}

func receive(_ fd: Int32, _ count: Int) -> [UInt8] {
    var out: [UInt8] = []
    var buffer = [UInt8](repeating: 0, count: 65_536)
    while out.count < count {
        let n = recv(fd, &buffer, min(buffer.count, count - out.count), 0)
        if n < 0, errno == EINTR { continue }
        if n <= 0 { break }
        out += buffer[0..<n]
    }
    return out
}

func pattern(_ seed: Int, _ count: Int) -> [UInt8] {
    var x = UInt32(truncatingIfNeeded: seed &* 2_654_435_761) | 1
    return (0..<count).map { _ in x ^= x << 13; x ^= x >> 17; x ^= x << 5; return UInt8(truncatingIfNeeded: x) }
}

// MARK: - Loopback targets

func loopbackAddress(_ port: UInt16) -> sockaddr_in {
    var a = sockaddr_in()
    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET)
    a.sin_port = port.bigEndian
    a.sin_addr.s_addr = inet_addr("127.0.0.1")
    return a
}

func listener(backlog: Int32) throws -> (fd: Int32, port: UInt16) {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    var a = loopbackAddress(0)
    var size = socklen_t(MemoryLayout<sockaddr_in>.size)
    let ok = withUnsafeMutablePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, size) == 0 && listen(fd, backlog) == 0 && getsockname(fd, $0, &size) == 0
        }
    }
    try check(ok, "loopback listener: errno \(errno)")
    return (fd, UInt16(bigEndian: a.sin_port))
}

final class Target: Sendable {
    let port: UInt16
    init(_ serve: @escaping @Sendable (Int32) -> Void) throws {
        let (fd, port) = try listener(backlog: 512)
        self.port = port
        onThread {
            while true {
                let client = accept(fd, nil, nil)
                if client < 0 { return }
                onThread { serve(client); close(client) }
            }
        }
    }

    static func echo() throws -> Target {
        try Target { fd in
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while true {
                let n = recv(fd, &buffer, buffer.count, 0)
                if n <= 0 { return }
                if sendAll(fd, Array(buffer[0..<n])) != n { return }
            }
        }
    }
}

/// A listener whose accept queue is full, so a further connect gets no answer at
/// all: a filtered address, without leaving loopback. `release` drains the queue,
/// after which the server's retransmitted SYN succeeds LATE.
final class BlackHole: @unchecked Sendable {
    let port: UInt16
    private let fd: Int32
    private var fillers: [Int32] = []

    init() throws {
        (fd, port) = try listener(backlog: 1)
        for _ in 0..<64 {
            let c = socket(AF_INET, SOCK_STREAM, 0)
            _ = fcntl(c, F_SETFL, O_NONBLOCK)
            var a = loopbackAddress(port)
            _ = withUnsafePointer(to: &a) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(c, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            var p = pollfd(fd: c, events: Int16(POLLOUT), revents: 0)
            if poll(&p, 1, 300) == 0 { close(c); return }
            fillers.append(c)
        }
        throw CheckFailure("the accept queue never filled")
    }

    private func localPort(_ s: Int32, peer: Bool) -> UInt16 {
        var a = sockaddr_in(); var n = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                peer ? getpeername(s, $0, &n) : getsockname(s, $0, &n)
            }
        }
        return UInt16(bigEndian: a.sin_port)
    }

    /// Accept until a connection that is not one of ours arrives (the SSH server's).
    func release(within seconds: Double) -> Int32? {
        let ours = Set(fillers.map { localPort($0, peer: false) })
        let end = now() + seconds
        while now() < end {
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&p, 1, 200) > 0 else { continue }
            let c = accept(fd, nil, nil)
            if c >= 0, !ours.contains(localPort(c, peer: true)) { return c }
        }
        return nil
    }
}

// MARK: - The engine under test

final class Silent: SSHNetworkTunnelEngineDelegate, Sendable {
    static let shared = Silent()
    func sshNetworkTunnelEngine(_ engine: SSHNetworkTunnelEngine, didFailWithError error: Error) {}
    func sshNetworkTunnelEngine(_ engine: SSHNetworkTunnelEngine, didLog line: String) {}
}

struct Rig {
    let engine: SSHNetworkTunnelEngine
    let lost = Shared<Double?>(nil)

    init(keepalive: Int = 0, timeout: Int = 20, standalone: Bool = false) throws {
        let env = ProcessInfo.processInfo.environment
        func need(_ name: String) throws -> String {
            guard let v = env[name] else { throw CheckFailure("missing \(name)") }
            return v
        }
        var config = SSHNetworkTunnelConfig()
        config.server = "127.0.0.1"
        config.port = Int(try need("SSH_PORT")) ?? 0
        config.username = try need("SSH_USER")
        config.keepaliveSeconds = keepalive
        let key = try String(contentsOfFile: try need("SSH_KEY"), encoding: .utf8)
        let payload = SSHNetworkTunnelStartConfig(config: config, password: "", privateKeyPEM: key,
                                                  certificatePEM: "", expectedHostKeySHA256: try need("SSH_PIN"),
                                                  connectTimeoutSeconds: timeout)
        let lost = lost
        // A member of a shared interface reports a lost session; a standalone tunnel
        // reconnects by itself.
        if standalone {
            engine = SSHNetworkTunnelEngine(provider: NEPacketTunnelProvider(), delegate: Silent.shared,
                                            packetPolicy: SVPPacketPolicy(handle: 1))
        } else {
            engine = SSHNetworkTunnelEngine(interfaceIndex: 0, received: { _ in },
                                            failed: { _ in lost.update { $0 = $0 ?? now() } })
        }
        if let error = engine.start(config: payload) { throw error }
    }

    func dial(_ port: UInt16) throws -> Int32 {
        let fd = harness_dial("127.0.0.1", Int32(port))
        try check(fd >= 0, "dial refused with \(fd)")
        timeout(fd, 30)
        return fd
    }

    func stop() {
        let done = DispatchSemaphore(value: 0)
        engine.stop { done.signal() }
        done.wait()
    }
}

func ping(_ fd: Int32, _ seed: Int) throws -> Double {
    let bytes = pattern(seed, 64)
    let start = now()
    sendAll(fd, bytes)
    try check(receive(fd, bytes.count) == bytes, "ping \(seed) came back wrong or not at all")
    return now() - start
}

// MARK: - Scenarios

/// One unanswered dial must not delay any other flow. (This kernel gives up on an
/// unanswered loopback connect after about 7.5 s, so that is how long the server
/// takes to answer here; a filtered address on a network takes far longer.)
func stall() throws {
    let rig = try Rig()
    let echo = try Target.echo()
    let hole = try BlackHole()
    let live = try rig.dial(echo.port)
    for i in 0..<20 { _ = try ping(live, i) }

    let dead = Shared<(code: Int32, seconds: Double)?>(nil)
    let began = now()
    onThread {
        let code = harness_dial("127.0.0.1", Int32(hole.port))
        dead.update { $0 = (code, now() - began) }
    }
    usleep(200_000)
    var worst = 0.0, count = 0
    while now() - began < 3 {
        worst = max(worst, try ping(live, count)); count += 1
        usleep(5_000)
    }
    let second = now()
    let other = try rig.dial(echo.port)
    let dialed = now() - second
    print(String(format: "  during an unanswered dial: %d pings, worst %.1f ms; a second dial took %.1f ms",
                 count, worst * 1000, dialed * 1000))
    _ = wait(30) { dead.value != nil }
    guard let result = dead.value else { throw CheckFailure("the unanswered dial never returned") }
    print(String(format: "  the unanswered dial was refused with %d after %.1f s", result.code, result.seconds))
    _ = try ping(live, 7); _ = try ping(other, 8)
    rig.stop()
    try check(worst < 0.25, "a ping waited \(worst) s behind another flow's dial")
    try check(dialed < 0.5, "a dial waited \(dialed) s behind another flow's dial")
    try check(result.code < 0, "an unanswered dial succeeded")
}

/// A dial past its deadline is refused as timed out, and the channel the server
/// confirms afterwards is closed rather than stranded there.
func late() throws {
    let rig = try Rig(timeout: 2)
    let echo = try Target.echo()
    let hole = try BlackHole()
    let live = try rig.dial(echo.port)
    let began = now()
    let code = harness_dial("127.0.0.1", Int32(hole.port))
    let refused = now() - began
    guard let server = hole.release(within: 10) else { throw CheckFailure("the server never connected late") }
    let connected = now() - began
    timeout(server, 5)
    var byte: UInt8 = 0
    let closed = recv(server, &byte, 1, 0) == 0
    print(String(format: "  refused with %d after %.1f s; the server connected at %.1f s and its channel was ",
                 code, refused, connected) + (closed ? "closed" : "STRANDED"))
    _ = try ping(live, 7)
    // A session that is stopped with a dial outstanding must answer it promptly.
    let hole2 = try BlackHole()
    let answer = Shared<Double?>(nil)
    onThread { _ = harness_dial("127.0.0.1", Int32(hole2.port)); answer.update { $0 = now() } }
    usleep(300_000)
    let stopping = now()
    rig.stop()
    try check(wait(5) { answer.value != nil }, "a dial outlived the engine")
    print(String(format: "  a dial outstanding at stop returned after %.0f ms", (answer.value! - stopping) * 1000))
    try check(code == -5, "expected a timeout refusal, not \(code)")
    try check(refused < 3, "the dial outlived its budget")
    try check(connected > refused, "the server was not late; nothing was tested")
    try check(closed, "a channel confirmed after its deadline stayed open at the server")
}

func flows(_ count: Int) throws {
    let echo = try Target.echo()
    let base = openDescriptors()
    let rig = try Rig()
    let fds = Shared<[Int: Int32]>([:])
    parallel(count) { i in
        let fd = harness_dial("127.0.0.1", Int32(echo.port))
        if fd >= 0 { timeout(fd, 5); fds.update { $0[i] = fd } }
    }
    let open = fds.value
    print("  \(open.count) of \(count) flows opened")
    let good = Shared(0)
    parallel(count) { i in
        guard let fd = open[i] else { return }
        if (try? ping(fd, i)) != nil { good.update { $0 += 1 } }
    }
    print("  \(good.value) of \(count) idle flows then carried a round trip")
    try check(good.value == count, "\(count - good.value) flows never sent")
    let bulk = Shared(0)
    parallel(count) { i in
        guard let fd = open[i] else { return }
        timeout(fd, 30)
        let bytes = pattern(i, 200_000)
        onThread { sendAll(fd, bytes) }
        if receive(fd, bytes.count) == bytes { bulk.update { $0 += 1 } }
    }
    print("  \(bulk.value) of \(count) carried 200 kB each way intact, all at once")
    try check(bulk.value == count, "bulk data was lost or crossed between flows")
    for fd in open.values { close(fd) }
    try check(wait(10) { rig.engine.status().activeChannels == 0 }, "closed flows were not retired")
    rig.stop()
    // The echo threads close their ends as the server closes its own.
    try check(wait(10) { openDescriptors() <= base + 1 }, "descriptors leaked: \(base) then \(openDescriptors())")
}

/// Descriptor numbers recycle fastest here, so a close racing a read would deliver
/// one flow's bytes to another.
func churn() throws {
    let rig = try Rig()
    let echo = try Target.echo()
    let bad = Shared(0), done = Shared(0)
    parallel(24) { worker in
        for round in 0..<40 {
            let fd = harness_dial("127.0.0.1", Int32(echo.port))
            guard fd >= 0 else { bad.update { $0 += 1 }; continue }
            timeout(fd, 10)
            let bytes = pattern(worker * 1000 + round, 3000)
            sendAll(fd, bytes)
            if round % 3 != 0, receive(fd, bytes.count) != bytes { bad.update { $0 += 1 } }
            close(fd)
            done.update { $0 += 1 }
        }
    }
    print("  \(done.value) short flows from 24 threads, \(bad.value) wrong")
    try check(bad.value == 0, "short flows failed or crossed")
    try check(wait(10) { rig.engine.status().activeChannels == 0 }, "flows were not retired")

    // Stop with flows mid-transfer: every client must see its flow end.
    let ended = Shared(0)
    let group = DispatchGroup()
    for i in 0..<30 {
        let fd = try rig.dial(echo.port)
        timeout(fd, 10)
        group.enter()
        onThread {
            let bytes = pattern(i, 8192)
            while sendAll(fd, bytes) == bytes.count, receive(fd, bytes.count).count == bytes.count {}
            if errno != EAGAIN { ended.update { $0 += 1 } }
            close(fd); group.leave()
        }
    }
    usleep(200_000)
    rig.stop()
    group.wait()
    print("  \(ended.value) of 30 busy flows ended when the engine stopped")
    try check(ended.value == 30, "a flow hung after stop")
}

func backpressure() throws {
    let rig = try Rig()
    let echo = try Target.echo()
    let gate = DispatchSemaphore(value: 0)
    let total = 24 << 20
    let expected = pattern(1, 1 << 20)

    // Guest to server, with a server that will not read.
    let sunk = Shared<[UInt8]>([])
    let sink = try Target { fd in
        gate.wait()
        let all = receive(fd, total)
        sunk.update { $0 = all }
    }
    let up = try rig.dial(sink.port)
    let accepted = Shared(0)
    onThread { for _ in 0..<(total >> 20) { let n = sendAll(up, expected); accepted.update { $0 += n } } }
    usleep(2_000_000)
    let held = accepted.value
    let live = try rig.dial(echo.port)
    var worst = 0.0
    for i in 0..<50 { worst = max(worst, try ping(live, i)) }
    print(String(format: "  upload to a stopped reader: %d MiB accepted of %d; another flow's worst ping %.1f ms",
                 held >> 20, total >> 20, worst * 1000))
    try check(held < total, "nothing pushed back on the guest")
    var began = now()
    gate.signal()
    try check(wait(40) { sunk.value.count == total }, "the upload never finished: \(sunk.value.count)")
    print(String(format: "  then finished at %.0f MiB/s", Double(total >> 20) / (now() - began)))
    let whole = sunk.value
    try check((0..<(total >> 20)).allSatisfy { whole[($0 << 20)..<(($0 + 1) << 20)].elementsEqual(expected) },
              "upload corrupted")

    // Server to guest, with a guest that will not read.
    let pushed = Shared(0)
    let source = try Target { fd in
        for _ in 0..<(total >> 20) { let n = sendAll(fd, expected); pushed.update { $0 += n } }
        shutdown(fd, SHUT_WR)
        _ = receive(fd, 1)
    }
    let down = try rig.dial(source.port)
    usleep(2_000_000)
    let sent = pushed.value
    for i in 0..<50 { worst = max(worst, try ping(live, i)) }
    print(String(format: "  download to a stopped reader: %d MiB sent of %d; another flow's worst ping %.1f ms",
                 sent >> 20, total >> 20, worst * 1000))
    try check(sent < total, "nothing pushed back on the server")
    began = now()
    let got = receive(down, total)
    print(String(format: "  then finished at %.0f MiB/s", Double(got.count >> 20) / (now() - began)))
    try check(got.count == total, "download truncated at \(got.count)")
    try check((0..<(total >> 20)).allSatisfy { got[($0 << 20)..<(($0 + 1) << 20)].elementsEqual(expected) },
              "download corrupted")
    try check(receive(down, 1).isEmpty, "the server's end of stream was not delivered")
    try check(worst < 0.25, "a full flow delayed another by \(worst) s")
    rig.stop()
}

func halfClose() throws {
    let rig = try Rig()
    let server = try Target { fd in
        var all: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while true {
            let n = recv(fd, &buffer, buffer.count, 0)
            if n <= 0 { break }
            all += buffer[0..<n]
        }
        usleep(300_000)
        sendAll(fd, all)
    }
    let request = pattern(3, 3 << 20)
    let fd = try rig.dial(server.port)
    try check(sendAll(fd, request) == request.count, "request was not accepted")
    shutdown(fd, SHUT_WR)
    let answer = receive(fd, request.count + 1)
    print("  3 MiB request, half-close, \(answer.count) byte answer")
    try check(answer == request, "the answer after a half-close was lost")
    close(fd)

    // Idle flows, one half-closed, must cost nothing: a level-triggered descriptor
    // nobody consumes turns the reader loop into a spin.
    let echo = try Target.echo()
    let idle = try rig.dial(echo.port)
    let quiet = try Target { fd in _ = receive(fd, 1); usleep(3_000_000) }
    let half = try rig.dial(quiet.port)
    shutdown(half, SHUT_WR)
    usleep(300_000)
    let start = clock()
    usleep(2_000_000)
    let used = Double(clock() - start) / Double(CLOCKS_PER_SEC)
    print(String(format: "  idle for 2 s with a half-closed flow: %.0f ms CPU", used * 1000))
    try check(used < 0.4, "the idle loop is spinning")
    _ = try ping(idle, 1)
    rig.stop()
}

/// check.py kills the session's processes, leaving the listener, when asked.
func reconnect() throws {
    let rig = try Rig(standalone: true)
    let echo = try Target.echo()
    let old = try rig.dial(echo.port)
    _ = try ping(old, 1)
    print("KILL-SESSION"); fflush(stdout)
    _ = readLine()
    let began = now()
    try check(receive(old, 1).isEmpty && errno != EAGAIN, "a flow hung when its session died")
    print(String(format: "  flows reset %.0f ms after the session died", (now() - began) * 1000))
    try check(harness_dial("127.0.0.1", Int32(echo.port)) == -3, "a dial while down was not refused as down")
    var fd: Int32 = -1
    _ = wait(10) { fd = harness_dial("127.0.0.1", Int32(echo.port)); return fd >= 0 }
    try check(fd >= 0, "the session never came back")
    timeout(fd, 5)
    _ = try ping(fd, 2)
    print(String(format: "  flows carried again after %.1f s", now() - began))
    rig.stop()
}

/// check.py freezes the server between the two halves.
func keepalive() throws {
    let rig = try Rig(keepalive: 1)
    let echo = try Target.echo()
    let fd = try rig.dial(echo.port)
    usleep(6_200_000)
    try check(rig.lost.value == nil, "a healthy idle session was declared dead")
    _ = try ping(fd, 1)
    print("IDLE-DONE"); fflush(stdout)
    _ = readLine()
    let began = now()
    let noticed = wait(12) { rig.lost.value != nil }
    print(noticed ? String(format: "  silent server detected after %.1f s", rig.lost.value! - began)
                  : "  silent server NOT detected in 12 s")
    if noticed {
        try check(receive(fd, 1).isEmpty, "flow survived its session")
        try check(harness_dial("127.0.0.1", Int32(echo.port)) == -3, "a dial with no session was not refused as down")
    }
    rig.stop()
    try check(noticed, "a server that stopped answering was never noticed")
}

@main
enum Harness {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        setvbuf(stdout, nil, _IOLBF, 0)
        let args = CommandLine.arguments
        do {
            switch args[1] {
            case "stall": try stall()
            case "late": try late()
            case "flows": try flows(Int(args[2]) ?? 150)
            case "churn": try churn()
            case "backpressure": try backpressure()
            case "halfclose": try halfClose()
            case "keepalive": try keepalive()
            case "reconnect": try reconnect()
            default: throw CheckFailure("unknown scenario")
            }
        } catch {
            print("  FAILED: \(error)")
            exit(1)
        }
    }
}
