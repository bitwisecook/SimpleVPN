// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  ControlServerTests.swift
//  The control socket's writes. A reply bigger than the socket buffer is ordinary
//  (`simplevpn list` with a few dozen VPNs), so "the socket is full" must mean "wait",
//  in order, without holding up any other client.
//

import Darwin
import Foundation
import Testing
@testable import SimpleVPN

@Suite(.serialized) @MainActor
struct ControlServerTests {

    /// A blocking client, used off the main actor because replies are made there.
    private nonisolated final class Client: @unchecked Sendable {
        let fd: Int32
        private var buffer = Data()

        init(path: String) throws {
            fd = socket(AF_UNIX, SOCK_STREAM, 0)
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
            let connected = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard connected == 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
            var limit = timeval(tv_sec: 10, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        }
        deinit { close(fd) }

        func send(_ envelopes: ControlRequestEnvelope...) throws {
            var data = Data()
            for envelope in envelopes { data += try JSONEncoder().encode(envelope) + Data([0x0A]) }
            let sent = data.withUnsafeBytes { Darwin.send(fd, $0.baseAddress!, $0.count, 0) }
            #expect(sent == data.count)
        }

        /// The next line, read in deliberately small pieces; nil once the server hangs up.
        func line(chunk: Int = 1000) -> Data? {
            while true {
                if let end = buffer.firstIndex(of: 0x0A) {
                    defer { buffer = Data(buffer[(end + 1)...]) }
                    return Data(buffer[..<end])
                }
                var piece = [UInt8](repeating: 0, count: chunk)
                let n = recv(fd, &piece, chunk, 0)
                guard n > 0 else { return nil }
                buffer.append(contentsOf: piece[0..<n])
            }
        }

        func reply() throws -> ControlReplyEnvelope? {
            try line().map { try JSONDecoder().decode(ControlReplyEnvelope.self, from: $0) }
        }
    }

    private struct Host {
        let vpn = VPNController()
        let dispatcher: ControlPlaneDispatcher
        let server: ControlServer
        let path = NSTemporaryDirectory() + "sv-\(UUID().uuidString.prefix(8)).sock"

        @MainActor init(profiles: Int, stallTimeout: DispatchTimeInterval = .seconds(30), maximumPendingBytes: Int = 8 << 20) {
            dispatcher = ControlPlaneDispatcher(vpn: vpn)
            server = ControlServer(stallTimeout: stallTimeout, maximumPendingBytes: maximumPendingBytes)
            vpn.setProfilesForTesting((0..<profiles).map {
                .init(id: "id-\($0)", name: "Site \($0) " + String(repeating: "x", count: 400),
                      server: "vpn\($0).example.test", status: .disconnected, kind: .tailscale)
            })
            server.start(dispatcher: dispatcher, path: path)
        }
        func stop() {
            server.stop()
            unlink(path + ".lock")
        }
    }

    @Test func aReplyLargerThanTheSocketBufferArrivesWholeAndInOrder() async throws {
        let host = Host(profiles: 400)
        defer { host.stop() }
        let path = host.path
        try await Task.detached {
            let client = try Client(path: path)
            try client.send(.init(id: 1, query: .profiles), .init(id: 2, query: .version), .init(id: 3, query: .profiles))
            usleep(200_000)   // let the socket fill before anything is read
            let first = try #require(client.line())
            #expect(first.count > 65_536)
            let decoded = try JSONDecoder().decode(ControlReplyEnvelope.self, from: first)
            guard case .profiles(let list) = decoded.reply else { Issue.record("not a list"); return }
            #expect(decoded.id == 1 && list.count == 400 && list.last?.id == "id-399")
            #expect(try client.reply()?.id == 2)
            #expect(try client.reply()?.id == 3)
        }.value
    }

    @Test func aClientThatIsNotReadingDelaysNobodyElse() async throws {
        let host = Host(profiles: 400)
        defer { host.stop() }
        let path = host.path
        try await Task.detached {
            let slow = try Client(path: path), quick = try Client(path: path)
            try slow.send(.init(id: 1, query: .profiles))
            usleep(200_000)
            let asked = ContinuousClock.now
            try quick.send(.init(id: 7, query: .version))
            #expect(try quick.reply()?.id == 7)
            #expect(ContinuousClock.now - asked < .seconds(5))
            #expect(try slow.reply()?.id == 1)   // and it still gets its answer
        }.value
    }

    @Test func eventsQueuedForASlowWatcherKeepTheirOrder() async throws {
        let host = Host(profiles: 1)
        defer { host.stop() }
        let path = host.path
        let watcher = try await Task.detached {
            let client = try Client(path: path)
            try client.send(.init(id: 1, watch: true))
            #expect(try client.reply()?.reply == .ok)
            return client
        }.value
        let owners = (0..<3000).map { "\($0)-" + String(repeating: "y", count: 60) }
        for owner in owners { host.vpn.controlEventSink?(.gatewayChanged(owner: owner)) }
        try await Task.detached {
            for owner in owners {
                let line = try #require(watcher.line())
                #expect(try JSONDecoder().decode(ControlEvent.self, from: line) == .gatewayChanged(owner: owner))
            }
        }.value
    }

    /// What was already in the socket when the server hung up, and nothing more.
    private nonisolated static func abandonedReply(_ path: String) throws -> Data? {
        let client = try Client(path: path)
        try client.send(.init(id: 1, query: .profiles))
        usleep(1_500_000)
        return client.line()
    }

    @Test func aStalledClientIsDroppedAfterTheTimeout() async throws {
        let host = Host(profiles: 400, stallTimeout: .milliseconds(300))
        defer { host.stop() }
        let path = host.path
        #expect(try await Task.detached { try Self.abandonedReply(path) }.value == nil)
    }

    @Test func aBacklogPastTheLimitDropsTheClient() async throws {
        let host = Host(profiles: 400, maximumPendingBytes: 100_000)
        defer { host.stop() }
        let path = host.path
        #expect(try await Task.detached { try Self.abandonedReply(path) }.value == nil)
    }
}
