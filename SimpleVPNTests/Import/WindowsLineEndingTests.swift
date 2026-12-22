// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  WindowsLineEndingTests.swift
//  Swift treats CRLF as ONE Character, so a separator test against "\n" misses it.
//  Text pasted or read from a Windows machine must still split into its lines.
//

import Testing
@testable import SimpleVPN

struct WindowsLineEndingTests {
    @Test func routeListsSplit() {
        let raw = "10.0.0.0/8\r\n192.168.0.0/16, 172.16.0.0/12\r\n"
        let expected = ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"]
        #expect(ProxyTunnelConfig.splitRoutes(raw) == expected)
        #expect(TailscaleConfig.splitRoutes(raw) == expected)
    }

    @Test func tlsRoutesAreReadLineByLine() {
        var config = ProxyTunnelConfig()
        config.tlsRoutes = "443 one.example 192.0.2.8:8443\r\n443 two.example 192.0.2.9:8443"
        #expect(config.tlsRoutesProblem == nil)
        config.tlsRoutes += "\r\nbad"
        #expect(config.tlsRoutesProblem?.hasPrefix("Line 3 ") == true)
    }

    @Test func vmxSettingsAreSeparate() {
        let settings = VMXScrape.settings("displayName = \"Lab\"\r\nethernet0.connectionType = \"nat\"\r\n")
        #expect(settings == ["displayName": "Lab", "ethernet0.connectionType": "nat"])
    }
}
