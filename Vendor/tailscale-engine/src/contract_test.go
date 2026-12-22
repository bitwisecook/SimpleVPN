// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
// contract_test.go — the JSON contract this shim promises Swift. These run in
// Tools/build-tailscale-engine.sh, so a rename on either side of the boundary
// fails the build rather than silently producing a tunnel with no routes.
//
// Deliberately no test brings the real stack up: that needs a tailnet.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/ipn"
	"tailscale.com/net/dns"
	"tailscale.com/util/dnsname"
	"tailscale.com/wgengine/router"
)

func TestStartConfigKeys(t *testing.T) {
	// The exact JSON SimpleVPN's TailscaleEngineConfig encoder emits.
	const in = `{
	  "controlURL": "https://headscale.example.com",
	  "hostname": "Jims-Mac",
	  "authKey": "tskey-auth-secret",
	  "stateDir": "/Library/Application Support/SimpleVPN/tailscale/abc",
	  "acceptRoutes": true,
	  "acceptDNS": true,
	  "useExitNode": true,
	  "exitNode": "100.64.0.7",
	  "exitNodeAllowLANAccess": true,
	  "advertiseRoutes": ["192.168.7.0/24"],
	  "mtu": 1280
	}`
	var cfg startConfig
	if err := json.Unmarshal([]byte(in), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cfg.ControlURL != "https://headscale.example.com" || cfg.Hostname != "Jims-Mac" ||
		cfg.AuthKey != "tskey-auth-secret" || !cfg.AcceptRoutes || !cfg.AcceptDNS ||
		!cfg.UseExitNode || cfg.ExitNode != "100.64.0.7" || !cfg.ExitNodeAllowLANAccess ||
		len(cfg.AdvertiseRoutes) != 1 || cfg.MTU != 1280 ||
		!strings.HasSuffix(cfg.StateDir, "/abc") {
		t.Fatalf("field mismatch: %+v", cfg)
	}
}

func TestValidateControlURL(t *testing.T) {
	if got, err := validateControlURL(""); err != nil || got != ipn.DefaultControlURL {
		t.Fatalf("empty should mean Tailscale's own control plane, got %q %v", got, err)
	}
	if got, err := validateControlURL("https://hs.example.com/"); err != nil || got != "https://hs.example.com" {
		t.Fatalf("headscale URL: got %q %v", got, err)
	}
	for _, bad := range []string{"http://hs.example.com", "hs.example.com", "https://", "ftp://x", "not a url at all"} {
		if _, err := validateControlURL(bad); err == nil {
			t.Errorf("%q should have been rejected", bad)
		}
	}
}

func TestParseRoutes(t *testing.T) {
	got, err := parseRoutes([]string{"10.0.0.0/8", " ", "fd00::/8"})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"10.0.0.1/8", "banana", "10.0.0.0/33", "10.0.0.0"} {
		if _, err := parseRoutes([]string{bad}); err == nil {
			t.Errorf("%q should have been rejected", bad)
		}
	}
}

func TestApplyExitNode(t *testing.T) {
	p := ipn.NewPrefs()
	applyExitNode(p, true, "100.64.0.7")
	if p.ExitNodeIP.String() != "100.64.0.7" || p.ExitNodeID != "" {
		t.Fatalf("IP form: %+v", p)
	}
	applyExitNode(p, true, "nodeidCNTRL")
	if p.ExitNodeID != "nodeidCNTRL" || p.ExitNodeIP.IsValid() {
		t.Fatalf("stable-id form: %+v", p)
	}
	// Turning the toggle off must CLEAR, not merely stop offering.
	applyExitNode(p, false, "100.64.0.7")
	if p.ExitNodeID != "" || p.ExitNodeIP.IsValid() {
		t.Fatalf("off should clear: %+v", p)
	}
}

func TestPublishConfigShape(t *testing.T) {
	st := &engineState{}
	var seen *tunnelConfig
	// publishConfig writes lastConfig and emits; with no callback registered
	// the emit is a no-op, so assert on the stored copy.
	st.publishConfig(&router.Config{
		LocalAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd7a:115c:a1e0::1/128")},
		Routes:     []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		NewMTU:     1280,
	}, &dns.OSConfig{
		Nameservers:   []netip.Addr{netip.MustParseAddr("100.100.100.100")},
		SearchDomains: []dnsname.FQDN{dnsname.FQDN("tail1234.ts.net.")},
		MatchDomains:  []dnsname.FQDN{dnsname.FQDN("tail1234.ts.net.")},
	}, 1400)
	st.cfgMu.Lock()
	seen = st.lastConfig
	st.cfgMu.Unlock()

	b, err := json.Marshal(seen)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"localAddrs", "routes", "localRoutes", "subnetRoutes", "mtu", "dns"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing key %q in netmapChanged payload: %s", k, b)
		}
	}
	if seen.MTU != 1280 {
		t.Errorf("NewMTU should win over the fallback, got %d", seen.MTU)
	}
	if seen.LocalAddrs[0] != "100.64.0.1/32" || seen.Routes[0] != "0.0.0.0/0" {
		t.Errorf("prefix rendering: %+v", seen)
	}
	// Trailing dots must be gone — NEDNSSettings wants bare suffixes.
	if seen.DNS.SearchDomains[0] != "tail1234.ts.net" || seen.DNS.MatchDomains[0] != "tail1234.ts.net" {
		t.Errorf("FQDN rendering: %+v", seen.DNS)
	}
}

func TestPublishConfigIgnoresNilRouterConfig(t *testing.T) {
	st := &engineState{}
	st.publishConfig(nil, nil, 1280)
	st.cfgMu.Lock()
	defer st.cfgMu.Unlock()
	if st.lastConfig != nil {
		t.Fatal("a nil router config (Close) must not publish empty settings")
	}
}

func TestCallbackTUNBounds(t *testing.T) {
	d := newCallbackTUN(1280, nil)
	defer d.Close()

	// A packet larger than the destination buffer is dropped, not truncated,
	// and does not wedge the reader.
	if !d.push(make([]byte, 4000)) {
		t.Fatal("push should have queued")
	}
	if !d.push([]byte{0x45, 0, 0, 20}) {
		t.Fatal("push should have queued")
	}
	slab := bytes.Repeat([]byte{0xaa}, 2*tun.ReadPacketSpacing+100)
	packets := make([]tun.ReadPacket, 1)
	n, err := d.Read(slab, packets)
	if err != nil || n != 1 || packets[0].Size != 4 || packets[0].Offset != tun.ReadPacketSpacing {
		t.Fatalf("expected the oversized packet dropped and the small one read: n=%d packets=%v err=%v", n, packets, err)
	}
	if !bytes.Equal(slab[packets[0].Offset:packets[0].Offset+packets[0].Size], []byte{0x45, 0, 0, 20}) {
		t.Fatal("packet bytes changed")
	}
	if !bytes.Equal(slab[:tun.ReadPacketSpacing], bytes.Repeat([]byte{0xaa}, tun.ReadPacketSpacing)) ||
		!bytes.Equal(slab[len(slab)-tun.ReadPacketSpacing:], bytes.Repeat([]byte{0xaa}, tun.ReadPacketSpacing)) {
		t.Fatal("packet copy overwrote WireGuard headroom or tailroom")
	}
	if d.dropped.Load() != 1 {
		t.Fatalf("drop counter: %d", d.dropped.Load())
	}
}

func TestCallbackTUNRejectsShortSlabWithoutConsumingPacket(t *testing.T) {
	d := newCallbackTUN(1280, nil)
	defer d.Close()
	d.push([]byte{0x45})
	if _, err := d.Read(make([]byte, 2*tun.ReadPacketSpacing-1), make([]tun.ReadPacket, 1)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short slab should return ErrShortBuffer, got %v", err)
	}
	if len(d.inbound) != 1 {
		t.Fatal("invalid reader buffer consumed a queued packet")
	}
}

func TestCallbackTUNQueueIsBounded(t *testing.T) {
	d := newCallbackTUN(1280, nil)
	defer d.Close()
	accepted := 0
	for i := 0; i < inboundQueueDepth*2; i++ {
		if d.push([]byte{0x45}) {
			accepted++
		}
	}
	if accepted != inboundQueueDepth {
		t.Fatalf("queue should saturate at %d, accepted %d", inboundQueueDepth, accepted)
	}
	if d.dropped.Load() != int64(inboundQueueDepth) {
		t.Fatalf("every overflow must be counted, got %d", d.dropped.Load())
	}
}

func TestCallbackTUNClosedReadReturnsError(t *testing.T) {
	d := newCallbackTUN(1280, nil)
	d.Close()
	d.Close() // idempotent — stopTunnel may race a failed start
	if _, err := d.Read(make([]byte, 2*tun.ReadPacketSpacing+100), make([]tun.ReadPacket, 1)); err == nil {
		t.Fatal("read on a closed device must error so wireguard-go stops its reader")
	}
	if d.push([]byte{0x45}) {
		t.Fatal("push on a closed device must fail")
	}
}

func TestCallbackTUNIsNotAFakeTun(t *testing.T) {
	// tsd.System sniffs for IsFakeTun() and would silently switch the node to
	// netstack-only (no packet path) if our device grew that method.
	var d any = newCallbackTUN(1280, nil)
	if _, bad := d.(interface{ IsFakeTun() bool }); bad {
		t.Fatal("callbackTUN must not implement IsFakeTun")
	}
}

func TestStatusPayloadEncodesEmptyCollections(t *testing.T) {
	// Swift decodes these non-optionally; nil slices would encode as null.
	b, err := json.Marshal(statusPayload{State: "NoState", SelfIPs: []string{}, ExitNodes: []peerSummary{}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"selfIPs":[]`) || !strings.Contains(s, `"exitNodes":[]`) {
		t.Fatalf("empty collections must encode as [], got %s", s)
	}
}

func TestPrefsPatchOmittedFieldsStayNil(t *testing.T) {
	var p prefsPatch
	if err := json.Unmarshal([]byte(`{"acceptDNS":false}`), &p); err != nil {
		t.Fatal(err)
	}
	if p.AcceptDNS == nil || *p.AcceptDNS {
		t.Fatal("acceptDNS should have decoded as an explicit false")
	}
	if p.AcceptRoutes != nil || p.AdvertiseRoutes != nil || p.ExitNode != nil {
		t.Fatal("absent fields must stay nil so they are left alone")
	}
}

func TestErrorEnvelope(t *testing.T) {
	b, err := json.Marshal(okResponse{Error: &shimError{Kind: "badRequest", Message: "bad"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"error":{"kind":"badRequest","message":"bad"}}` {
		t.Fatalf("error envelope drifted: %s", b)
	}
	b, _ = json.Marshal(okResponse{OK: true})
	if string(b) != `{"ok":true}` {
		t.Fatalf("ok envelope drifted: %s", b)
	}
}

func TestSharingFirstNetworkNeedsReconnect(t *testing.T) {
	var p prefsPatch
	if err := json.Unmarshal([]byte(`{"acceptDNS":true,"advertiseRoutes":["192.168.7.0/24"]}`), &p); err != nil {
		t.Fatal(err)
	}

	// Started without shared networks: nothing forwards, so nothing is advertised.
	// The rest of the same edit still applies.
	mp, needsReconnect, err := maskedPrefs(p, false)
	if err != nil || !needsReconnect {
		t.Fatalf("needsReconnect=%v err=%v", needsReconnect, err)
	}
	if mp.AdvertiseRoutesSet || len(mp.AdvertiseRoutes) != 0 {
		t.Fatalf("advertised a network this session cannot forward: %v", mp.AdvertiseRoutes)
	}
	if !mp.CorpDNSSet || !mp.CorpDNS {
		t.Fatal("the other fields must still apply live")
	}

	// Started with shared networks: a further one is live.
	mp, needsReconnect, err = maskedPrefs(p, true)
	if err != nil || needsReconnect || !mp.AdvertiseRoutesSet || len(mp.AdvertiseRoutes) != 1 {
		t.Fatalf("forwarding session: %+v needsReconnect=%v err=%v", mp, needsReconnect, err)
	}

	// Withdrawing every network is always live.
	none := []string{}
	for _, forwards := range []bool{false, true} {
		mp, needsReconnect, err = maskedPrefs(prefsPatch{AdvertiseRoutes: &none}, forwards)
		if err != nil || needsReconnect || !mp.AdvertiseRoutesSet || len(mp.AdvertiseRoutes) != 0 {
			t.Fatalf("withdraw (forwards=%v): %+v needsReconnect=%v err=%v", forwards, mp, needsReconnect, err)
		}
	}

	bad := []string{"banana"}
	if _, _, err := maskedPrefs(prefsPatch{AdvertiseRoutes: &bad}, false); err == nil {
		t.Fatal("an invalid network must be refused, not deferred")
	}

	b, err := json.Marshal(okResponse{OK: true, NeedsReconnect: true})
	if err != nil || string(b) != `{"ok":true,"needsReconnect":true}` {
		t.Fatalf("reconnect envelope drifted: %s %v", b, err)
	}
}
