// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  SVPTunnelSettings.h
//  Pure decisions about what a server's push does to a tunnel's network settings,
//  shared by OpenVPN3Bridge and OpenConnectBridge and unit-tested from the app
//  (TunnelSettingsRulesTests). Header-only so that the member probes, which link
//  the bridge objects by hand, need no extra object file.
//

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#include <arpa/inet.h>
#include <string.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_OPTIONS(NSUInteger, SVPAddressFamilies) {
    SVPAddressFamilyIPv4 = 1 << 0,
    SVPAddressFamilyIPv6 = 1 << 1,
};

// The interface addresses given to a family that is blocked and was assigned none:
// NetworkExtension installs no route for a family without an address. TEST-NET-1 and
// the ULA OpenVPN documents for this purpose; no packet is ever sent from either.
static NSString *const SVPBlockedIPv4Address = @"192.0.2.2";
static NSString *const SVPBlockedIPv6Address = @"fd15:53b6:dead::2";

/// "address/prefix" as an excluded route. nil for anything malformed and for a prefix
/// of 0: an excluded default route is a bypass of the whole VPN, not an exclusion.
static inline id _Nullable SVPExcludedRoute(NSString *cidr) {
    NSArray<NSString *> *parts = [cidr componentsSeparatedByString:@"/"];
    if (parts.count > 2) return nil;
    NSString *address = parts[0];
    BOOL ipv6 = [address containsString:@":"];
    NSString *suffix = parts.count == 2 ? parts[1] : (ipv6 ? @"128" : @"32");
    struct in6_addr raw;
    if (inet_pton(ipv6 ? AF_INET6 : AF_INET, address.UTF8String, &raw) != 1) return nil;
    if (!ipv6 && [suffix containsString:@"."]) {
        struct in_addr mask;
        if (inet_pton(AF_INET, suffix.UTF8String, &mask) != 1) return nil;
        uint32_t host = ~ntohl(mask.s_addr);
        if (mask.s_addr == 0 || (host & (host + 1)) != 0) return nil;
        return [[NEIPv4Route alloc] initWithDestinationAddress:address subnetMask:suffix];
    }
    if (suffix.length == 0 || suffix.length > 3 ||
        [suffix rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"0123456789"].invertedSet].location != NSNotFound)
        return nil;
    int prefix = suffix.intValue;
    if (prefix < 1 || prefix > (ipv6 ? 128 : 32)) return nil;
    if (ipv6) return [[NEIPv6Route alloc] initWithDestinationAddress:address networkPrefixLength:@(prefix)];
    struct in_addr mask = { .s_addr = htonl(UINT32_MAX << (32 - prefix)) };
    char text[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &mask, text, sizeof(text))) return nil;
    return [[NEIPv4Route alloc] initWithDestinationAddress:address subnetMask:@(text)];
}

/// Whether these routes carry the whole family: a default route, or its two halves.
static inline BOOL SVPCarriesIPv4Default(NSArray<NEIPv4Route *> *_Nullable routes) {
    BOOL low = NO, high = NO;
    for (NEIPv4Route *route in routes) {
        if ([route.destinationSubnetMask isEqualToString:@"0.0.0.0"]) return YES;
        if (![route.destinationSubnetMask isEqualToString:@"128.0.0.0"]) continue;
        if ([route.destinationAddress isEqualToString:@"0.0.0.0"]) low = YES;
        if ([route.destinationAddress isEqualToString:@"128.0.0.0"]) high = YES;
    }
    return low && high;
}
static inline BOOL SVPCarriesIPv6Default(NSArray<NEIPv6Route *> *_Nullable routes) {
    BOOL low = NO, high = NO;
    for (NEIPv6Route *route in routes) {
        if (route.destinationNetworkPrefixLength.intValue == 0) return YES;
        if (route.destinationNetworkPrefixLength.intValue != 1) continue;
        if ([route.destinationAddress isEqualToString:@"::"]) low = YES;
        if ([route.destinationAddress isEqualToString:@"8000::"]) high = YES;
    }
    return low && high;
}

/// Close the families the VPN was told to block (block-ipv4, block-ipv6, "block
/// unused address families", or MDM's ForceKeepInsideVPN).
///
/// - A blocked family with NO assigned address gets a placeholder address and a
///   default route, so its packets enter the tunnel. The caller drops the returned
///   families instead of handing them to an engine that has no address for them.
/// - A blocked family WITH an assigned address is carried, not blocked: that is
///   openvpn3's contract for tun_builder_set_allow_family. Only `keepInside` adds the
///   default route the server left out, so the rest of the family goes to the server
///   rather than around the VPN.
/// - Nothing is captured unless these settings already carry a default route in some
///   family. A split or demoted VPN does not own this Mac's internet traffic, and
///   another VPN may be carrying the family. The return value does not depend on this.
///
/// `excluded` (NEIPv4Route / NEIPv6Route) are carve-outs the caller has already
/// passed through policy; they are applied to a placeholder family only, because an
/// addressed family already has its own.
static inline SVPAddressFamilies SVPApplyFamilyBlocks(NEPacketTunnelNetworkSettings *settings,
                                                      SVPAddressFamilies blocked, BOOL keepInside,
                                                      NSArray *excluded) {
    NEIPv4Settings *v4 = settings.IPv4Settings;
    NEIPv6Settings *v6 = settings.IPv6Settings;
    SVPAddressFamilies dropped = blocked;
    if (v4.addresses.count) dropped &= ~(NSUInteger)SVPAddressFamilyIPv4;
    if (v6.addresses.count) dropped &= ~(NSUInteger)SVPAddressFamilyIPv6;

    BOOL v4Default = SVPCarriesIPv4Default(v4.includedRoutes);
    BOOL v6Default = SVPCarriesIPv6Default(v6.includedRoutes);
    if (!v4Default && !v6Default) return dropped;

    if (dropped & SVPAddressFamilyIPv4) {
        NEIPv4Settings *placeholder = [[NEIPv4Settings alloc] initWithAddresses:@[SVPBlockedIPv4Address]
                                                                    subnetMasks:@[@"255.255.255.255"]];
        placeholder.includedRoutes = @[[NEIPv4Route defaultRoute]];
        placeholder.excludedRoutes = [excluded filteredArrayUsingPredicate:
            [NSPredicate predicateWithBlock:^BOOL(id route, NSDictionary *_Nullable bindings) {
                (void)bindings; return [route isKindOfClass:NEIPv4Route.class];
            }]];
        settings.IPv4Settings = placeholder;
    } else if ((blocked & SVPAddressFamilyIPv4) && keepInside && !v4Default) {
        v4.includedRoutes = [(v4.includedRoutes ?: @[]) arrayByAddingObject:[NEIPv4Route defaultRoute]];
        settings.IPv4Settings = v4;
    }
    if (dropped & SVPAddressFamilyIPv6) {
        NEIPv6Settings *placeholder = [[NEIPv6Settings alloc] initWithAddresses:@[SVPBlockedIPv6Address]
                                                           networkPrefixLengths:@[@128]];
        placeholder.includedRoutes = @[[NEIPv6Route defaultRoute]];
        placeholder.excludedRoutes = [excluded filteredArrayUsingPredicate:
            [NSPredicate predicateWithBlock:^BOOL(id route, NSDictionary *_Nullable bindings) {
                (void)bindings; return [route isKindOfClass:NEIPv6Route.class];
            }]];
        settings.IPv6Settings = placeholder;
    } else if ((blocked & SVPAddressFamilyIPv6) && keepInside && !v6Default) {
        v6.includedRoutes = [(v6.includedRoutes ?: @[]) arrayByAddingObject:[NEIPv6Route defaultRoute]];
        settings.IPv6Settings = v6;
    }
    return dropped;
}

/// Whether a raw IP packet belongs to one of `families`.
static inline BOOL SVPPacketInFamilies(NSData *packet, SVPAddressFamilies families) {
    if (families == 0 || packet.length == 0) return NO;
    uint8_t version = ((const uint8_t *)packet.bytes)[0] >> 4;
    return (version == 4 && (families & SVPAddressFamilyIPv4)) || (version == 6 && (families & SVPAddressFamilyIPv6));
}

/// A gateway's split-exclude list as excluded routes (NEIPv4Route / NEIPv6Route).
///
/// The gateway is honoured as an OpenVPN server's `net_gateway` routes are, with two
/// limits. Under `keepInside` nothing leaves the VPN. And an entry that is malformed,
/// a default route, or half of one is DROPPED: that traffic stays in the tunnel.
/// 0.0.0.0/32 is Cisco's marker for "the client's local network", not a destination;
/// local access is the user's own setting here.
static inline NSArray *SVPGatewayExcludedRoutes(NSArray<NSString *> *entries, BOOL keepInside) {
    NSMutableArray *routes = [NSMutableArray array];
    if (keepInside) return routes;
    for (NSString *entry in entries) {
        id route = SVPExcludedRoute([entry stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]);
        if ([route isKindOfClass:NEIPv4Route.class]) {
            NEIPv4Route *v4 = route;
            if ([v4.destinationSubnetMask isEqualToString:@"128.0.0.0"] ||
                [v4.destinationAddress isEqualToString:@"0.0.0.0"]) continue;
        } else if ([route isKindOfClass:NEIPv6Route.class]) {
            NEIPv6Route *v6 = route;
            if (v6.destinationNetworkPrefixLength.intValue == 1 ||
                [v6.destinationAddress isEqualToString:@"::"]) continue;
        }
        if (route) [routes addObject:route];
    }
    return routes;
}

/// Gateway exclusions, less any range that holds one of the VPN's own DNS servers. A
/// gateway that excludes 10.0.0.0/8 and pushes a resolver inside it contradicts itself:
/// honouring the exclusion would send this VPN's lookups around the tunnel, and
/// NetworkSettingsWriter would then refuse every later DNS or route update.
static inline NSArray *SVPRoutesSparingResolvers(NSArray *routes, NSArray<NSString *> *servers) {
    return [routes filteredArrayUsingPredicate:
        [NSPredicate predicateWithBlock:^BOOL(id route, NSDictionary *_Nullable bindings) {
            (void)bindings;
            BOOL ipv6 = [route isKindOfClass:NEIPv6Route.class];
            int family = ipv6 ? AF_INET6 : AF_INET;
            uint8_t network[16] = {0}, mask[16] = {0};
            NSString *address = ipv6 ? ((NEIPv6Route *)route).destinationAddress
                                     : ((NEIPv4Route *)route).destinationAddress;
            if (inet_pton(family, address.UTF8String, network) != 1) return YES;
            if (ipv6) {
                int prefix = ((NEIPv6Route *)route).destinationNetworkPrefixLength.intValue;
                for (int bit = 0; bit < prefix && bit < 128; bit++) mask[bit / 8] |= (uint8_t)(0x80 >> (bit % 8));
            } else if (inet_pton(AF_INET, ((NEIPv4Route *)route).destinationSubnetMask.UTF8String, mask) != 1) {
                return YES;
            }
            for (NSString *server in servers) {
                uint8_t host[16] = {0};
                if (inet_pton(family, server.UTF8String, host) != 1) continue;
                BOOL inside = YES;
                for (int i = 0; i < (ipv6 ? 16 : 4); i++)
                    if ((host[i] & mask[i]) != (network[i] & mask[i])) { inside = NO; break; }
                if (inside) return NO;
            }
            return YES;
        }]];
}

/// The domains a tunnel that does not own the default route may resolve: the gateway's
/// split-DNS list, then its search domains. Empty means there is nothing safe to scope
/// to. Never contains "", which NetworkExtension reads as "every lookup".
static inline NSArray<NSString *> *SVPGatewayMatchDomains(NSArray<NSString *> *splitDNS,
                                                          NSArray<NSString *> *searchDomains) {
    NSMutableOrderedSet<NSString *> *domains = [NSMutableOrderedSet orderedSet];
    NSMutableCharacterSet *separators = [NSCharacterSet.whitespaceAndNewlineCharacterSet mutableCopy];
    [separators addCharactersInString:@",;"];
    NSCharacterSet *edges = [NSCharacterSet characterSetWithCharactersInString:@"*."];
    for (NSString *entry in splitDNS) {
        for (NSString *part in [entry componentsSeparatedByCharactersInSet:separators]) {
            NSString *domain = [[part stringByTrimmingCharactersInSet:edges] lowercaseString];
            if (domain.length && domain.length <= 253) [domains addObject:domain];
        }
    }
    for (NSString *domain in searchDomains) if (domain.length) [domains addObject:domain];
    return domains.array;
}

NS_ASSUME_NONNULL_END
