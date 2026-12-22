// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
// Stand-ins for the Go netstack and the packet policy. No packets flow in this
// check: it exercises everything BELOW the flow-dial boundary against a real sshd.
#import "stub.h"
#include <stdlib.h>
#include <string.h>

static PXInstanceFlowDialCallback dial_callback;
static uint64_t dial_context;

char *PXCreateInstance(const char *config, uint64_t context, PXInstancePacketCallback packet,
                       PXInstanceStringCallback state, PXInstanceStringCallback line,
                       PXInstanceFlowDialCallback dial) {
    (void)config; (void)packet; (void)state; (void)line;
    dial_context = context;
    dial_callback = dial;
    return strdup("{\"ok\":true,\"handle\":1}");
}
char *PXStopInstance(uint64_t handle) { (void)handle; return strdup("{\"ok\":true}"); }
char *PXStatusInstance(uint64_t handle) { (void)handle; return strdup("{}"); }
int PXPacketInInstance(uint64_t handle, const void *bytes, int length) {
    (void)handle; (void)bytes; return length;
}
void PXFree(char *p) { free(p); }

int harness_dial(const char *host, int port) { return dial_callback(dial_context, host, port); }

// Shared/ compiles whole, and its DNS matcher links the routing core. Nothing here
// resolves a name.
RCDnsPlan *rc_dns_plan_new(void) { return NULL; }
bool rc_dns_plan_add(RCDnsPlan *p, uint16_t i, uint8_t k, const uint8_t *b, uint32_t n) {
    (void)p; (void)i; (void)k; (void)b; (void)n; return false;
}
RCDnsResult rc_dns_match(const RCDnsPlan *p, const uint8_t *b, uint32_t n) {
    (void)p; (void)b; (void)n; return (RCDnsResult){ RC_DNS_UNMATCHED, 0 };
}
void rc_dns_plan_free(RCDnsPlan *p) { (void)p; }

@implementation SVPPacketPolicy
- (instancetype)initWithHandle:(uint64_t)handle { (void)handle; return [super init]; }
- (BOOL)inspectOutbound { return NO; }
- (BOOL)inspectInbound { return NO; }
- (BOOL)observeOutboundBatch:(NSArray<NSData *> *)packets { (void)packets; return YES; }
- (BOOL)observePacket:(const void *)b length:(NSUInteger)l inbound:(BOOL)i { (void)b; (void)l; (void)i; return YES; }
- (BOOL)apply:(void *)b length:(NSUInteger)l inbound:(BOOL)i { (void)b; (void)l; (void)i; return YES; }
- (NSData *)snapshot { return nil; }
- (NSData *)trafficLogSnapshot { return nil; }
- (void)close {}
@end
