// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
// The bridging header for the SSH Network Tunnel engine check. It gives the
// PRODUCTION engine its real C and Objective-C interfaces, and adds one call that
// stands in for the Go netstack: asking the engine to dial a flow.
#import "SSHBridge.h"
#import "SVPPacketPolicy.h"
#import "pxengine.h"
#include "routing_dns.h"

/// Dial one flow through the callback the engine registered. Returns the
/// descriptor Go would have adopted, or a negative refusal code.
int harness_dial(const char *host, int port);
