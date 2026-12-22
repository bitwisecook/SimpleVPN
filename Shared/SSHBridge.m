// Copyright 2026 James Deucker (bitwisecook)
// SPDX-License-Identifier: GPL-3.0-only
//
//  SSHBridge.m
//  libssh wrapper (blocking mode). Single-threaded per session — the Swift
//  engine drives all calls on one serial queue. See SSHBridge.h.
//

#import "SSHBridge.h"
#import <libssh/libssh.h>
#import <libssh/callbacks.h>
#import <os/log.h>
#import <os/lock.h>
#include <fcntl.h>
#include <poll.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <string.h>
#include <unistd.h>

// tun@openssh.com channel open — compiled into the vendored library by
// Tools/build-libssh-xcframework.sh (libssh's own channel_open is static, so
// the wrapper lives inside channels.c where it can reach it).
extern int libsshx_channel_open_tun(ssh_channel channel,
                                    uint32_t tun_mode,
                                    uint32_t remote_unit);

// Session keepalive ("keepalive@openssh.com" global request) — same story: libssh's
// own ssh_send_keepalive() is in src/server.c, which this build does not compile
// (WITH_SERVER=OFF), and ssh_global_request() is not public API. The wrapper is
// compiled into the vendored library by Tools/build-libssh-xcframework.sh.
extern int libsshx_channel_write_tun(ssh_channel channel, const void *data, uint32_t len);
extern int libsshx_send_keepalive(ssh_session session);

/// Intervals of total silence before a server is dead: OpenSSH's ServerAliveCountMax.
static const int kUnansweredKeepaliveLimit = 3;

static NSErrorDomain const kSSHErrorDomain = @"SSHBridge";
static os_log_t gSSHLog(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ log = os_log_create("com.bragi0.SimpleVPN", "libssh"); });
    return log;
}

/// libssh's own account of the handshake, key exchange and auth negotiation.
///
/// Without this, an SSH tunnel that fails to come up leaves NOTHING in a diagnostics
/// bundle from the library that actually failed — the app can only report "the SSH
/// handshake failed", which is a symptom, not a cause. Unlike libssh2 (which compiled
/// tracing out unless the build defined ENABLE_DEBUG_LOGGING), libssh always ships its
/// logging; the level below decides what it says.
///
/// The level is chosen deliberately: SSH_LOG_PROTOCOL gives the negotiation story —
/// kex and cipher chosen, which auth methods were offered and tried, channel
/// open/close — with no payload. SSH_LOG_PACKET and up emit per-packet byte-level
/// detail, which is both enormous and the channel most likely to carry fragments of
/// authentication material into a log the user may share.
///
/// Logged at DEFAULT level, not debug: os_log discards debug messages rather than
/// persisting them, which would make the trace unavailable after the fact — the exact
/// trap that had been hiding the OpenVPN handshake.
static void ssh_trace(int priority, const char *function,
                      const char *buffer, void *userdata) {
    (void)priority; (void)function; (void)userdata;
    if (!buffer || buffer[0] == '\0') return;
    os_log(gSSHLog(), "%{public}s", buffer);
}

static NSError *sshErr(NSString *m) {
    return [NSError errorWithDomain:kSSHErrorDomain code:SSHBridgeErrorGeneric
                           userInfo:@{ NSLocalizedDescriptionKey: m }];
}

/// Same, with a `SSHBridgeErrorCode` the caller can branch on — used by agent
/// sign-in, whose three failure modes need three different pieces of advice.
static NSError *sshErrCode(NSString *m, SSHBridgeErrorCode code) {
    return [NSError errorWithDomain:kSSHErrorDomain code:code
                           userInfo:@{ NSLocalizedDescriptionKey: m }];
}

/// Fixed user-facing sentence + libssh's own reason in parentheses. The
/// library's strings are terse and occasionally quote the server, so they only
/// ever reach a step's evidence, where the redactor sees them first.
static NSError *sshErrDetail(NSString *m, ssh_session session) {
    const char *detail = session ? ssh_get_error(session) : NULL;
    if (detail && detail[0] != '\0') {
        return sshErr([NSString stringWithFormat:@"%@ (%s)", m, detail]);
    }
    return sshErr(m);
}

// Compare only the hex tail after any "sha256:"/"pin-sha256:" prefix, lowercased,
// as exact equality (a suffix compare would let a truncated pin match).
static NSString *hexTail(NSString *s) {
    NSRange c = [s rangeOfString:@":" options:NSBackwardsSearch];
    return [(c.location == NSNotFound ? s : [s substringFromIndex:c.location + 1]) lowercaseString];
}

@interface SSHChannel ()
@property (assign) ssh_channel chan;
@property (nonatomic, copy) void (^tunReceiver)(NSData *);
@property (nonatomic) int tunMTU;
- (instancetype)initOpening:(ssh_channel)c;
- (BOOL)answered;
- (void)openSettled;
- (void)discard;
- (BOOL)installTunReceiver:(void (^)(NSData *))receiver mtu:(int)mtu;
@end

// OpenSSH port-net.c uses the OpenBSD wire family numbers on every platform.
static uint32_t tunFamily(const uint8_t *p, size_t n) {
    if (n >= 20 && p[0] >> 4 == 4) {
        size_t h = 4 * (p[0] & 15);
        return h >= 20 && h <= n && (((size_t)p[2] << 8) | p[3]) == n ? 2 : 0;
    }
    if (n >= 40 && p[0] >> 4 == 6 && (((size_t)p[4] << 8) | p[5]) == n - 40) return 24;
    return 0;
}
static int tunIncoming(ssh_session session, ssh_channel channel, void *bytes, uint32_t len, int extended, void *context) {
    SSHChannel *owner = (__bridge SSHChannel *)context;
    const uint8_t *raw = bytes;
    // Consume every complete SSH message, including malformed frames. Leaving a
    // suffix in libssh's channel buffer would coalesce it with the next datagram.
    if (!extended && len > 4 && len - 4 <= owner.tunMTU) {
        uint32_t wire;
        memcpy(&wire, raw, 4);
        uint32_t family = tunFamily(raw + 4, len - 4);
        if (family && family == ntohl(wire)) owner.tunReceiver([NSData dataWithBytes:raw + 4 length:len - 4]);
    }
    return (int)len;
}
// The answer to a channel open. It arrives inside whichever libssh call happens to
// parse the packet, so this only records it; the session acts on it afterwards.
static void channelAnswered(ssh_session session, ssh_channel channel, bool success, void *context);

@implementation SSHChannel {
    struct ssh_channel_callbacks_struct _tunCallbacks;
    struct ssh_channel_callbacks_struct _openCallbacks;
    SSHChannelOpenState _answer;
    BOOL _abandoned;    // closed by its owner before the server answered
}
- (instancetype)initOpening:(ssh_channel)c {
    if ((self = [self initWithChannel:c])) {
        _answer = SSHChannelOpenStateOpening;
        _openCallbacks.userdata = (__bridge void *)self;
        _openCallbacks.channel_open_response_function = channelAnswered;
        ssh_callbacks_init(&_openCallbacks);
        ssh_set_channel_callbacks(c, &_openCallbacks);
    }
    return self;
}
static void channelAnswered(ssh_session session, ssh_channel channel, bool success, void *context) {
    (void)session; (void)channel;
    SSHChannel *owner = (__bridge SSHChannel *)context;
    owner->_answer = success ? SSHChannelOpenStateOpen : SSHChannelOpenStateFailed;
}
- (SSHChannelOpenState)openState {
    return _chan && !_abandoned ? _answer : SSHChannelOpenStateFailed;
}
- (BOOL)answered { return _answer != SSHChannelOpenStateOpening; }
/// The server has answered: libssh must not keep a pointer to this object, whose
/// owner may now drop it at any time. Never called from inside the callback, which
/// runs while libssh is walking the list this removes from.
- (void)openSettled {
    if (_chan) ssh_remove_channel_callbacks(_chan, &_openCallbacks);
    if (_abandoned) {
        _abandoned = NO;
        [self close];
    }
}
/// Free the channel with no goodbye, because the session is going away.
- (void)discard {
    if (_chan) { ssh_channel_free(_chan); _chan = NULL; }
}
- (BOOL)installTunReceiver:(void (^)(NSData *))receiver mtu:(int)mtu {
    _tunReceiver = [receiver copy];
    _tunMTU = mtu;
    _tunCallbacks.userdata = (__bridge void *)self;
    _tunCallbacks.channel_data_function = tunIncoming;
    ssh_callbacks_init(&_tunCallbacks);
    return ssh_set_channel_callbacks(_chan, &_tunCallbacks) == SSH_OK;
}
- (NSInteger)writeTunPacket:(NSData *)packet {
    if (!_chan || !_tunReceiver || packet.length > (NSUInteger)_tunMTU || packet.length > 9000) return -1;
    uint32_t family = tunFamily(packet.bytes, packet.length);
    if (!family) return -1;
    uint8_t frame[9004];
    family = htonl(family);
    memcpy(frame, &family, 4);
    memcpy(frame + 4, packet.bytes, packet.length);
    int rc = libsshx_channel_write_tun(_chan, frame, (uint32_t)packet.length + 4);
    return rc > 0 ? 1 : rc;
}
- (instancetype)initWithChannel:(ssh_channel)c {
    if ((self = [super init])) { _chan = c; _answer = SSHChannelOpenStateOpen; }
    return self;
}
- (NSInteger)read:(void *)buffer maxLength:(NSInteger)len {
    if (self.openState != SSHChannelOpenStateOpen) return -1;
    // Contract: >0 data, 0 when nothing is buffered yet (would-block), 0 at EOF
    // (isEOF turns true), negative on hard error. SSH_EOF maps to the EOF case.
    int n = ssh_channel_read_nonblocking(_chan, buffer, (uint32_t)len, 0);
    if (n == SSH_EOF) return 0;
    if (n == SSH_AGAIN) return 0;
    return n;   // >0 data, 0 nothing yet, SSH_ERROR(-1) hard error
}
- (NSInteger)write:(const void *)buffer length:(NSInteger)len {
    if (self.openState != SSHChannelOpenStateOpen) return -1;
    int n = ssh_channel_write(_chan, buffer, (uint32_t)len);
    return n == SSH_AGAIN ? 0 : n;
}
- (BOOL)isEOF { return _chan ? (ssh_channel_is_eof(_chan) != 0) : YES; }
- (BOOL)isClosed { return _chan == NULL || _abandoned; }
- (BOOL)sendEOF {
    if (self.openState != SSHChannelOpenStateOpen) return NO;
    // SSH_AGAIN is possible in the session's non-blocking data mode: the EOF
    // message didn't fit in the outgoing buffer yet. Reported as NO (retryable)
    // rather than swallowed, because a channel that silently never sends EOF is a
    // flow that hangs waiting for an answer the server will not start writing.
    return ssh_channel_send_eof(_chan) == SSH_OK;
}
- (void)close {
    if (!_chan) return;
    if (_answer == SSHChannelOpenStateOpening) {
        // The session holds this object until the server answers (settleOpens).
        _abandoned = YES;
        return;
    }
    // A refused channel has no number at the server to close.
    if (_answer == SSHChannelOpenStateOpen) ssh_channel_close(_chan);
    ssh_channel_free(_chan);
    _chan = NULL;
}
- (void)dealloc {
    // Do NOT touch libssh here: dealloc runs on whatever thread releases the last
    // reference (typically an NWConnection callback thread), and libssh session
    // state is single-threaded. The engine closes every channel explicitly on the
    // session queue; any channel still open at dealloc is reclaimed by
    // ssh_free at teardown. Freeing here would be a cross-thread UAF.
    if (_chan) { /* leaked to session teardown on purpose — safety over the leak */ }
}
@end

// A shared packet interface can own the default route. Pin the carrier before
// connect, and allow only an already-resolved numeric endpoint. A new physical
// interface requires a new session and host-key verification.
static int scopedCarrier(NSString *host, int port, unsigned int index, int timeout) {
    struct addrinfo hints = { .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV, .ai_socktype = SOCK_STREAM };
    struct addrinfo *addresses = NULL;
    if (getaddrinfo(host.UTF8String, [@(port).stringValue UTF8String], &hints, &addresses) != 0) return -1;
    int fd = socket(addresses->ai_family, SOCK_STREAM, 0);
    if (fd >= 0) {
        BOOL v6 = addresses->ai_family == AF_INET6;
        int flags = fcntl(fd, F_GETFL);
        BOOL ready = flags >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
            setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_BOUND_IF : IP_BOUND_IF, &index, sizeof(index)) == 0 &&
            fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
        if (ready && connect(fd, addresses->ai_addr, addresses->ai_addrlen) < 0) {
            struct pollfd wait = { .fd = fd, .events = POLLOUT };
            int error = 0;
            socklen_t size = sizeof(error);
            ready = errno == EINPROGRESS && poll(&wait, 1, MAX(1, MIN(timeout, 120)) * 1000) > 0 &&
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0;
        }
        if (!ready || fcntl(fd, F_SETFL, flags) != 0) { close(fd); fd = -1; }
    }
    freeaddrinfo(addresses);
    return fd;
}

@implementation SSHSession {
    ssh_session _session;
    int _scopedCarrier;  // libssh caller owns sockets supplied via SSH_OPTIONS_FD
    ssh_key _hostKey;       // the server's public key, held for type/length/TOFU
    ssh_event _event;       // lazily created, session-lifetime poll set (see waitForActivity)
    int _wakePipe[2];       // self-pipe in that poll set, so the wait is interruptible
    // Guards the WRITE end of that pipe only. `wakeActivityWait` is the one method
    // callable off the session queue, and `disconnect` closes the fd from the
    // queue: without this, a wake racing a teardown writes its byte into whatever
    // fd number the kernel has since handed out — silently injecting a byte into
    // an unrelated socket, which is far worse than a missed wake.
    os_unfair_lock _wakeLock;
    NSString *_fp;
    NSString *_host;
    int _port;
    BOOL _acceptedNewHostKey;
    // Weak wrappers: callers own their flows, while the session must invalidate
    // every surviving wrapper before ssh_free reclaims its channel pointers.
    NSHashTable<SSHChannel *> *_channels;
    SSHChannel *_tun; // libssh retains the callback pointer until channel teardown
    // Channels the server hasn't answered for. STRONG: libssh holds a callback
    // pointer to each, and one its owner gave up on must still be closed if the
    // answer turns out to be yes.
    NSMutableSet<SSHChannel *> *_opening;
    // libssh counts every packet on the session here.
    struct ssh_counter_struct _packets;
    NSMutableData *_pollSet;
    uint64_t _sweptPackets;       // in_packets when the last wait returned
    uint64_t _keepaliveMark;      // in_packets when the last keepalive went out
    BOOL _keepaliveOutstanding;
    int _unansweredKeepalives;
}

+ (void)initialize {
    if (self == [SSHSession class]) {
        ssh_init();
        // Trace is global in libssh (per-session callbacks exist but the level
        // is process-wide); install it before any session so key exchange and
        // auth negotiation are captured — that's where SSH tunnels actually fail.
        ssh_set_log_callback(ssh_trace);
        ssh_set_log_level(SSH_LOG_PROTOCOL);
    }
}

- (instancetype)init {
    if ((self = [super init])) {
        // MUST be explicit: ivars zero-initialise, and fd 0 is stdin — a
        // `_wakePipe[1] >= 0` guard would then happily write to it.
        _scopedCarrier = -1;
        _wakePipe[0] = -1;
        _wakePipe[1] = -1;
        _wakeLock = OS_UNFAIR_LOCK_INIT;
        _channels = [NSHashTable weakObjectsHashTable];
        _opening = [NSMutableSet set];
    }
    return self;
}

- (BOOL)connectToHost:(NSString *)host port:(int)port timeout:(int)seconds error:(NSError **)error {
    return [self connectToHost:host port:port timeout:seconds kexAlgorithms:nil
                   compression:NO error:error];
}

- (BOOL)connectToHost:(NSString *)host port:(int)port timeout:(int)seconds
        kexAlgorithms:(NSString *)kexAlgorithms error:(NSError **)error {
    return [self connectToHost:host port:port timeout:seconds kexAlgorithms:kexAlgorithms
                   compression:NO error:error];
}

- (BOOL)connectToHost:(NSString *)host port:(int)port timeout:(int)seconds
        kexAlgorithms:(NSString *)kexAlgorithms compression:(BOOL)compression
                error:(NSError **)error {
    _session = ssh_new();
    if (!_session) { if (error) *error = sshErr(@"Couldn't initialise the SSH session."); return NO; }
    _host = [host copy];
    _port = port;
    ssh_set_counters(_session, NULL, &_packets);

    unsigned int p = (unsigned int)port;
    long tmo = (long)seconds;
    // No implicit configuration: libssh would otherwise read ~/.ssh/ssh_config
    // and /etc/ssh/ssh_config at connect (ProxyJump and friends). The app's
    // importer is the only thing that reads OpenSSH config; the engine connects
    // to exactly what it was told. (The vendored build also compiles the
    // ProxyCommand exec paths out entirely — WITH_EXEC=OFF.)
    bool no = false;
    ssh_options_set(_session, SSH_OPTIONS_PROCESS_CONFIG, &no);
    // Neutralise the default known-hosts files too; the check/verify calls set
    // the caller's path explicitly (nil means "consult nothing").
    ssh_options_set(_session, SSH_OPTIONS_KNOWNHOSTS, "/dev/null");
    ssh_options_set(_session, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null");
    ssh_options_set(_session, SSH_OPTIONS_HOST, host.UTF8String);
    ssh_options_set(_session, SSH_OPTIONS_PORT, &p);
    ssh_options_set(_session, SSH_OPTIONS_TIMEOUT, &tmo);   // connect + blocking calls
    // Key-exchange preference (OpenSSH KexAlgorithms syntax). A list libssh
    // rejects fails HERE, loudly — never a silent fall-through to defaults.
    if (kexAlgorithms.length) {
        if (ssh_options_set(_session, SSH_OPTIONS_KEY_EXCHANGE,
                            kexAlgorithms.UTF8String) != SSH_OK) {
            if (error) *error = sshErrDetail(@"The key-exchange list wasn't accepted.", _session);
            return NO;
        }
    }
    // Compression (ssh -C). Negotiated at kex, so it must be set before connect.
    // "yes" asks for zlib in both directions; libssh falls back to no compression
    // if the server doesn't offer it, which is exactly ssh(1)'s behaviour.
    if (compression) {
        if (ssh_options_set(_session, SSH_OPTIONS_COMPRESSION, "yes") != SSH_OK) {
            if (error) *error = sshErrDetail(@"Compression couldn't be enabled.", _session);
            return NO;
        }
    }

    ssh_set_blocking(_session, 1);
    if (self.physicalInterfaceIndex != 0) {
        _scopedCarrier = scopedCarrier(host, port, self.physicalInterfaceIndex, seconds);
        if (_scopedCarrier < 0 || ssh_options_set(_session, SSH_OPTIONS_FD, &_scopedCarrier) != SSH_OK) {
            if (error) *error = sshErr(@"The SSH server could not be reached on the selected physical interface.");
            return NO;
        }
    }
    if (ssh_connect(_session) != SSH_OK) {
        if (error) *error = sshErrDetail(@"The SSH handshake failed.", _session);
        return NO;
    }

    ssh_key key = NULL;
    if (ssh_get_server_publickey(_session, &key) == SSH_OK && key) {
        _hostKey = key;
        unsigned char *hash = NULL; size_t hlen = 0;
        if (ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &hlen) == 0 && hash) {
            NSMutableString *fp = [NSMutableString string];
            for (size_t i = 0; i < hlen; i++) [fp appendFormat:@"%02x", hash[i]];
            _fp = fp;
            ssh_clean_pubkey_hash(&hash);
        }
    }
    return YES;
}

- (NSString *)hostKeyFingerprintSHA256 { return _fp; }

- (NSString *)hostKeyType {
    if (!_hostKey) return nil;
    const char *name = ssh_key_type_to_char(ssh_key_type(_hostKey));
    return name ? @(name) : nil;
}

- (NSData *)hostKeyBlob {
    if (!_hostKey) return nil;
    char *b64 = NULL;
    if (ssh_pki_export_pubkey_base64(_hostKey, &b64) != SSH_OK || !b64) return nil;
    NSData *blob = [[NSData alloc] initWithBase64EncodedString:@(b64) options:0];
    ssh_string_free_char(b64);
    return blob;
}

- (NSInteger)hostKeyLength {
    return (NSInteger)[self hostKeyBlob].length;
}

- (NSInteger)hostKeyRSABits {
    NSData *blob = [self hostKeyBlob];
    return blob ? [SSHSession rsaBitsInKeyBlob:blob] : 0;
}

+ (NSInteger)rsaBitsInKeyBlob:(NSData *)blob {
    const uint8_t *cursor = blob.bytes;
    NSUInteger remaining = blob.length;
    // RFC 4253 encodes an RSA key as three length-prefixed fields: name,
    // exponent and modulus. Ignore the mpint's leading sign byte.
    uint32_t length = 0;
    for (int field = 0; field < 3; field++) {
        if (remaining < 4) return 0;
        length = ((uint32_t)cursor[0] << 24) | ((uint32_t)cursor[1] << 16) |
                 ((uint32_t)cursor[2] << 8) | cursor[3];
        cursor += 4;
        remaining -= 4;
        if (length > remaining) return 0;
        if (field == 0 && (length != 7 || memcmp(cursor, "ssh-rsa", 7) != 0)) return 0;
        if (field < 2) {
            cursor += length;
            remaining -= length;
        }
    }
    while (length && *cursor == 0) {
        cursor++;
        length--;
    }
    if (!length) return 0;
    return (NSInteger)(length - 1) * 8 + (32 - __builtin_clz((unsigned int)*cursor));
}

- (NSDictionary<NSString *, NSString *> *)negotiatedMethods {
    if (!_session) return @{};
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    const char *kex = ssh_get_kex_algo(_session);
    if (kex) out[@"kex"] = @(kex);
    NSString *hostkey = [self hostKeyType];
    if (hostkey) out[@"hostkey"] = hostkey;
    const char *cipher = ssh_get_cipher_out(_session);     // client→server, like _CS
    if (cipher) out[@"cipher"] = @(cipher);
    const char *mac = ssh_get_hmac_out(_session);          // NULL for AEAD ciphers
    if (mac) out[@"mac"] = @(mac);
    return out;
}

/// Point the session at the caller's known_hosts (nil = consult nothing).
/// libssh reads the file lazily at check time, so this can differ per call.
- (void)useKnownHosts:(NSString *)knownHostsPath {
    const char *path = knownHostsPath.length ? knownHostsPath.UTF8String : "/dev/null";
    ssh_options_set(_session, SSH_OPTIONS_KNOWNHOSTS, path);
}

- (SSHHostKeyStatus)checkHostKeyWithKnownHosts:(NSString *)knownHostsPath
                                           pin:(NSString *)pinSHA256 {
    if (!_session) return SSHHostKeyStatusUnavailable;

    if (pinSHA256.length) {
        if (!_fp.length) return SSHHostKeyStatusUnavailable;
        return [hexTail(_fp) isEqualToString:hexTail(pinSHA256)]
            ? SSHHostKeyStatusMatch : SSHHostKeyStatusMismatch;
    }

    if (!_hostKey) return SSHHostKeyStatusUnavailable;
    [self useKnownHosts:knownHostsPath];
    // ssh_session_is_known_server only READS — the write is a separate call
    // (ssh_session_update_known_hosts) that this method never makes: see
    // SSHHostKeyStatus for why the probe must be able to ask without pinning.
    switch (ssh_session_is_known_server(_session)) {
        case SSH_KNOWN_HOSTS_OK:        return SSHHostKeyStatusMatch;
        case SSH_KNOWN_HOSTS_CHANGED:   return SSHHostKeyStatusMismatch;
        // OTHER = the host is on record but with a different key TYPE. The
        // recorded key can't vouch for this one, so it reports as a mismatch —
        // same hard stop OpenSSH makes.
        case SSH_KNOWN_HOSTS_OTHER:     return SSHHostKeyStatusMismatch;
        case SSH_KNOWN_HOSTS_NOT_FOUND: return SSHHostKeyStatusNotFound;   // no file
        case SSH_KNOWN_HOSTS_UNKNOWN:   return SSHHostKeyStatusNotFound;   // not in file
        case SSH_KNOWN_HOSTS_ERROR:
        default:                        return SSHHostKeyStatusUnavailable;
    }
}

- (NSArray<NSString *> *)authMethodsForUser:(NSString *)user error:(NSError **)error {
    if (!_session) {
        if (error) *error = sshErr(@"No SSH session to ask.");
        return nil;
    }
    // The standard "none" request every SSH client sends before choosing a
    // method; it submits no credential.
    int rc = ssh_userauth_none(_session, user.UTF8String);
    if (rc == SSH_AUTH_SUCCESS) return @[];   // open server — worth reporting as such
    if (rc == SSH_AUTH_ERROR) {
        if (error) *error = sshErrDetail(@"The server didn't say how it wants you to sign in.", _session);
        return nil;
    }
    int list = ssh_userauth_list(_session, user.UTF8String);
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    struct { unsigned int bit; NSString *name; } methods[] = {
        { SSH_AUTH_METHOD_PUBLICKEY,    @"publickey" },
        { SSH_AUTH_METHOD_GSSAPI_MIC,   @"gssapi-with-mic" },
        { SSH_AUTH_METHOD_GSSAPI_KEYEX, @"gssapi-keyex" },
        { SSH_AUTH_METHOD_PASSWORD,     @"password" },
        { SSH_AUTH_METHOD_INTERACTIVE,  @"keyboard-interactive" },
        { SSH_AUTH_METHOD_HOSTBASED,    @"hostbased" },
    };
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        if ((unsigned int)list & methods[i].bit) [out addObject:methods[i].name];
    }
    if (out.count == 0) {
        if (error) *error = sshErr(@"The server didn't say how it wants you to sign in.");
        return nil;
    }
    return out;
}

- (BOOL)verifyHostKeyWithKnownHosts:(NSString *)knownHostsPath
                                pin:(NSString *)pinSHA256
                             strict:(NSString *)strict
                              error:(NSError **)error {
    if (!_session) { if (error) *error = sshErr(@"No SSH session to verify."); return NO; }
    _acceptedNewHostKey = NO;

    // Pin takes precedence: exact SHA-256 match or nothing.
    if (pinSHA256.length) {
        if (_fp.length && [hexTail(_fp) isEqualToString:hexTail(pinSHA256)]) return YES;
        if (error) *error = sshErr(@"The SSH server's host key doesn't match the pinned fingerprint.");
        return NO;
    }

    // Otherwise consult OpenSSH known_hosts.
    if (!_hostKey) { if (error) *error = sshErr(@"The SSH server didn't present a host key."); return NO; }
    [self useKnownHosts:knownHostsPath];

    BOOL trusted = NO;
    NSString *why = nil;
    switch (ssh_session_is_known_server(_session)) {
        case SSH_KNOWN_HOSTS_OK:
            trusted = YES;
            break;
        case SSH_KNOWN_HOSTS_CHANGED:
        case SSH_KNOWN_HOSTS_OTHER:
            // A CHANGED key is always refused, regardless of strictness — this is
            // the exact signature of a MITM. (OTHER — same host, different key
            // type — gets the same treatment; the recorded key can't vouch here.)
            why = @"The SSH server's host key has CHANGED since last time — refusing to connect (possible interception).";
            break;
        case SSH_KNOWN_HOSTS_NOT_FOUND:   // no known_hosts file at all
        case SSH_KNOWN_HOSTS_UNKNOWN:     // file exists, host not in it
            if ([strict isEqualToString:@"yes"]) {
                why = [NSString stringWithFormat:
                       @"The SSH server's host key is not in known_hosts (StrictHostKeyChecking=yes). It offered %@ SHA256:%@.",
                       [self hostKeyType] ?: @"a key", _fp ?: @"(unavailable)"];
            } else {
                // accept-new / no: trust on first use and record it. The caller
                // reads `acceptedNewHostKey` + the fingerprint to surface what
                // was just trusted — TOFU must never be silent.
                if (knownHostsPath.length) {
                    // Pre-create the file 0600 so libssh's append (mode "a",
                    // umask-default 0644) never widens a fresh known_hosts.
                    int fd = open(knownHostsPath.UTF8String,
                                  O_WRONLY | O_APPEND | O_CREAT, 0600);
                    if (fd >= 0) close(fd);
                    // APPENDS one OpenSSH-format line (non-standard ports as
                    // "[host]:port", same as OpenSSH) — never rewrites the file,
                    // so comments and @cert-authority/@revoked markers survive.
                    ssh_session_update_known_hosts(_session);
                }
                _acceptedNewHostKey = YES;
                trusted = YES;
            }
            break;
        case SSH_KNOWN_HOSTS_ERROR:
        default:
            why = @"The SSH server's host key couldn't be verified.";
            break;
    }
    if (!trusted && error) *error = sshErr(why ?: @"The SSH server's host key couldn't be verified.");
    return trusted;
}

- (void)enterDataMode {
    if (!_session) return;
    ssh_set_blocking(_session, 0);
    _sweptPackets = _packets.in_packets;   // the handshake's own packets are old news
}

- (BOOL)authPasswordForUser:(NSString *)user password:(NSString *)password error:(NSError **)error {
    if (ssh_userauth_password(_session, user.UTF8String, password.UTF8String) != SSH_AUTH_SUCCESS) {
        if (error) *error = sshErr(@"SSH password authentication was rejected."); return NO;
    }
    return YES;
}

- (BOOL)authKeyForUser:(NSString *)user privateKeyPath:(NSString *)keyPath
            passphrase:(NSString *)passphrase error:(NSError **)error {
    return [self authKeyForUser:user privateKeyPath:keyPath certificatePath:nil
                     passphrase:passphrase error:error];
}

- (BOOL)authKeyForUser:(NSString *)user privateKeyPath:(NSString *)keyPath
       certificatePath:(NSString *)certificatePath
            passphrase:(NSString *)passphrase error:(NSError **)error {
    NSString *path = keyPath.stringByExpandingTildeInPath;
    ssh_key key = NULL;
    // libssh derives the public half from the private key — no .pub file needed.
    if (ssh_pki_import_privkey_file(path.UTF8String,
                                    passphrase.length ? passphrase.UTF8String : NULL,
                                    NULL, NULL, &key) != SSH_OK || !key) {
        if (error) *error = sshErr(@"Couldn't read the SSH private key (wrong passphrase, or an unsupported format).");
        return NO;
    }
    // OpenSSH certificate sign-in: graft the …-cert.pub onto the private key so
    // the userauth request presents the CA-signed certificate, not the bare key.
    if (certificatePath.length) {
        ssh_key cert = NULL;
        if (ssh_pki_import_cert_file(certificatePath.stringByExpandingTildeInPath.UTF8String,
                                     &cert) != SSH_OK || !cert) {
            ssh_key_free(key);
            if (error) *error = sshErr(@"Couldn't read the SSH certificate file (expected an OpenSSH …-cert.pub).");
            return NO;
        }
        int copied = ssh_pki_copy_cert_to_privkey(cert, key);
        ssh_key_free(cert);
        if (copied != SSH_OK) {
            ssh_key_free(key);
            if (error) *error = sshErr(@"The SSH certificate doesn't go with that private key.");
            return NO;
        }
    }
    int rc = ssh_userauth_publickey(_session, user.UTF8String, key);
    ssh_key_free(key);
    if (rc != SSH_AUTH_SUCCESS) {
        if (error) *error = sshErr(certificatePath.length
            ? @"SSH certificate authentication was rejected."
            : @"SSH key authentication was rejected.");
        return NO;
    }
    return YES;
}

- (BOOL)authKeyForUser:(NSString *)user
         privateKeyPEM:(NSString *)privateKeyPEM
        certificatePEM:(NSString *)certificatePEM
            passphrase:(NSString *)passphrase
                 error:(NSError **)error {
    if (!_session) { if (error) *error = sshErr(@"No SSH session to sign in to."); return NO; }
    if (privateKeyPEM.length == 0) {
        if (error) *error = sshErr(@"No SSH private key was provided.");
        return NO;
    }
    // A MUTABLE C copy, so the key text can be wiped before this returns. An
    // NSString's own bytes are not ours to scrub, and this is the one credential
    // whose lifetime is worth spending five lines on.
    NSMutableData *pem = [NSMutableData dataWithBytes:privateKeyPEM.UTF8String
                                              length:strlen(privateKeyPEM.UTF8String) + 1];
    ssh_key key = NULL;
    int rc = ssh_pki_import_privkey_base64((const char *)pem.mutableBytes,
                                           passphrase.length ? passphrase.UTF8String : NULL,
                                           NULL, NULL, &key);
    memset(pem.mutableBytes, 0, pem.length);
    if (rc != SSH_OK || !key) {
        if (error) *error = sshErr(@"Couldn't read the SSH private key (wrong passphrase, or an unsupported format).");
        return NO;
    }
    // OpenSSH certificate sign-in from the certificate's own text, same graft as
    // the file-based path. Unlike the FILE call, ssh_pki_import_cert_base64 wants
    // the blob and its type SEPARATELY, so the …-cert.pub line has to be split
    // here: "<type> <base64> [comment]".
    if (certificatePEM.length) {
        NSArray<NSString *> *fields = [[certificatePEM stringByTrimmingCharactersInSet:
                                        NSCharacterSet.whitespaceAndNewlineCharacterSet]
                                       componentsSeparatedByCharactersInSet:
                                        NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSMutableArray<NSString *> *parts = [NSMutableArray array];
        for (NSString *f in fields) { if (f.length) [parts addObject:f]; }
        enum ssh_keytypes_e certType = parts.count >= 2
            ? ssh_key_type_from_name(parts[0].UTF8String) : SSH_KEYTYPE_UNKNOWN;
        ssh_key cert = NULL;
        if (certType == SSH_KEYTYPE_UNKNOWN ||
            ssh_pki_import_cert_base64(parts[1].UTF8String, certType, &cert) != SSH_OK || !cert) {
            ssh_key_free(key);
            if (error) *error = sshErr(@"Couldn't read the SSH certificate (expected the contents of an OpenSSH …-cert.pub line).");
            return NO;
        }
        int copied = ssh_pki_copy_cert_to_privkey(cert, key);
        ssh_key_free(cert);
        if (copied != SSH_OK) {
            ssh_key_free(key);
            if (error) *error = sshErr(@"The SSH certificate doesn't go with that private key.");
            return NO;
        }
    }
    int auth = ssh_userauth_publickey(_session, user.UTF8String, key);
    ssh_key_free(key);
    if (auth != SSH_AUTH_SUCCESS) {
        if (error) *error = sshErr(certificatePEM.length
            ? @"SSH certificate authentication was rejected."
            : @"SSH key authentication was rejected.");
        return NO;
    }
    return YES;
}

- (BOOL)useAgentSocketPath:(NSString *)path error:(NSError **)error {
    if (!_session) { if (error) *error = sshErr(@"No SSH session to configure."); return NO; }
    NSString *trimmed = [path stringByTrimmingCharactersInSet:
                         NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmed.length == 0) {
        // libssh rejects "" outright (options.c), and a blank path in a config
        // means "use the default", which is the CALLER's decision to make — it
        // must not arrive here as an empty string and be read as an error.
        if (error) *error = sshErr(@"No SSH agent socket path was provided.");
        return NO;
    }
    if (ssh_options_set(_session, SSH_OPTIONS_IDENTITY_AGENT, trimmed.UTF8String) < 0) {
        if (error) *error = sshErrDetail(@"That SSH agent socket path couldn't be used.", _session);
        return NO;
    }
    return YES;
}

- (BOOL)useAgentSocketDescriptor:(int)descriptor error:(NSError **)error {
    if (!_session || descriptor < 0 || ssh_set_agent_socket(_session, descriptor) != SSH_OK) {
        if (descriptor >= 0) close(descriptor);
        if (error) *error = sshErr(@"The signing broker socket could not be used.");
        return NO;
    }
    return YES;
}

- (BOOL)authAgentForUser:(NSString *)user error:(NSError **)error {
    if (!_session) { if (error) *error = sshErr(@"No SSH session to sign in to."); return NO; }
    // libssh contacts the agent itself (SSH_OPTIONS_IDENTITY_AGENT if set,
    // otherwise SSH_AUTH_SOCK) and offers each identity in turn. The private key
    // stays in the agent throughout; only signatures cross.
    int rc = ssh_userauth_agent(_session, user.UTF8String);
    if (rc == SSH_AUTH_SUCCESS) return YES;
    switch (rc) {
        case SSH_AUTH_PARTIAL:
            // A key WAS accepted and the server wants another factor as well.
            if (error) *error = sshErrCode(
                @"The SSH agent's key was accepted, but the server wants another sign-in step as well.",
                SSHBridgeErrorAgentPartial);
            return NO;
        case SSH_AUTH_ERROR: {
            NSError *detailed = sshErrDetail(@"The conversation with the SSH agent failed.", _session);
            if (error) *error = sshErrCode(detailed.localizedDescription,
                                           SSHBridgeErrorAgentTransport);
            return NO;
        }
        default:
            // SSH_AUTH_DENIED — see SSHBridgeErrorAgentDenied: this ONE code
            // covers no agent, an agent holding nothing, and a server that
            // refused everything offered. The caller asks the agent which.
            if (error) *error = sshErrCode(
                @"The SSH agent didn't sign you in.", SSHBridgeErrorAgentDenied);
            return NO;
    }
}

- (BOOL)authGSSAPIForUser:(NSString *)user error:(NSError **)error {
    // gssapi-with-mic uses the user's existing Kerberos ticket; the username
    // rides the session (set at connect for the auth exchange).
    ssh_options_set(_session, SSH_OPTIONS_USER, user.UTF8String);
    if (ssh_userauth_gssapi(_session) != SSH_AUTH_SUCCESS) {
        if (error) *error = sshErr(@"Kerberos sign-in was rejected (is there a valid ticket?).");
        return NO;
    }
    return YES;
}

/// Release every channel the server has answered for since the last call, closing
/// those whose owner had already given up.
- (void)settleOpens {
    for (SSHChannel *channel in _opening.allObjects) {
        if (channel.answered) {
            [_opening removeObject:channel];
            [channel openSettled];
        }
    }
}

/// Open a channel and wait for the answer. The session is blocking for the duration,
/// so nothing else on it moves: fine for a session with one user, wrong for one
/// carrying unrelated flows (see beginDirectTCPIPToHost:port:error:).
- (SSHChannel *)openChannelBlocking:(int (^)(ssh_channel))open
                            failure:(NSString *)failureMessage
                              error:(NSError **)error {
    if (!_session) { if (error) *error = sshErr(failureMessage); return nil; }
    [self settleOpens];
    ssh_channel c = ssh_channel_new(_session);
    if (!c) { if (error) *error = sshErrDetail(failureMessage, _session); return nil; }
    SSHChannel *channel = [[SSHChannel alloc] initOpening:c];
    int wasNonBlocking = (ssh_is_blocking(_session) == 0);
    if (wasNonBlocking) ssh_set_blocking(_session, 1);
    int rc = open(c);
    if (wasNonBlocking) ssh_set_blocking(_session, 0);
    if (rc != SSH_OK) {
        if (error) *error = sshErrDetail(failureMessage, _session);
        if (rc == SSH_AGAIN) {
            // Timed out, which is not a refusal: the server may still say yes.
            [_opening addObject:channel];
            [channel close];
        } else {
            [channel discard];
        }
        return nil;
    }
    [channel openSettled];
    [_channels addObject:channel];
    return channel;
}

- (SSHChannel *)beginDirectTCPIPToHost:(NSString *)host port:(int)port error:(NSError **)error {
    NSString *failureMessage = @"Couldn't open the SSH forwarding channel.";
    if (!_session) { if (error) *error = sshErr(failureMessage); return nil; }
    ssh_channel c = ssh_channel_new(_session);
    if (!c) { if (error) *error = sshErrDetail(failureMessage, _session); return nil; }
    SSHChannel *channel = [[SSHChannel alloc] initOpening:c];
    int wasBlocking = ssh_is_blocking(_session);
    if (wasBlocking) ssh_set_blocking(_session, 0);
    int rc = ssh_channel_open_forward(c, host.UTF8String, port, "127.0.0.1", 0);
    if (wasBlocking) ssh_set_blocking(_session, 1);
    if (rc != SSH_OK && rc != SSH_AGAIN) {
        if (error) *error = sshErrDetail(failureMessage, _session);
        [channel discard];
        return nil;
    }
    [_channels addObject:channel];
    [_opening addObject:channel];
    [self settleOpens];
    return channel;
}

- (SSHChannel *)openDirectTCPIPToHost:(NSString *)host port:(int)port error:(NSError **)error {
    return [self openChannelBlocking:^int(ssh_channel c) {
        return ssh_channel_open_forward(c, host.UTF8String, port, "127.0.0.1", 0);
    } failure:@"Couldn't open the SSH forwarding channel." error:error];
}

- (SSHChannel *)openTunChannelMode:(int)mode remoteUnit:(int)remoteUnit error:(NSError **)error {
    // tun@openssh.com channel-open payload: tunnel-mode(uint32) + remote-unit(uint32,
    // 0x7fffffff = "any"). Packets on the channel are IP frames with a 4-byte AF header.
    uint32_t unit = remoteUnit < 0 ? 0x7fffffff : (uint32_t)remoteUnit;
    return [self openChannelBlocking:^int(ssh_channel c) {
        return libsshx_channel_open_tun(c, (uint32_t)mode, unit);
    } failure:@"The server refused a network tunnel (PermitTunnel?)." error:error];
}

- (SSHChannel *)openPointToPointUnit:(int)unit mtu:(int)mtu received:(void (^)(NSData *))received error:(NSError **)error {
    if (!_session || _tun || unit < -1 || unit > 2147483646 || mtu < 1280 || mtu > 9000) {
        if (error) *error = sshErr(@"Invalid SSH point-to-point channel settings.");
        return nil;
    }
    ssh_channel c = ssh_channel_new(_session);
    if (!c) { if (error) *error = sshErr(@"Could not allocate the SSH tunnel channel."); return nil; }
    _tun = [[SSHChannel alloc] initWithChannel:c];
    int blocking = ssh_is_blocking(_session);
    ssh_set_blocking(_session, 1);
    BOOL opened = [_tun installTunReceiver:received mtu:mtu] &&
        libsshx_channel_open_tun(c, 1, unit < 0 ? 0x7fffffff : (uint32_t)unit) == SSH_OK;
    ssh_set_blocking(_session, blocking);
    if (!opened) {
        if (error) *error = sshErrDetail(@"The SSH server refused the requested point-to-point tunnel. Check PermitTunnel and the remote unit.", _session);
        [_tun close];
        _tun = nil;
        return nil;
    }
    [_channels addObject:_tun];
    return _tun;
}

/// Lazily build the poll set and the wake pipe. NO on a failure that makes waiting
/// impossible.
///
/// The ssh_event is created once and kept for the session's life: creating one per
/// wait would move the socket handle in and out of the session's default poll
/// context several times a second.
- (BOOL)prepareEventAndWakePipe {
    if (_event) return YES;
    _event = ssh_event_new();
    if (!_event) return NO;
    if (ssh_event_add_session(_event, _session) != SSH_OK) {
        ssh_event_free(_event);
        _event = NULL;
        return NO;
    }
    // The wake pipe is OURS, not libssh's (see waitForActivityWithTimeoutMs: for
    // why the wait isn't ssh_event's). Non-blocking on both ends: the writer must
    // never block behind a full pipe (one pending byte already means "wake up", so a
    // dropped extra byte changes nothing) and the drain must not stall the poll.
    int wake[2] = { -1, -1 };
    if (pipe(wake) != 0) {
        os_log_error(gSSHLog(),
                     "SSH session wake pipe could not be created (%{darwin.errno}d) — "
                     "queued work will wait for the poll ceiling instead of being woken",
                     errno);
        wake[0] = wake[1] = -1;
    } else {
        fcntl(wake[0], F_SETFL, O_NONBLOCK);
        fcntl(wake[1], F_SETFL, O_NONBLOCK);
    }
    // The write end is published LAST and under the lock, so no concurrent wake can
    // see a half-built pipe.
    _wakePipe[0] = wake[0];
    os_unfair_lock_lock(&_wakeLock);
    _wakePipe[1] = wake[1];
    os_unfair_lock_unlock(&_wakeLock);
    return YES;
}

/// Let libssh process whatever is ready RIGHT NOW — parse inbound packets into the
/// per-channel buffers, flush queued output — without waiting for anything.
/// Returns -1 only when the session is genuinely gone.
- (int)pumpWithoutWaiting {
    int rc = ssh_event_dopoll(_event, 0);
    [self settleOpens];
    if (rc == SSH_OK || rc == SSH_AGAIN) return 0;
    // SSH_ERROR: a disconnected session reports it here, and it is the only signal
    // this loop gets — libssh has no "is the transport up" predicate. Distinguish a
    // genuinely-closed session from a transient error so the caller only reconnects
    // when it must.
    return ssh_is_connected(_session) ? 0 : -1;
}

/// Drain the wake pipe. The bytes carry no meaning; their arrival is the message.
- (void)drainWakePipe {
    int fd = _wakePipe[0];
    if (fd < 0) return;
    char scratch[64];
    while (read(fd, scratch, sizeof scratch) > 0) { /* drain */ }
}

- (int)waitForActivityWithTimeoutMs:(int)ms {
    return [self waitForActivityWithTimeoutMs:ms watching:NULL count:0];
}

- (int)waitForActivityWithTimeoutMs:(int)ms watching:(struct pollfd *)watched count:(NSUInteger)watchedCount {
    int rc = [self pollWithTimeoutMs:ms watching:watched count:watchedCount];
    // Everything parsed up to here is what the caller's next sweep will see.
    // Anything parsed after it may be missed by that sweep.
    _sweptPackets = _packets.in_packets;
    return rc;
}

- (int)pollWithTimeoutMs:(int)ms watching:(struct pollfd *)watched count:(NSUInteger)watchedCount {
    for (NSUInteger i = 0; i < watchedCount; i++) watched[i].revents = 0;
    if (!_session) return -1;
    if (![self prepareEventAndWakePipe]) return -1;

    // ── WHY THIS IS NOT `ssh_event_dopoll(_event, ms)` ──
    // Because that does not wait. libssh RE-ARMS POLLOUT on the session socket after
    // every single write (ssh_socket_unbuffered_write: "Reactive the POLLOUT detector
    // in the poll multiplexer system"), and a connected TCP socket is essentially
    // always writable — so dopoll returns instantly, forever. Measured against a real
    // sshd: an "event wait" with a 300 ms ceiling returned in under 3 ms every time,
    // which made the reader loop a 100%-CPU spin AND (because the spin owns the
    // session's serial queue) delayed every queued write by up to the ceiling
    // regardless of the wake pipe. libssh's own ssh_channel_select() has the same
    // problem and works around it by looping dopoll until its deadline; a loop is not
    // enough here, because spinning is exactly what must not happen.
    //
    // So: dopoll is used only for its packet processing (timeout 0), and the WAIT is
    // an honest poll() on the two things that actually mean something — inbound data
    // on the session socket, and the wake pipe. POLLOUT is asked for only when libssh
    // really has output queued, which is what keeps a blocked write from waiting out
    // the ceiling without reintroducing the spin.
    if ([self pumpWithoutWaiting] < 0) return -1;

    socket_t sfd = ssh_get_fd(_session);
    if (sfd < 0) return -1;

    // Two slots of ours, then the caller's.
    size_t bytes = (2 + watchedCount) * sizeof(struct pollfd);
    if (_pollSet.length < bytes) _pollSet = [NSMutableData dataWithLength:bytes * 2];
    struct pollfd *fds = _pollSet.mutableBytes;
    nfds_t count = 0;
    fds[count].fd = sfd;
    fds[count].events = POLLIN;
    fds[count].revents = 0;
    // Only when there is genuinely something to flush: libssh's own re-arming makes
    // SSH_WRITE_PENDING sticky right after a write, but the pump above has just
    // dispatched (and therefore cleared) it, so what remains is real.
    if (ssh_get_poll_flags(_session) & SSH_WRITE_PENDING) {
        fds[count].events |= POLLOUT;
    }
    count++;
    fds[count].fd = _wakePipe[0];       // -1, and so ignored, when there is no pipe
    fds[count].events = POLLIN;
    fds[count].revents = 0;
    count++;
    if (watchedCount) memcpy(fds + count, watched, watchedCount * sizeof(struct pollfd));
    count += (nfds_t)watchedCount;

    BOOL unswept = _packets.in_packets != _sweptPackets;
    if (unswept) ms = 0;

    int pr;
    do { pr = poll(fds, count, ms); } while (pr < 0 && errno == EINTR);
    if (pr < 0) {
        return ssh_is_connected(_session) ? 0 : -1;
    }
    if (fds[1].revents & POLLIN) [self drainWakePipe];
    if (watchedCount) memcpy(watched, fds + 2, watchedCount * sizeof(struct pollfd));
    if (pr == 0) return unswept ? 1 : 0;    // the ceiling expired with nothing to do
    if (fds[0].revents == 0) return 1;      // a wake or the caller's — release the queue

    // Data (or a hang-up) on the session socket: let libssh turn it into packets.
    // POLLHUP/POLLERR arrive whether or not they were asked for, and the pump is
    // what notices the resulting EOF.
    if ([self pumpWithoutWaiting] < 0) return -1;
    return 1;
}

- (void)wakeActivityWait {
    // The ONE method here that is safe off the session queue: a single-byte write
    // to a pipe. EAGAIN (pipe already full of pending wakes) is success — the poll
    // is already going to return. The lock is held only across that one write, and
    // exists so the fd cannot be closed and RECYCLED between the read and the write
    // (see _wakeLock's declaration).
    os_unfair_lock_lock(&_wakeLock);
    int fd = _wakePipe[1];
    if (fd >= 0) {
        const char b = 1;
        (void)write(fd, &b, 1);
    }
    os_unfair_lock_unlock(&_wakeLock);
}

- (BOOL)sendKeepalive {
    if (!_session || !ssh_is_connected(_session)) return NO;
    if (_keepaliveOutstanding) {
        if (_packets.in_packets != _keepaliveMark) _unansweredKeepalives = 0;
        else if (++_unansweredKeepalives >= kUnansweredKeepaliveLimit) return NO;
    }
    _keepaliveOutstanding = YES;
    _keepaliveMark = _packets.in_packets;   // before sending: the reply can land inside it

    // libssh allows one global request at a time and reports neither "sent" nor
    // "answered" from a non-blocking session. After a reply, the next call only
    // collects it and sends nothing, so ask again; the packet count says which
    // happened. With the last one still unanswered no second request can go, so an
    // SSH_MSG_IGNORE keeps the path's NAT and firewall state alive instead.
    uint64_t sent = _packets.out_packets;
    libsshx_send_keepalive(_session);
    if (_packets.out_packets == sent) libsshx_send_keepalive(_session);
    if (_packets.out_packets == sent) ssh_send_ignore(_session, "");
    return ssh_is_connected(_session) != 0;
}

- (void)disconnect {
    // All callers serialize disconnect with channel operations. Closing here
    // clears each wrapper's pointer BEFORE the parent session frees its memory,
    // so a queued read/write/close after teardown safely sees a closed channel.
    // One still opening has nothing to say goodbye to, and no answer is coming.
    for (SSHChannel *channel in _opening) [channel discard];
    [_opening removeAllObjects];
    for (SSHChannel *channel in _channels.allObjects) [channel close];
    [_channels removeAllObjects];
    _tun = nil;
    if (_hostKey) { ssh_key_free(_hostKey); _hostKey = NULL; }
    // Remove the session from the poll set BEFORE freeing either: ssh_event holds
    // the session's socket, and freeing the session first leaves the event with a
    // dangling registration. (The wake pipe is not in the event — it is polled
    // directly by waitForActivityWithTimeoutMs: — so there is nothing to remove.)
    if (_event) {
        if (_session) ssh_event_remove_session(_event, _session);
        ssh_event_free(_event);
        _event = NULL;
    }
    if (_wakePipe[0] >= 0) { close(_wakePipe[0]); _wakePipe[0] = -1; }
    // Under the lock: a wake in flight on another thread must either write to the
    // live fd or see -1 — never to a number that has already been recycled.
    os_unfair_lock_lock(&_wakeLock);
    if (_wakePipe[1] >= 0) { close(_wakePipe[1]); _wakePipe[1] = -1; }
    os_unfair_lock_unlock(&_wakeLock);
    if (_session) {
        ssh_disconnect(_session);
        ssh_free(_session);
        _session = NULL;
    }
    _packets = (struct ssh_counter_struct){ 0 };
    _sweptPackets = 0;
    _keepaliveOutstanding = NO;
    _unansweredKeepalives = 0;
    if (_scopedCarrier >= 0) { close(_scopedCarrier); _scopedCarrier = -1; }
    _fp = nil;
}

- (void)dealloc { [self disconnect]; }

@end
