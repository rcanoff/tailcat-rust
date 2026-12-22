#ifndef CTAILCAT_H
#define CTAILCAT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CTailcatClient CTailcatClient;
typedef struct CTailcatTunnel CTailcatTunnel;
typedef struct CTailcatCancellation CTailcatCancellation;

// Buffers are borrowed only for the duration of a call. Even empty buffers
// need a nonnull pointer. Mutable storage must not alias another argument.
typedef struct {
    const uint8_t * _Nonnull ptr;
    size_t len;
} CTailcatBytes;

typedef struct {
    uint8_t * _Nonnull ptr;
    size_t len;
} CTailcatBuffer;

enum {
    CTailcatSuccess = 0,
    CTailcatInvalidKey = 1,
    CTailcatInvalidAddress = 2,
    CTailcatInvalidRegion = 3,
    CTailcatUnsupportedHybrid = 4,
    CTailcatPskRequired = 5,
    CTailcatUnapprovedRelay = 6,
    CTailcatMapUnavailable = 7,
    CTailcatRelayUnavailable = 8,
    CTailcatProxyUnavailable = 9,
    CTailcatNetworkUnavailable = 10,
    CTailcatTls = 11,
    CTailcatDiscoveryFailed = 12,
    CTailcatPortInUse = 13,
    CTailcatInvalidPort = 14,
    CTailcatCapacity = 15,
    CTailcatConnectionRefused = 16,
    CTailcatTimedOut = 17,
    CTailcatClosed = 18,
    CTailcatCancelled = 19,
    CTailcatInternalFailure = 20
};

// Provide exactly 64 bytes: the first 32 receive the private key, then the public key.
int32_t tailcat_identity(CTailcatBuffer output);
int32_t tailcat_validate(CTailcatBytes invitation);

// Each returned handle has one owner. Free it exactly once, after all calls
// borrowing that handle return. Cancellation may race with connect, not free.
CTailcatCancellation * _Nullable tailcat_cancellation_new(void);
void tailcat_cancel(const CTailcatCancellation * _Nonnull cancellation);
void tailcat_cancellation_free(CTailcatCancellation * _Nonnull cancellation);

// Blocking. Call off the main thread. Pass UTF-8 text without terminators, a
// 32-byte private key and a trusted map URL (zero length for the public map).
// Connect and forward set error to zero on success or a status above on failure.
CTailcatClient * _Nullable tailcat_connect(
    CTailcatBytes invitation, CTailcatBytes secret, CTailcatBytes relay_map_url,
    const CTailcatCancellation * _Nonnull cancellation, int32_t * _Nonnull error);
void tailcat_client_free(CTailcatClient * _Nonnull client);

// Every local connection dials the same remote service. Loopback does not
// authenticate local callers. Require end-to-end authentication in the app.
CTailcatTunnel * _Nullable tailcat_forward(
    const CTailcatClient * _Nonnull client, uint16_t port, int32_t * _Nonnull error);
uint16_t tailcat_port(const CTailcatTunnel * _Nonnull tunnel);
void tailcat_tunnel_free(CTailcatTunnel * _Nonnull tunnel);
void tailcat_network_changed(void);

#ifdef __cplusplus
}
#endif
#endif
