use std::fmt;

/// Library result with a redacted [Error] by default.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors never include the supplied credentials, address or relay response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// A supplied key is invalid or conflicts with the selected PSK mode.
    InvalidKey,
    /// The invitation is malformed or too large.
    InvalidAddress,
    /// The region, its nodes or the combination of region settings is invalid.
    InvalidRegion,
    /// This invitation requires hybrid support. It is never silently downgraded.
    UnsupportedHybrid,
    /// The invitation lacks a PSK and no-PSK compatibility was not requested.
    PskRequired,
    /// The client has not approved the invitation's embedded relay destinations.
    UnapprovedRelay,
    /// The map could not be fetched or parsed, or no requested region was available.
    MapUnavailable,
    /// The relay could not be reached or a queued relay write was interrupted.
    RelayUnavailable,
    /// A required HTTP CONNECT tunnel to the relay could not be established.
    ProxyUnavailable,
    /// Local UDP socket or virtual route setup failed at startup or after a network change.
    NetworkUnavailable,
    /// The TLS handshake or certificate verification failed.
    Tls,
    /// A discovery probe went unanswered. This does not establish why a peer was silent.
    DiscoveryFailed,
    /// The requested virtual TCP port is in use, or no automatic listener port is free.
    PortInUse,
    /// A dial requested port zero, which is only valid for listener allocation.
    InvalidPort,
    /// No slot for another stream or concurrent ping was available.
    Capacity,
    /// The TCP connection could not be opened.
    ConnectionRefused,
    /// Relay setup, a TCP dial or a drain exceeded its deadline.
    TimedOut,
    /// The endpoint or its command channel has shut down.
    Closed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "invalid key material",
            Self::InvalidAddress => "invalid Tailcat address",
            Self::InvalidRegion => "invalid relay region",
            Self::UnsupportedHybrid => "hybrid Tailcat addresses are not supported",
            Self::PskRequired => "a pre-shared key is required",
            Self::UnapprovedRelay => "embedded relay destinations require approval",
            Self::MapUnavailable => "relay map or requested region unavailable",
            Self::RelayUnavailable => "relay connection or write failed",
            Self::ProxyUnavailable => "could not establish required proxy tunnel",
            Self::NetworkUnavailable => "local network setup failed",
            Self::Tls => "relay TLS authentication failed",
            Self::DiscoveryFailed => "peer discovery failed",
            Self::PortInUse => "TCP port already in use",
            Self::InvalidPort => "invalid TCP port",
            Self::Capacity => "endpoint capacity reached",
            Self::ConnectionRefused => "TCP connection refused",
            Self::TimedOut => "operation timed out",
            Self::Closed => "endpoint closed",
        })
    }
}
impl std::error::Error for Error {}
