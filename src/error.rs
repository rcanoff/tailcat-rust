use std::fmt;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors never include the supplied credentials, address or relay response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    InvalidKey,
    InvalidAddress,
    InvalidRegion,
    UnsupportedHybrid,
    PskRequired,
    UnapprovedRelay,
    MapUnavailable,
    RelayUnavailable,
    ProxyUnavailable,
    NetworkUnavailable,
    Tls,
    DiscoveryFailed,
    PortInUse,
    InvalidPort,
    Capacity,
    ConnectionRefused,
    TimedOut,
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
            Self::RelayUnavailable => "could not establish a relay connection",
            Self::ProxyUnavailable => "could not establish required proxy tunnel",
            Self::NetworkUnavailable => "could not refresh local network sockets",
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
