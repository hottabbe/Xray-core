//! Error types for packet codecs and the userspace stack.

/// A malformed, truncated or unsupported packet.
///
/// Parsing never panics and never allocates proportional to untrusted length
/// fields; every error leaves the caller free to drop the packet silently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    #[error("packet is truncated")]
    Truncated,
    #[error("unsupported IP version {0}")]
    Version(u8),
    #[error("invalid IP header length")]
    HeaderLength,
    #[error("invalid packet or payload length")]
    Length,
    #[error("invalid checksum")]
    Checksum,
    #[error("invalid fragment")]
    Fragment,
    #[error("invalid TCP option")]
    Option,
    #[error("invalid transport header")]
    Transport,
    #[error("packet exceeds MTU")]
    Mtu,
    #[error("empty packet")]
    Empty,
    #[error("invalid virtio-net packet: {0}")]
    Virtio(#[from] crate::virtio::VirtioError),
}

/// Stack, configuration and connection-setup errors.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid stack configuration: {0}")]
    Config(&'static str),
    #[error("invalid packet: {0}")]
    Packet(#[from] PacketError),
    #[error("no local address for the destination family")]
    NoAddress,
    #[error("no route to the destination")]
    NoRoute,
    #[error("destination loops back to a local stack address")]
    Loop,
    #[error("no ephemeral port left")]
    PortExhausted,
    #[error("stack or device is closed")]
    Closed,
    #[error("queue is full")]
    QueueFull,
    #[error("connection refused")]
    Refused,
    #[error("connection timed out")]
    Timeout,
    #[error("destination unreachable")]
    Unreachable,
    #[error("connection reset")]
    Reset,
    #[error("connection cancelled")]
    Cancelled,
    #[error("UDP socket is not connected")]
    NotConnected,
}

impl Error {
    /// Maps a connection-setup error to a standard I/O error kind.
    pub fn io_kind(&self) -> std::io::ErrorKind {
        match self {
            Self::Refused => std::io::ErrorKind::ConnectionRefused,
            Self::Timeout => std::io::ErrorKind::TimedOut,
            Self::Unreachable => std::io::ErrorKind::HostUnreachable,
            Self::Reset => std::io::ErrorKind::ConnectionReset,
            Self::Closed => std::io::ErrorKind::BrokenPipe,
            Self::QueueFull | Self::Cancelled => std::io::ErrorKind::Interrupted,
            Self::NotConnected => std::io::ErrorKind::NotConnected,
            Self::Config(_) | Self::Packet(_) | Self::NoAddress | Self::NoRoute | Self::Loop => {
                std::io::ErrorKind::InvalidInput
            }
            Self::PortExhausted => std::io::ErrorKind::AddrNotAvailable,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
