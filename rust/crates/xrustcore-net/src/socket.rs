use std::{collections::HashSet, fmt, future::Future, io, net::SocketAddr, time::Duration};

use socket2::{Domain, Protocol, Socket, Type};

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{ffi::OsString, os::unix::ffi::OsStringExt};
#[cfg(unix)]
use {
    std::{borrow::Cow, os::unix::ffi::OsStrExt, path::Path},
    tokio::net::{UnixListener, UnixStream},
};

use crate::{Address, Destination, Network, valid_domain};

pub(super) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(16);

pub(super) async fn with_tcp_socket<T, F: Future<Output = io::Result<T>>>(
    address: SocketAddr,
    mptcp: bool,
    use_socket: impl Fn(Socket) -> F,
) -> io::Result<T> {
    let domain = Domain::for_address(address);
    // Like net.Dialer/ListenConfig, fall back on any MPTCP error. Even when
    // the kernel supports the protocol, a policy can prohibit its use.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if mptcp
        && let Ok(socket) = Socket::new(
            domain,
            Type::STREAM,
            Some(Protocol::from(nix::libc::IPPROTO_MPTCP)),
        )
        && let Ok(result) = use_socket(socket).await
    {
        return Ok(result);
    }
    let _ = mptcp;
    use_socket(Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?).await
}

/// One unsuccessful attempt to connect or bind to a resolved address.
#[derive(Debug, thiserror::Error)]
#[error("{address}: {source}")]
pub struct AddressAttempt {
    /// Address that was attempted.
    pub address: SocketAddr,
    /// OS error or per-address timeout.
    #[source]
    pub source: io::Error,
}

/// All errors from the addresses attempted for a destination.
#[derive(Debug)]
pub struct AddressAttempts(pub Vec<AddressAttempt>);

impl fmt::Display for AddressAttempts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, error) in self.0.iter().enumerate() {
            if index != 0 {
                f.write_str("; ")?;
            }
            write!(f, "{error}")?;
        }
        Ok(())
    }
}

/// Failure to resolve a TCP/UDP endpoint or open a socket for it.
#[derive(Debug, thiserror::Error)]
pub enum SocketError {
    /// The endpoint cannot be used for this operation.
    #[error("invalid endpoint {destination}: {reason}")]
    InvalidEndpoint {
        destination: Destination,
        reason: &'static str,
    },
    /// The system resolver failed.
    #[error("resolving {destination}: {source}")]
    Resolve {
        destination: Destination,
        #[source]
        source: io::Error,
    },
    /// No addresses were returned or matched the requested family.
    #[error("no usable addresses for {0}")]
    NoAddresses(Destination),
    /// None of the connect or bind attempts succeeded.
    #[error("could not {operation} {destination}: {attempts}")]
    AttemptsFailed {
        operation: &'static str,
        destination: Destination,
        attempts: AddressAttempts,
    },
    /// The overall deadline, including resolution, elapsed.
    #[error("dialing {destination} timed out after {timeout:?}")]
    TimedOut {
        destination: Destination,
        timeout: Duration,
    },
    /// A configured socket option value is invalid before any socket is opened.
    #[error("invalid socket option {option}: {reason}")]
    InvalidOption {
        option: &'static str,
        reason: String,
    },
    /// A configured socket option cannot be applied on this platform or role.
    #[error("socket option {option} is not supported")]
    UnsupportedOption { option: &'static str },
}

pub(super) async fn resolve(
    dest: &Destination,
    network: Network,
    dialing: bool,
) -> Result<Vec<SocketAddr>, SocketError> {
    let invalid = |reason| SocketError::InvalidEndpoint {
        destination: dest.clone(),
        reason,
    };
    if dest.network != network {
        return Err(invalid(match network {
            Network::Tcp => "expected a TCP endpoint",
            Network::Udp => "expected a UDP endpoint",
            Network::Unix => "expected a Unix endpoint",
        }));
    }
    let port = dest.port.get();
    if dialing && port == 0 {
        return Err(invalid("remote port must be nonzero"));
    }

    match &dest.address {
        Address::Ipv4(ip) => Ok(vec![SocketAddr::new((*ip).into(), port)]),
        Address::Ipv6(ip) => Ok(vec![unmap(SocketAddr::new((*ip).into(), port))]),
        Address::Domain(host) if host.len() <= 255 && valid_domain(host) => {
            let addresses =
                crate::system_lookup(host, port)
                    .await
                    .map_err(|source| SocketError::Resolve {
                        destination: dest.clone(),
                        source,
                    })?;
            let mut seen = HashSet::new();
            Ok(addresses
                .into_iter()
                .map(unmap)
                .filter(|&addr| seen.insert(addr))
                .collect())
        }
        Address::Domain(_) => Err(invalid("invalid domain")),
        Address::Unix(_) => Err(invalid("expected an IP address or domain")),
    }
}

fn unmap(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |ip| SocketAddr::new(ip.into(), v6.port())),
        SocketAddr::V4(_) => address,
    }
}

pub(super) async fn try_addresses<T, F: Future<Output = io::Result<T>>>(
    addresses: Vec<SocketAddr>,
    mut attempt: impl FnMut(SocketAddr) -> F,
) -> Result<T, AddressAttempts> {
    let mut failures = Vec::new();
    for address in addresses {
        match attempt(address).await {
            Ok(socket) => return Ok(socket),
            Err(source) => failures.push(AddressAttempt { address, source }),
        }
    }
    Err(AddressAttempts(failures))
}

/// Connects to a Unix stream socket with the default 16-second dial timeout.
#[cfg(unix)]
pub async fn dial_unix(path: impl AsRef<Path>) -> io::Result<UnixStream> {
    let path = unix_path(path.as_ref())?;
    tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, UnixStream::connect(path)).await?
}

/// Binds a Unix stream listener. Requires a Tokio runtime with I/O enabled.
///
/// Existing filesystem entries are never removed. On drop a filesystem socket
/// node remains: the caller owns the directory and is responsible for cleanup.
/// On Linux and Android `@name` selects Tokio's abstract socket namespace.
#[cfg(unix)]
pub fn listen_unix(path: impl AsRef<Path>) -> io::Result<UnixListener> {
    UnixListener::bind(unix_path(path.as_ref())?)
}

#[cfg(unix)]
fn unix_path(path: &Path) -> io::Result<Cow<'_, Path>> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty Unix socket path or NUL in path",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(name) = bytes.strip_prefix(b"@") {
        if name.is_empty() || name.starts_with(b"@") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a nonempty, unpadded abstract socket name",
            ));
        }
        let mut abstract_path = bytes.to_vec();
        abstract_path[0] = 0;
        return Ok(Cow::Owned(OsString::from_vec(abstract_path).into()));
    }
    Ok(Cow::Borrowed(path))
}
