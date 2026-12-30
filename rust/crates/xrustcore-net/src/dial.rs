use std::{
    future::Future,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use socket2::SockRef;
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    time::{Instant, sleep_until, timeout},
};
use xrustcore_util::PlatformEnv;

use crate::{
    AddressAttempt, AddressAttempts, Destination, Network, SocketError, TcpKeepAliveConfig,
    socket::{DEFAULT_CONNECT_TIMEOUT, resolve, try_addresses},
};

const FALLBACK_DELAY: Duration = Duration::from_millis(300);
const MIN_ATTEMPT_BUDGET: Duration = Duration::from_secs(2);
const MAX_PARALLEL_ATTEMPTS: usize = 2;

/// Default TCP dial timeout using the process environment.
pub fn default_dial_timeout() -> Duration {
    default_dial_timeout_with_env(&PlatformEnv::from_process_env())
}

/// Six seconds when [`hray_fast_dial`] is enabled,
/// otherwise sixteen seconds. The dotted spelling takes precedence.
pub fn default_dial_timeout_with_env(env: &PlatformEnv) -> Duration {
    if hray_fast_dial(env) {
        Duration::from_secs(6)
    } else {
        DEFAULT_CONNECT_TIMEOUT
    }
}

/// Hray fast TCP dial budget. Accepts the XRustCore and Go flag names.
pub fn hray_fast_dial(env: &PlatformEnv) -> bool {
    env.get_os("xray.hray.dial.fast")
        .or_else(|| env.get_os("hray.dial.fast"))
        .is_some_and(|value| value == "true")
}

/// Policy for domain lookups. M2 uses the OS resolver for all three variants.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DomainStrategy {
    /// Resolve at the point of opening the socket.
    #[default]
    AsIs,
    /// Reserved for routing integration; currently behaves like `AsIs`.
    IpIfNonMatch,
    /// Reserved for routing integration; currently behaves like `AsIs`.
    IpOnDemand,
}

/// Address family selection, independent of domain strategy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AddressFamilyPreference {
    /// Start with the system resolver's first family.
    #[default]
    System,
    /// Try IPv6 first, with IPv4 fallback.
    PreferIpv6,
    /// Reject IPv6 candidates, including literal IPv6 destinations.
    Ipv4Only,
}

/// System dial options. Each dial owns its socket attempts; dropping the
/// future cancels them. An OS resolver call already in progress may finish in
/// the background, but cannot start socket attempts after cancellation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DialOptions {
    /// Enable TCP Happy Eyeballs (staggered attempts, at most two in flight).
    pub happy_eyeballs: bool,
    /// Total time for DNS and all socket attempts. Zero expires immediately.
    pub connect_timeout: Duration,
    /// Domain lookup policy; M2 always resolves via the OS.
    pub domain_strategy: DomainStrategy,
    /// Address family preference or constraint.
    pub address_family: AddressFamilyPreference,
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            happy_eyeballs: true,
            connect_timeout: default_dial_timeout(),
            domain_strategy: DomainStrategy::AsIs,
            address_family: AddressFamilyPreference::System,
        }
    }
}

/// Dials a TCP stream with the specified overall timeout and default strategy.
pub async fn dial_tcp(dest: &Destination, timeout: Duration) -> Result<TcpStream, SocketError> {
    DialOptions {
        connect_timeout: timeout,
        ..DialOptions::default()
    }
    .dial_tcp(dest)
    .await
}

/// Opens a connected UDP socket using the default dial options.
pub async fn dial_udp(dest: &Destination) -> Result<UdpSocket, SocketError> {
    DialOptions::default().dial_udp(dest).await
}

impl DialOptions {
    /// Dials a TCP stream, returning the first successful attempt.
    pub async fn dial_tcp(&self, dest: &Destination) -> Result<TcpStream, SocketError> {
        self.dial_tcp_with_keepalive(dest, TcpKeepAliveConfig::default())
            .await
    }

    /// Dials a TCP stream with a caller-supplied keepalive policy.
    pub async fn dial_tcp_with_keepalive(
        &self,
        dest: &Destination,
        keepalive: TcpKeepAliveConfig,
    ) -> Result<TcpStream, SocketError> {
        self.with_deadline(dest, async {
            let started = Instant::now();
            let mut addresses = self.addresses(dest, Network::Tcp).await?;
            if self.happy_eyeballs {
                addresses = interleave(addresses);
            }
            let budget = self.connect_timeout.saturating_sub(started.elapsed());
            let concurrency = if self.happy_eyeballs {
                MAX_PARALLEL_ATTEMPTS
            } else {
                1
            };
            tcp_attempts(addresses, concurrency, budget, move |address| {
                connect_with_keepalive(address, keepalive)
            })
            .await
            .map_err(|attempts| connect_error(dest, attempts))
        })
        .await
    }

    /// Binds a wildcard source matching the peer family and connects the
    /// socket. UDP connect selects a peer; it does not verify reachability.
    pub async fn dial_udp(&self, dest: &Destination) -> Result<UdpSocket, SocketError> {
        self.with_deadline(dest, async {
            let addresses = self.addresses(dest, Network::Udp).await?;
            try_addresses(addresses, |peer| async move {
                let local = match peer {
                    SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
                    SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
                };
                let socket = UdpSocket::bind(local).await?;
                socket.connect(peer).await?;
                Ok(socket)
            })
            .await
            .map_err(|attempts| connect_error(dest, attempts))
        })
        .await
    }

    async fn addresses(
        &self,
        dest: &Destination,
        network: Network,
    ) -> Result<Vec<SocketAddr>, SocketError> {
        let mut addresses = match self.domain_strategy {
            DomainStrategy::AsIs | DomainStrategy::IpIfNonMatch | DomainStrategy::IpOnDemand => {
                resolve(dest, network, true).await?
            }
        };
        match self.address_family {
            AddressFamilyPreference::System => {}
            AddressFamilyPreference::PreferIpv6 => addresses.sort_by_key(SocketAddr::is_ipv4),
            AddressFamilyPreference::Ipv4Only => addresses.retain(SocketAddr::is_ipv4),
        }
        if addresses.is_empty() {
            return Err(SocketError::NoAddresses(dest.clone()));
        }
        Ok(addresses)
    }

    async fn with_deadline<T>(
        &self,
        dest: &Destination,
        operation: impl Future<Output = Result<T, SocketError>>,
    ) -> Result<T, SocketError> {
        let timed_out = || SocketError::TimedOut {
            destination: dest.clone(),
            timeout: self.connect_timeout,
        };
        if self.connect_timeout.is_zero() {
            return Err(timed_out());
        }
        timeout(self.connect_timeout, operation)
            .await
            .map_err(|_| timed_out())?
    }
}

async fn connect_with_keepalive(
    address: SocketAddr,
    keepalive: TcpKeepAliveConfig,
) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    keepalive.apply(&SockRef::from(&socket))?;
    socket.connect(address).await
}

fn connect_error(dest: &Destination, attempts: AddressAttempts) -> SocketError {
    SocketError::AttemptsFailed {
        operation: "connect to",
        destination: dest.clone(),
        attempts,
    }
}

fn interleave(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first_is_v4) = addresses.first().map(SocketAddr::is_ipv4) else {
        return addresses;
    };
    let (primary, secondary): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|addr| addr.is_ipv4() == first_is_v4);
    let mut ordered = Vec::with_capacity(primary.len() + secondary.len());
    let mut secondary = secondary.into_iter();
    for addr in primary {
        ordered.push(addr);
        ordered.extend(secondary.next());
    }
    ordered.extend(secondary);
    ordered
}

async fn tcp_attempts<T>(
    addresses: Vec<SocketAddr>,
    concurrency: usize,
    budget: Duration,
    connect: impl AsyncFn(SocketAddr) -> io::Result<T>,
) -> Result<T, AddressAttempts> {
    let started = Instant::now();
    let mut launch_at = started;
    let mut remaining = addresses.into_iter();
    let mut active = FuturesUnordered::new();
    let mut failures = Vec::new();
    while !active.is_empty() || remaining.len() != 0 {
        tokio::select! {
            biased;
            Some(result) = active.next(), if !active.is_empty() => {
                match result {
                    Ok(stream) => return Ok(stream),
                    Err(error) => failures.push(error),
                }
                // A failed attempt frees a slot without waiting out the delay.
                launch_at = Instant::now();
            }
            () = sleep_until(launch_at), if remaining.len() != 0 && active.len() < concurrency => {
                if let Some(address) = remaining.next() {
                    let left = budget.saturating_sub(started.elapsed());
                    // Like Go, share the remaining time among candidates, with a
                    // floor when possible. The outer deadline still caps the dial.
                    let share = u32::try_from(remaining.len() + 1)
                        .ok()
                        .and_then(|count| left.checked_div(count))
                        .map_or(MIN_ATTEMPT_BUDGET, |share| share.max(MIN_ATTEMPT_BUDGET));
                    let connect = &connect;
                    active.push(async move {
                        let result = if share < left {
                            timeout(share, connect(address)).await.map_err(io::Error::from)
                                .and_then(|result| result)
                        } else {
                            connect(address).await
                        };
                        result.map_err(|source| AddressAttempt { address, source })
                    });
                    launch_at = Instant::now() + FALLBACK_DELAY;
                }
            }
        }
    }
    Err(AddressAttempts(failures))
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, future::pending, net::Ipv6Addr};

    use super::*;

    const FIRST: SocketAddr = SocketAddr::new(std::net::IpAddr::V6(Ipv6Addr::LOCALHOST), 80);
    const FALLBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
    const BUDGET: Duration = Duration::from_secs(10);

    struct CountDrop<'a>(&'a Cell<usize>);

    impl Drop for CountDrop<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn fast_dial_requires_exact_true_and_honors_flag_precedence() {
        for (flags, seconds) in [
            (vec![], 16),
            (vec![("xray.hray.dial.fast", "true")], 6),
            (vec![("XRAY_HRAY_DIAL_FAST", "true")], 6),
            (vec![("xray.hray.dial.fast", "TRUE")], 16),
            (vec![("xray.hray.dial.fast", "1")], 16),
            (
                vec![
                    ("xray.hray.dial.fast", "false"),
                    ("XRAY_HRAY_DIAL_FAST", "true"),
                ],
                16,
            ),
        ] {
            let env = flags.into_iter().collect();
            assert_eq!(
                default_dial_timeout_with_env(&env),
                Duration::from_secs(seconds)
            );
        }
    }

    #[test]
    fn interleaves_families_without_reordering_within_a_family() {
        let v6_alt = SocketAddr::new(FIRST.ip(), 81);
        let v4_alt = SocketAddr::new(FALLBACK.ip(), 81);
        let v4_last = SocketAddr::new(FALLBACK.ip(), 82);
        assert_eq!(
            interleave(vec![FIRST, v6_alt, FALLBACK, v4_alt, v4_last]),
            vec![FIRST, FALLBACK, v6_alt, v4_alt, v4_last]
        );
        assert_eq!(
            interleave(vec![FALLBACK, v4_alt, FIRST]),
            vec![FALLBACK, FIRST, v4_alt]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn staggered_winner_drops_pending_loser() -> Result<(), AddressAttempts> {
        let start = Instant::now();
        let drops = Cell::new(0);
        let result = tcp_attempts(vec![FIRST, FALLBACK], 2, BUDGET, async |address| {
            if address == FIRST {
                assert_eq!(start.elapsed(), Duration::ZERO);
                let _guard = CountDrop(&drops);
                pending().await
            } else {
                assert_eq!(start.elapsed(), FALLBACK_DELAY);
                Ok(address)
            }
        })
        .await?;
        assert_eq!(result, FALLBACK);
        assert_eq!(drops.get(), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn immediate_failure_accelerates_and_errors_include_each_address() {
        let start = Instant::now();
        let result = tcp_attempts(vec![FIRST, FALLBACK], 2, BUDGET, async |_| {
            assert_eq!(start.elapsed(), Duration::ZERO);
            Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
        })
        .await;
        let errors = result.expect_err("both connections should be refused");
        assert_eq!(
            errors
                .0
                .iter()
                .map(|error| error.address)
                .collect::<Vec<_>>(),
            vec![FIRST, FALLBACK]
        );
        assert!(errors.to_string().contains(&FIRST.to_string()));
        assert!(errors.to_string().contains(&FALLBACK.to_string()));
    }

    #[tokio::test(start_paused = true)]
    async fn serial_dial_shares_timeout_with_later_addresses() -> Result<(), AddressAttempts> {
        let start = Instant::now();
        let result = tcp_attempts(vec![FIRST, FALLBACK], 1, BUDGET, async |address| {
            if address == FIRST {
                pending().await
            } else {
                assert_eq!(start.elapsed(), BUDGET / 2);
                Ok(address)
            }
        })
        .await?;
        assert_eq!(result, FALLBACK);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn total_deadline_closes_attempts_and_caps_concurrency() {
        let dest = Destination {
            network: Network::Tcp,
            address: crate::Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: crate::Port::new(80),
        };
        let deadline = Duration::from_secs(1);
        let options = DialOptions {
            connect_timeout: deadline,
            ..DialOptions::default()
        };
        let start = Instant::now();
        let drops = Cell::new(0);
        let result = options
            .with_deadline(&dest, async {
                tcp_attempts(
                    vec![FIRST, FALLBACK, SocketAddr::new(FIRST.ip(), 81)],
                    MAX_PARALLEL_ATTEMPTS,
                    deadline,
                    async |_| {
                        let _guard = CountDrop(&drops);
                        pending::<io::Result<()>>().await
                    },
                )
                .await
                .map_err(|attempts| connect_error(&dest, attempts))
            })
            .await;
        assert!(matches!(result, Err(SocketError::TimedOut { .. })));
        assert_eq!(start.elapsed(), deadline);
        assert_eq!(drops.get(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn caller_can_cancel_before_fallback() {
        let drops = Cell::new(0);
        let result = timeout(
            FALLBACK_DELAY / 2,
            tcp_attempts(vec![FIRST, FALLBACK], 2, BUDGET, async |address| {
                assert_eq!(address, FIRST);
                let _guard = CountDrop(&drops);
                pending::<io::Result<()>>().await
            }),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(drops.get(), 1);
    }
}
