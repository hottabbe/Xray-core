use std::{io, net::IpAddr, num::IntErrorKind, sync::Arc, time::Duration};

use xrustcore_net::{Address, Destination, DialOptions, Network, TcpRace, TproxyMode};
use xrustcore_proto::xray::transport::internet::{
    AddressPortStrategy, DomainStrategy, SocketConfig,
};
use xrustcore_session::CancellationToken;

use crate::{BoxStream, DialerProxy, TransportError, address_port, raw};

pub(in crate::tls::ech) struct ResolverDialer {
    pub(super) default_socket: bool,
    options: DialOptions,
    tag: Option<String>,
    hook: Option<Arc<dyn DialerProxy>>,
    strategy: DomainStrategy,
    address_port: AddressPortStrategy,
    race: Option<TcpRace>,
}

impl ResolverDialer {
    pub(in crate::tls::ech) fn new(
        settings: Option<&SocketConfig>,
        source_ip: Option<IpAddr>,
        hook: Option<Arc<dyn DialerProxy>>,
    ) -> Result<Self, TransportError> {
        let tag = settings
            .map(|s| &s.dialer_proxy)
            .filter(|tag| !tag.is_empty())
            .cloned();
        let mut socket = raw::dial_socket_options(settings)?;
        for custom in &mut socket.custom_sockopt {
            // Go passes Atoi's value to setsockopt even when it reports an
            // error. The empty opt and level fields have separate semantics.
            if !custom.opt.is_empty() {
                go_atoi(&mut custom.opt);
            }
            if !custom.level.is_empty() {
                go_atoi(&mut custom.level);
            }
            if custom.kind == "int" {
                go_atoi(&mut custom.value);
            }
        }
        // Go's outbound callbacks ignore options not used on the current
        // platform. Failure to apply an active option is handled separately.
        if !cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd"
        )) {
            socket.mark = 0;
        }
        if !cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        )) {
            socket.interface = None;
        }
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            socket.tcp_congestion = None;
            socket.tcp_user_timeout = 0;
            socket.tcp_max_seg = 0;
            socket.tproxy = TproxyMode::Off;
        }
        let race = settings
            .and_then(|s| s.happy_eyeballs)
            .filter(|happy| happy.try_delay_ms != 0 && happy.max_concurrent_try != 0)
            .map(|happy| TcpRace {
                prioritize_ipv6: happy.prioritize_ipv6,
                interleave: happy.interleave,
                delay: Duration::from_millis(happy.try_delay_ms),
                concurrency: happy.max_concurrent_try as usize,
            });
        Ok(Self {
            default_socket: settings.is_none() && source_ip.is_none(),
            options: DialOptions {
                source_ip: source_ip.filter(|_| tag.is_none()),
                socket,
                best_effort_socket_options: true,
                ..DialOptions::default()
            },
            tag,
            hook,
            strategy: settings.map_or(DomainStrategy::AsIs, SocketConfig::domain_strategy),
            address_port: settings.map_or(
                AddressPortStrategy::None,
                SocketConfig::address_port_strategy,
            ),
            race,
        })
    }

    async fn target(
        &self,
        mut dest: Destination,
    ) -> Result<(Destination, Vec<IpAddr>), TransportError> {
        if let Some(target) = address_port::lookup(&dest, self.address_port).await {
            dest = target;
        }
        if self.strategy == DomainStrategy::AsIs || !matches!(&dest.address, Address::Domain(_)) {
            return Ok((dest, Vec::new()));
        }
        let ips = match &self.hook {
            Some(hook) => {
                hook.lookup_socket_ips(&dest, self.strategy, self.options.source_ip)
                    .await
            }
            None => Err(io::Error::other("DNS client not initialized")),
        };
        let ips = match ips {
            Ok(ips) => ips,
            Err(error)
                if matches!(
                    self.strategy,
                    DomainStrategy::ForceIp
                        | DomainStrategy::ForceIp4
                        | DomainStrategy::ForceIp6
                        | DomainStrategy::ForceIp46
                        | DomainStrategy::ForceIp64
                ) =>
            {
                return Err(error.into());
            }
            Err(_) => Vec::new(),
        };
        if ips.len() > 1
            && self.race.is_some()
            && self.tag.is_none()
            && dest.network == Network::Tcp
        {
            return Ok((dest, ips));
        }
        if !ips.is_empty() {
            dest.address = ips[fastrand::usize(..ips.len())].into();
        }
        Ok((dest, Vec::new()))
    }

    fn proxy(&self) -> Result<Option<(&str, &dyn DialerProxy)>, TransportError> {
        let Some(tag) = self.tag.as_deref() else {
            return Ok(None);
        };
        let hook = self
            .hook
            .as_deref()
            .ok_or_else(|| TransportError::UnsupportedDialerProxy(tag.to_owned()))?;
        Ok(Some((tag, hook)))
    }

    pub(super) async fn tcp(
        &self,
        dest: Destination,
        h2c: bool,
        cancel: &CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        let host = dest.address.clone();
        let (dest, ips) = self.target(dest).await?;
        Ok(match self.proxy()? {
            Some((tag, hook)) if h2c => {
                hook.dial_proxy_h2c_target(tag, dest, &host, cancel.clone())
                    .await?
            }
            Some((tag, hook)) => hook.dial_proxy(tag, dest, cancel.clone()).await?,
            None => {
                let stream = match self.race {
                    Some(race) if !ips.is_empty() => {
                        self.options.dial_tcp_candidates(&dest, &ips, race).await?
                    }
                    _ => self.options.dial_tcp(&dest).await?,
                };
                Box::new(stream)
            }
        })
    }

    pub(super) async fn udp(
        &self,
        dest: Destination,
        request: &[u8],
        reply: &mut [u8],
        cancel: &CancellationToken,
    ) -> Result<usize, TransportError> {
        let (dest, _) = self.target(dest).await?;
        Ok(match self.proxy()? {
            Some((tag, hook)) => {
                let link = hook.dial_proxy_udp(tag, dest, cancel.clone()).await?;
                link.send(request).await?;
                link.recv(reply).await?
            }
            None => {
                let socket = self.options.dial_udp(&dest).await?;
                socket.send(request).await?;
                socket.recv(reply).await?
            }
        })
    }
}

fn go_atoi(text: &mut String) {
    if let Err(error) = text.parse::<isize>() {
        let fallback = match error.kind() {
            IntErrorKind::PosOverflow => isize::MAX,
            IntErrorKind::NegOverflow => isize::MIN,
            _ => 0,
        };
        *text = fallback.to_string();
    }
}
