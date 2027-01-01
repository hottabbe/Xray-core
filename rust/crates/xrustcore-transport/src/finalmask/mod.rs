//! Socket-level transforms below security and application transports.
//! Go's NewFinalMask installs the last configured mask closest to the socket.
//! TCP wraps in reverse order; UDP directly walks the wire transforms in
//! config order on send and in reverse order on receive.

mod base;
mod custom;
mod filter;
mod fragment;
pub(crate) mod header;
mod hop;
mod noise;
mod packet;
pub(crate) mod proxy;
mod realm;
mod salamander;
mod stun;
mod sudoku;
mod turn;
mod udp;
pub mod xdns;
pub mod xicmp;
pub mod xmc;

use std::{borrow::Cow, io, net::SocketAddr, sync::Arc, time::Duration};

use xrustcore_proto::{Name, TypedMessage, xray::transport::internet::finalmask as proto};
use xrustcore_util::{PlatformEnv, fill_random};

use crate::{
    BoxStream, FinalMask, StreamAddr,
    TransportError::{self, InvalidMask, UnsupportedSetting},
};

pub(crate) use base::BaseDialer;
pub use proto::realm::{Config as RealmConfig, PortMapping};
pub use proto::sudoku::Config as SudokuConfig;
pub use proto::turn::{Config as TurnConfig, Server as TurnServer};
pub use proto::xdns::{
    Config as XdnsConfig, DomainProto as XdnsDomain, ResolverProto as XdnsResolver,
};
pub use proto::xicmp::Config as XicmpConfig;
pub use proto::xmc::{Config as XmcConfig, Padding as XmcPadding, Profile as XmcProfile};
pub use realm::{PunchMetadata, PunchType};
pub use sudoku::Sudoku;
pub use turn::parse_turn_server;
pub use udp::{PacketIo, UdpChain};

pub(crate) const UDP_SIZE: usize = 4096;
// Detect a truncated wire packet before opening it. Winsock reports
// WSAEMSGSIZE rather than returning a truncated slice.
pub(crate) const UDP_READ_SIZE: usize = if cfg!(windows) { 65_536 } else { UDP_SIZE + 1 };

fn check_chain(messages: &[TypedMessage]) -> Result<(), TransportError> {
    if messages.len() > 16 || messages.iter().any(|m| m.value.len() > 1024 * 1024) {
        return Err(InvalidMask("too many masks or oversized settings"));
    }
    Ok(())
}

fn unpack<T: Name + Default>(message: &TypedMessage) -> Result<T, TransportError> {
    message
        .unpack()
        .map_err(|_| InvalidMask("bad protobuf payload"))
}

/// A validated, shareable TCP plan. All counters and handshakes are per stream.
#[derive(Clone)]
pub struct TcpChain(Arc<[TcpMask]>);

enum TcpMask {
    Filter(filter::Filter),
    Fragment(Arc<fragment::Plan>),
    Proxy(u32),
    Custom(custom::Handshake),
    Sudoku(Arc<Sudoku>),
    Xmc(Arc<xmc::Plan>),
}

impl FinalMask {
    pub(crate) fn resolved_platform_env(&self) -> Cow<'_, PlatformEnv> {
        match &self.platform_env {
            Some(env) => Cow::Borrowed(env),
            None => Cow::Owned(PlatformEnv::from_process_env()),
        }
    }

    pub fn tcp_chain(&self) -> Result<TcpChain, TransportError> {
        let env = self.resolved_platform_env();
        self.tcp_chain_with_env(&env)
    }

    /// Compile TCP masks with an explicit environment for GeoIP asset lookup.
    pub fn tcp_chain_with_env(&self, env: &PlatformEnv) -> Result<TcpChain, TransportError> {
        check_chain(&self.tcp)?;
        let mut masks = Vec::new();
        for m in self.tcp.iter().rev() {
            let name = &m.r#type;
            masks.push(if name == &proto::filter::Config::full_name() {
                TcpMask::Filter(filter::Filter::with_registry(
                    unpack(m)?,
                    env,
                    self.geo_registry.as_ref(),
                )?)
            } else if name == &proto::fragment::Config::full_name() {
                TcpMask::Fragment(Arc::new(fragment::Plan::new(unpack(m)?)?))
            } else if name == &proto::proxyprotocol::Config::full_name() {
                let version = unpack::<proto::proxyprotocol::Config>(m)?.version;
                if version > 2 {
                    return Err(InvalidMask("PROXY version must be 1 or 2"));
                }
                TcpMask::Proxy(if version == 0 { 2 } else { version })
            } else if name == &proto::header::custom::TcpConfig::full_name() {
                TcpMask::Custom(custom::Handshake::new(unpack(m)?)?)
            } else if name == &proto::sudoku::Config::full_name() {
                TcpMask::Sudoku(Arc::new(Sudoku::new(unpack(m)?)?))
            } else if name == &proto::xmc::Config::full_name() {
                TcpMask::Xmc(Arc::new(xmc::Plan::new(unpack(m)?)?))
            } else if name.is_empty() {
                return Err(UnsupportedSetting("finalmask"));
            } else {
                return Err(UnsupportedSetting("finalmask TCP type"));
            });
        }
        Ok(TcpChain(masks.into()))
    }
}

impl TcpChain {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Wrap an already connected socket before starting TLS. Callers outside
    /// RAW should impose a handshake deadline on this future.
    pub async fn wrap_client(
        &self,
        stream: BoxStream,
        source: Option<SocketAddr>,
    ) -> Result<BoxStream, TransportError> {
        self.wrap_client_with_fragment_limit(stream, source, None)
            .await
    }

    /// Like [`Self::wrap_client`], optionally capping finalmask fragment plans
    /// to a server-compatible TLS-record count (Route12 uses a bounded parser).
    pub async fn wrap_client_with_fragment_limit(
        &self,
        mut stream: BoxStream,
        source: Option<SocketAddr>,
        fragment_record_limit: Option<usize>,
    ) -> Result<BoxStream, TransportError> {
        for mask in self.0.iter() {
            match mask {
                TcpMask::Filter(_) => {}
                TcpMask::Proxy(version) => proxy::write(&mut stream, source, *version).await?,
                TcpMask::Fragment(plan) => {
                    stream = plan.wrap_with_limit(stream, fragment_record_limit)?
                }
                TcpMask::Custom(handshake) => handshake.run(&mut stream, true).await?,
                TcpMask::Sudoku(plan) => stream = plan.wrap(stream, true)?,
                TcpMask::Xmc(plan) => stream = plan.client(stream).await?,
            }
        }
        Ok(stream)
    }

    /// `None` means the source was filtered: discard this socket and accept
    /// another. A filter sees the peer exposed by the layers inside it.
    pub async fn wrap_server(
        &self,
        mut stream: BoxStream,
    ) -> Result<Option<BoxStream>, TransportError> {
        // Go installs filters on listeners; custom handshakes are lazy. A
        // blocked peer must not get to start a handshake before its filter.
        // Only a PROXY header changes which address a filter should see.
        for (i, group) in self.0.split(|m| matches!(m, TcpMask::Proxy(_))).enumerate() {
            if i != 0 {
                stream = proxy::read(stream).await?;
            }
            for mask in group {
                if let TcpMask::Filter(filter) = mask
                    && !filter.allows(ip_socket(stream.peer_addr()?).map(|s| s.ip()))
                {
                    return Ok(None);
                }
            }
            for mask in group {
                match mask {
                    TcpMask::Fragment(plan) => stream = plan.wrap(stream)?,
                    TcpMask::Custom(handshake) => handshake.run(&mut stream, false).await?,
                    TcpMask::Sudoku(plan) => stream = plan.wrap(stream, false)?,
                    TcpMask::Xmc(plan) => {
                        let Some(next) = plan.server(stream).await? else {
                            return Ok(None);
                        };
                        stream = next;
                    }
                    TcpMask::Filter(_) | TcpMask::Proxy(_) => {}
                }
            }
        }
        Ok(Some(stream))
    }
}

fn ip_socket(addr: Option<StreamAddr>) -> Option<SocketAddr> {
    match addr {
        Some(StreamAddr::Ip(s)) => Some(s),
        _ => None,
    }
}

// Go crypto.RandBetween uses a fixed value or a half-open interval.
fn between(lo: i64, hi: i64) -> u64 {
    if hi <= lo {
        lo as u64
    } else {
        fastrand::i64(lo..hi) as u64
    }
}

fn range(lo: i64, hi: i64, limit: i64) -> Result<(), TransportError> {
    if lo < 0 || hi < lo || hi > limit {
        return Err(InvalidMask("out-of-bounds or reversed range"));
    }
    Ok(())
}

async fn delay(ms: u64) {
    if ms != 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

fn random_bytes(len: usize, lo: i32, hi: i32) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    fill_random(&mut bytes)?;
    if hi - lo < 255 {
        for b in &mut bytes {
            *b = lo as u8 + *b % (hi - lo + 1) as u8;
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arbitrary_typed_payloads_and_datagrams_do_not_panic() {
        let mut rng = fastrand::Rng::with_seed(42);
        let mut masks = FinalMask::default();
        let good = FinalMask {
            udp: vec![TypedMessage::pack(&proto::salamander::GeckoConfig {
                password: "abcd".into(),
                ..Default::default()
            })],
            ..Default::default()
        }
        .udp_chain()
        .unwrap();
        let peer = "[::1]:42".parse().unwrap();
        let names = [
            proto::filter::Config::full_name(),
            proto::fragment::Config::full_name(),
            proto::proxyprotocol::Config::full_name(),
            proto::header::custom::TcpConfig::full_name(),
            proto::header::custom::UdpConfig::full_name(),
            proto::noise::Config::full_name(),
            proto::salamander::Config::full_name(),
            proto::salamander::GeckoConfig::full_name(),
            proto::udphop::Config::full_name(),
            proto::sudoku::Config::full_name(),
            proto::turn::Config::full_name(),
            proto::realm::Config::full_name(),
            proto::xdns::Config::full_name(),
            proto::xicmp::Config::full_name(),
            proto::xmc::Config::full_name(),
        ];
        for i in 0..4096 {
            let mut value = vec![0; rng.usize(0..257)];
            rng.fill(&mut value);
            let n = value.len();
            let _ = good.decode(false, peer, None, Default::default, &mut value, n);
            let m = TypedMessage {
                r#type: names[i % names.len()].clone(),
                value,
            };
            masks.tcp = vec![m.clone()];
            masks.udp = vec![m];
            let _ = masks.tcp_chain();
            let _ = masks.udp_chain();
        }
    }
}
