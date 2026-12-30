//! XDrive sessions over named objects or Drive slots. The stream is plaintext; TLS, when
//! applicable, protects requests to the storage service. Xray requires the
//! upper layer to use encrypted VLESS.

mod drive;
mod listener;
#[cfg(unix)]
mod local;
mod params;
mod s3;
mod service;
pub mod slots;
mod stream;
mod template;
#[cfg(test)]
mod tests;
mod wal;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Component, Path},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use xrustcore_core::async_trait;
use xrustcore_net::Destination;
use xrustcore_proto::{
    Name,
    xray::transport::internet::{finalmask::noise, xdrive::Config},
};
use xrustcore_util::fill_random;

use crate::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamDialer, StreamListener, TransportError,
    TransportError::{InvalidConfig, UnsupportedSetting},
    TransportSettings, raw,
    stream::with_budget,
};
use params::Params;

pub(crate) struct Xdrive;

type Store = Arc<dyn Storage>;
type Result<T> = std::result::Result<T, TransportError>;

const MAX_ENTRIES: usize = 65_536;
const MAX_SEGMENT: usize = 16 << 20;
const PLACEHOLDER: StreamAddr = StreamAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));

/// The WAL only needs direct children of a prefix. A missing prefix lists as
/// empty, a missing object reads as None, and delete is idempotent. Only the
/// listener and its sessions require delete access. Last Arc drop closes a store.
#[async_trait]
trait Storage: Send + Sync {
    async fn list(&self, prefix: &str) -> Result<Vec<String>>;
    async fn put(&self, name: &str, data: Bytes) -> Result<()>;
    async fn get(&self, name: &str, limit: usize) -> Result<Option<Bytes>>;
    async fn delete(&self, name: &str) -> Result<()>;
    fn needs_commit(&self) -> bool {
        false
    }
    fn session(&self) -> Option<Store> {
        None
    }
}

fn invalid_data(message: &'static str) -> TransportError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn random_id() -> io::Result<String> {
    let mut id = [0; 16];
    fill_random(&mut id)?;
    Ok(data_encoding::HEXLOWER.encode(&id))
}

// Names also become components of flattened template keys. In particular
// neither a path separator nor Drive's '~' is allowed in a session ID.
fn safe_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
    {
        return false;
    }
    let base = name.split_once('.').map_or(name, |(base, _)| base);
    !matches!(
        base.to_ascii_uppercase().as_bytes(),
        b"CON"
            | b"PRN"
            | b"AUX"
            | b"NUL"
            | [b'C', b'O', b'M', b'1'..=b'9']
            | [b'L', b'P', b'T', b'1'..=b'9']
    )
}

enum Backend {
    #[cfg(unix)]
    Local(String),
    Template(Box<template::Template>),
    S3(Box<s3::Settings>),
    Drive(drive::Settings),
}

#[derive(Clone)]
enum Opened {
    Wal(Store),
    Drive(Arc<drive::DriveStorage>),
}

impl MemoryStreamConfig {
    /// Validate the selected protobuf and storage profile without I/O.
    pub fn validate_xdrive_settings(&self) -> Result<()> {
        Backend::parse(self).map(|_| ())
    }
}

impl Backend {
    fn parse(memory: &MemoryStreamConfig) -> Result<(Self, Params)> {
        if memory.protocol_name != "xdrive" {
            return Err(TransportError::UnsupportedTransport(
                memory.protocol_name.clone(),
            ));
        }
        let Some(TransportSettings::Typed(message)) = &memory.transport_settings else {
            return Err(InvalidConfig("missing XDrive settings"));
        };
        let c: Config = message.unpack()?;
        raw::validate_security(memory)?;
        if let Some(tag) = memory.dialer_proxy() {
            return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
        }
        let pool = service::Pool::parse(c.xmux)?;
        let params = Params::new(&c);
        let backend = match c.service.as_str() {
            "local" => {
                let path = Path::new(&c.remote_folder);
                if c.remote_folder.contains('\0')
                    || path.components().any(|c| c == Component::ParentDir)
                    || !path.components().any(|c| matches!(c, Component::Normal(_)))
                {
                    return Err(InvalidConfig("invalid XDrive local remoteFolder"));
                }
                // There is no network connection on which to apply these.
                if memory.security_type != SecurityType::None
                    || !memory.finalmask.tcp.is_empty()
                    || !memory.finalmask.udp.is_empty()
                    || memory.quic_params.is_some()
                {
                    return Err(UnsupportedSetting(
                        "security or socket masks on XDrive local",
                    ));
                }
                #[cfg(unix)]
                {
                    Self::Local(c.remote_folder)
                }
                #[cfg(not(unix))]
                return Err(UnsupportedSetting(
                    "XDrive local requires Unix directory handles",
                ));
            }
            "template" | "s3" | "google-drive" | "Google Drive" => {
                if service::h3_enabled(memory)? {
                    if matches!(c.service.as_str(), "google-drive" | "Google Drive")
                        && memory
                            .finalmask
                            .udp
                            .iter()
                            .any(|mask| mask.r#type != noise::Config::full_name())
                    {
                        return Err(InvalidConfig(
                            "XDrive HTTP/3 for Drive only supports the noise UDP mask",
                        ));
                    }
                    service::validate_h3(memory, &pool)?;
                }
                memory.finalmask.tcp_chain()?;
                raw::socket_options(memory.sockopt.as_ref(), true)?;
                match c.service.as_str() {
                    "template" => Self::Template(Box::new(template::Template::parse(c)?)),
                    "s3" => Self::S3(Box::new(s3::Settings::parse(c)?)),
                    _ => Self::Drive(drive::Settings::parse(c)?),
                }
            }
            _ => return Err(InvalidConfig("unknown XDrive service")),
        };
        Ok((backend, params))
    }

    async fn open(
        memory: &Arc<MemoryStreamConfig>,
        front: Option<&Destination>,
    ) -> Result<(Opened, Params)> {
        let (backend, params) = Self::parse(memory)?;
        // Go Dial uses the outbound destination as the default front
        // for cloud services. Host, signing authority and TLS name stay put.
        let front = front
            .filter(|_| matches!(backend, Self::S3(_) | Self::Drive(_)))
            .cloned();
        let store = match backend {
            #[cfg(unix)]
            Self::Local(root) => Opened::Wal(Arc::new(local::Local::open(root).await?)),
            Self::Template(template) => {
                Opened::Wal(Arc::new(template.open(memory.clone(), front).await?))
            }
            Self::S3(s) => Opened::Wal(Arc::new(s.open(memory.clone(), front).await?)),
            Self::Drive(d) => Opened::Drive(Arc::new(d.open(memory.clone(), front).await?)),
        };
        Ok((store, params))
    }
}

#[async_trait]
impl StreamDialer for Xdrive {
    async fn dial(&self, ctx: DialContext) -> Result<BoxStream> {
        with_budget(&ctx.cancel, ctx.timeout, async {
            if let Some(tag) = ctx.dialer_proxy.as_ref().filter(|s| !s.is_empty()) {
                return Err(TransportError::UnsupportedDialerProxy(tag.clone()));
            }
            let mut front = ctx.destination;
            if let Some(ip) = ctx.resolved_addr {
                front.address = ip.into();
            }
            let (store, params) = Backend::open(&ctx.stream_config, Some(&front)).await?;
            let id = random_id()?;
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let name = format!("sessions/{stamp}-{id}");
            match store {
                Opened::Wal(store) => {
                    store.put(&name, Bytes::new()).await?;
                    Ok(stream::start(store, &id, params, ctx.cancel.clone(), None))
                }
                Opened::Drive(store) => {
                    let session = store.announce(&id, &name, params.concurrency).await?;
                    Ok(stream::slots(session, params, ctx.cancel.clone(), None))
                }
            }
        })
        .await
    }
}

#[async_trait]
impl StreamListener for Xdrive {
    async fn listen(&self, ctx: ListenContext) -> Result<Box<dyn Listener>> {
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => Err(TransportError::Cancelled),
            result = Backend::open(&ctx.stream_config, None) => {
                let (store, params) = result?;
                Ok(listener::start(store, params, ctx.cancel.child_token()))
            }
        }
    }
}
