//! Optional in-process private listener. The Go JSON listener ordinarily
//! sits behind route12d and never receives a route key. This gate has no
//! guest/forwarding branch and no cross-process replay journal.

use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use rustls::{HandshakeKind, ProtocolVersion, ServerConfig, server::Acceptor};
use tokio_rustls::{LazyConfigAcceptor, StartHandshake, TlsStream};
use xrustcore_utls::{X25519, parse_client_hello};

use super::{Direct, Offer, Route12Config};
use crate::{BoxStream, TransportError, TransportError::Chimera};

const REJECTED: TransportError = Chimera("Route12 admission failed");
const MAX_PER_BUCKET: usize = 16384;

pub(in crate::chimera) struct Gate {
    route: Route12Config,
    seen: Mutex<BTreeMap<i64, HashSet<[u8; 32]>>>,
}

impl Gate {
    pub(in crate::chimera) fn new(route: Route12Config) -> Self {
        Self {
            route,
            seen: Mutex::default(),
        }
    }

    fn admit(&self, raw: &[u8], now: i64) -> Result<(), TransportError> {
        let bucket = self.route.verified_bucket(raw, now).ok_or(REJECTED)?;
        let hello = parse_client_hello(raw).map_err(|_| REJECTED)?;
        if !hello
            .server_name
            .is_some_and(|name| name.eq_ignore_ascii_case(&self.route.sni))
        {
            return Err(REJECTED);
        }
        let ticket = hello.extension(35).unwrap_or_default();
        if self.route.direct == Direct::Tls13Full {
            if hello.supported_versions != [0x0304]
                || hello.key_shares.len() != 1
                || hello.key_share(X25519).is_none()
                || [16, 35, 41, 42]
                    .iter()
                    .any(|id| hello.extension(*id).is_some())
            {
                return Err(REJECTED);
            }
        } else if hello.extension(23) != Some(&[][..])
            || !hello.supported_versions.contains(&0x0303)
            || (self.route.offer == Offer::NoTls13 && hello.supported_versions != [0x0303])
            || (self.route.direct == Direct::ResumeOnly && ticket.is_empty())
        {
            return Err(REJECTED);
        }
        // The authenticated SID is already a 256-bit tag over all the
        // bytes and the matched bucket. Never evict a live entry to admit
        // a new one. Check and insert under the same short lock.
        let sid = hello.session_id.try_into().map_err(|_| REJECTED)?;
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.retain(|&b, _| (now / 30 - 1..=now / 30 + 1).contains(&b));
        let live = seen.entry(bucket).or_default();
        if live.len() >= MAX_PER_BUCKET || !live.insert(sid) {
            return Err(REJECTED);
        }
        Ok(())
    }

    pub(in crate::chimera) async fn start(
        &self,
        mut socket: BoxStream,
    ) -> Result<StartHandshake<BoxStream>, TransportError> {
        let (raw, wire) = xrustcore_tls::browser::read_client_hello(&mut socket)
            .await
            .map_err(|_| REJECTED)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| REJECTED)?;
        self.admit(&raw, now.as_secs() as i64)?;
        let mut acceptor = Acceptor::default();
        let mut bytes = &wire[..];
        while !bytes.is_empty() {
            if acceptor.read_tls(&mut bytes)? == 0 {
                break;
            }
            if let Some(accepted) = acceptor.accept().map_err(|_| REJECTED)? {
                if !bytes.is_empty() {
                    return Err(REJECTED);
                }
                return Ok(StartHandshake::from_parts(accepted, socket));
            }
        }
        Err(REJECTED)
    }

    pub(in crate::chimera) async fn accept12(
        &self,
        start: StartHandshake<BoxStream>,
        tls: Arc<ServerConfig>,
    ) -> Result<BoxStream, TransportError> {
        let require_resume = self.route.direct == Direct::ResumeOnly;
        // rustls selects the ticket and builds the first flight synchronously.
        // Inspect that decision *before polling* the future that writes it.
        let mut allowed = false;
        let handshake = start.into_stream_with(tls, |conn| {
            allowed = conn.protocol_version() == Some(ProtocolVersion::TLSv1_2)
                && conn.alpn_protocol() == Some(b"h2")
                && (!require_resume || conn.handshake_kind() == Some(HandshakeKind::Resumed));
        });
        if !allowed {
            return Err(REJECTED);
        }
        Ok(Box::new(TlsStream::Server(
            handshake.await.map_err(TransportError::TlsHandshake)?,
        )))
    }
}

/// Issue a ticket on an independently bound bootstrap socket. The caller
/// supplies its own accept limits and handshake deadline. No application
/// stream can be obtained on this port.
#[derive(Clone)]
pub struct Bootstrap {
    sni: String,
    config: Arc<ServerConfig>,
}

impl Bootstrap {
    pub(in crate::chimera) fn new(sni: String, config: Arc<ServerConfig>) -> Self {
        Self { sni, config }
    }

    pub async fn issue(&self, socket: BoxStream) -> Result<(), TransportError> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), socket)
            .await
            .map_err(TransportError::TlsHandshake)?;
        if !start
            .client_hello()
            .server_name()
            .is_some_and(|s| s.eq_ignore_ascii_case(&self.sni))
        {
            return Err(REJECTED);
        }
        let mut allowed = false;
        let handshake = start.into_stream_with(self.config.clone(), |conn| {
            allowed = conn.handshake_kind() == Some(HandshakeKind::Full)
                && conn.alpn_protocol() == Some(b"h2");
        });
        if !allowed {
            return Err(REJECTED);
        }
        handshake.await.map_err(TransportError::TlsHandshake)?;
        Ok(())
    }
}
