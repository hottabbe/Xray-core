//! MASQUE CONNECT-IP transport (RFC 9484) over HTTP/2 and HTTP/3, including
//! the Cloudflare WARP client variant.
//!
//! This crate exposes the L3 tunnel API for the future `proxy/masque` layer:
//! [`MasqueClient::connect`] returns a [`MasqueConn`] carrying IP packets and
//! [`MasqueServer::listen`] yields one [`MasqueConn`] per accepted CONNECT-IP
//! request. The connection implements [`ConnectIpConn`] control operations
//! (`assign_addresses`, `advertise_route`, address requests, ...).

mod config;
mod h2;
mod h3;
mod warp;

mod client;
mod server;

use std::{
    any::Any,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use http::HeaderMap;
use quinn::VarInt;
use tokio::task::JoinHandle;
use xrustcore_session::CancellationToken;

pub use client::MasqueClient;
pub use server::MasqueServer;

use crate::{
    DialContext, ListenContext, TransportError,
    connectip::{ConnectIpConn, ConnectIpError, WriteResult},
};

/// Metadata of the CONNECT-IP request that created a tunnel.
#[derive(Clone)]
pub struct MasqueRequest {
    pub method: String,
    pub protocol: String,
    pub path: String,
    pub authority: String,
    pub headers: HeaderMap,
    /// True for the Cloudflare `cf-connect-ip`/classic CONNECT variant.
    pub warp: bool,
}

impl std::fmt::Debug for MasqueRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueRequest")
            .field("method", &self.method)
            .field("protocol", &self.protocol)
            .field("path", &self.path)
            .field("authority", &self.authority)
            .field("headers", &RequestHeaders(&self.headers))
            .field("warp", &self.warp)
            .finish()
    }
}

struct RequestHeaders<'a>(&'a HeaderMap);

impl std::fmt::Debug for RequestHeaders<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_map();
        for (name, value) in self.0 {
            if xrustcore_util::is_sensitive_header(name.as_str()) {
                debug.entry(name, &"<redacted>");
            } else {
                debug.entry(name, value);
            }
        }
        debug.finish()
    }
}

/// Rejection returned by a [`MasqueRequestFilter`] before the server sends a
/// successful CONNECT-IP response.
#[derive(Clone, Eq, PartialEq)]
pub struct MasqueReject {
    pub status: u16,
    /// Additional response headers, such as `WWW-Authenticate`.
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for MasqueReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueReject")
            .field("status", &self.status)
            .field("headers", &RejectHeaders(&self.headers))
            .finish()
    }
}

struct RejectHeaders<'a>(&'a [(String, String)]);

impl std::fmt::Debug for RejectHeaders<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(name, value)| {
                let value = if xrustcore_util::is_sensitive_header(name) {
                    "<redacted>"
                } else {
                    value
                };
                (name, value)
            }))
            .finish()
    }
}

impl MasqueReject {
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// A pre-accept decision with optional application data owned by the tunnel.
/// Use a drop guard as the data to roll back a reservation if acceptance fails.
#[derive(Default)]
pub struct MasqueAccept(Option<Box<dyn Any + Send + Sync>>);

impl std::fmt::Debug for MasqueAccept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueAccept")
            .field("has_data", &self.0.is_some())
            .finish()
    }
}

impl MasqueAccept {
    pub fn with_data<T: Any + Send + Sync>(data: T) -> Self {
        Self(Some(Box::new(data)))
    }
}

/// Called after request validation and before accepting a CONNECT-IP tunnel.
/// Returning a rejection lets the server answer with a non-2xx status (for
/// example Basic-auth 401) without creating a tunnel.
pub type MasqueRequestFilter =
    Arc<dyn Fn(&MasqueRequest) -> Result<MasqueAccept, MasqueReject> + Send + Sync>;

pub(super) enum TransportShutdown {
    H2 {
        cancel: CancellationToken,
        driver: Option<JoinHandle<()>>,
    },
    H3 {
        cancel: CancellationToken,
        conn: quinn::Connection,
    },
}

impl TransportShutdown {
    fn close(self) {
        match self {
            Self::H2 { cancel, driver } => {
                cancel.cancel();
                if let Some(driver) = driver {
                    driver.abort();
                }
            }
            Self::H3 { cancel, conn } => {
                cancel.cancel();
                conn.close(VarInt::from_u32(0x100), b"");
            }
        }
    }
}

/// A MASQUE CONNECT-IP tunnel carrying IP packets and control capsules.
pub struct MasqueConn {
    ip: ConnectIpConn,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    local_addrs: std::sync::Mutex<Vec<IpAddr>>,
    request: Option<MasqueRequest>,
    accept: MasqueAccept,
    shutdown: Mutex<Option<TransportShutdown>>,
}

impl MasqueConn {
    pub(super) fn new(
        ip: ConnectIpConn,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
        local_addrs: Vec<IpAddr>,
        request: Option<MasqueRequest>,
    ) -> Self {
        Self {
            ip,
            local,
            remote,
            local_addrs: std::sync::Mutex::new(local_addrs),
            request,
            accept: MasqueAccept::default(),
            shutdown: Mutex::new(None),
        }
    }

    pub(super) fn with_accept(mut self, accept: MasqueAccept) -> Self {
        self.accept = accept;
        self
    }

    pub(super) fn set_shutdown(&self, shutdown: TransportShutdown) {
        *self.shutdown.lock().unwrap_or_else(|e| e.into_inner()) = Some(shutdown);
    }

    pub(super) fn set_local_addrs(&self, addrs: Vec<IpAddr>) {
        *self.local_addrs.lock().unwrap_or_else(|e| e.into_inner()) = addrs;
    }

    /// Underlying CONNECT-IP connection (capsules, address/route state).
    pub fn connectip(&self) -> &ConnectIpConn {
        &self.ip
    }

    /// Local addresses assigned to the tunnel (client side after the address
    /// handshake, or WARP addresses from configuration).
    pub fn local_addrs(&self) -> Vec<IpAddr> {
        self.local_addrs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote
    }

    /// Request metadata associated with this tunnel.
    pub fn request(&self) -> Option<&MasqueRequest> {
        self.request.as_ref()
    }

    /// Take the filter's application data exactly once. A type mismatch leaves
    /// the data attached to the tunnel.
    pub fn take_accept_data<T: Any + Send + Sync>(&mut self) -> Option<T> {
        self.accept
            .0
            .take_if(|data| data.is::<T>())?
            .downcast::<T>()
            .ok()
            .map(|data| *data)
    }

    pub async fn read_packet(&self, buf: &mut [u8]) -> Result<usize, ConnectIpError> {
        self.ip.read_packet(buf).await
    }

    pub async fn write_packet(&self, packet: &[u8]) -> Result<WriteResult, ConnectIpError> {
        let result = self.ip.write_packet(packet).await;
        // Client Conn.Write retires the transport on a failed send. A
        // recoverable PacketTooBig is a successful write result here.
        if result.is_err()
            && self
                .shutdown
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
        {
            self.close().await;
        }
        result
    }

    pub fn max_packet_size(&self) -> usize {
        self.ip.max_packet_size()
    }

    /// Close the tunnel and its client-side HTTP connection.
    pub async fn close(&self) {
        self.ip.close().await;
        self.shutdown_now();
    }

    fn shutdown_now(&self) {
        if let Some(shutdown) = self
            .shutdown
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            shutdown.close();
        }
    }
}

impl Drop for MasqueConn {
    fn drop(&mut self) {
        self.shutdown_now();
    }
}

/// Build a MASQUE client tunnel from a dial context. Equivalent to
/// [`MasqueClient::connect`].
pub async fn connect(ctx: &DialContext) -> Result<MasqueConn, TransportError> {
    MasqueClient::connect(ctx).await
}

/// Bind a MASQUE server listener. Equivalent to [`MasqueServer::listen`].
pub async fn listen(ctx: &ListenContext) -> Result<MasqueServer, TransportError> {
    MasqueServer::listen(ctx).await
}

#[cfg(test)]
mod diagnostics_tests {
    use super::*;

    #[test]
    fn masque_headers_hide_credentials_and_keep_ordinary_values() {
        let mut headers = HeaderMap::new();
        headers.append(
            "authorization",
            http::HeaderValue::from_static("test-credential"),
        );
        headers.append("accept", http::HeaderValue::from_static("application/json"));
        let request = MasqueRequest {
            method: "CONNECT".into(),
            protocol: "connect-ip".into(),
            authority: "masque.test".into(),
            path: "/".into(),
            headers,
            warp: false,
        };
        let reject = MasqueReject::new(401)
            .with_header("Set-Cookie", "test-credential")
            .with_header("Accept", "application/json");
        for output in [format!("{request:?}"), format!("{reject:?}")] {
            assert!(output.contains("<redacted>"));
            assert!(output.contains("application/json"));
            assert!(!output.contains("test-credential"));
        }
    }
}
