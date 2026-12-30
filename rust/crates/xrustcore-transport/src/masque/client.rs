//! MASQUE client dialing over HTTP/2 or HTTP/3.

use std::{io, net::SocketAddr};

use tokio_rustls::TlsConnector;
use xrustcore_net::{Destination, Network};
use xrustcore_session::CancellationToken;

use super::{MasqueConn, MasqueRequest, TransportShutdown, config, config::Settings, h2, h3, warp};
use crate::{
    DialContext, TransportError,
    TransportError::InvalidConfig,
    connectip::{IpPrefix, MIN_PACKET_SIZE, assigned_local_addrs},
    quic, raw,
    stream::with_budget,
    tls,
};

pub struct MasqueClient;

impl MasqueClient {
    /// Dial a MASQUE CONNECT-IP server and complete the address handshake.
    pub async fn connect(ctx: &DialContext) -> Result<MasqueConn, TransportError> {
        let cancel = ctx.cancel.clone();
        with_budget(&cancel, ctx.timeout, async { connect_inner(ctx).await }).await
    }
}

struct CancelGuard {
    token: CancellationToken,
    armed: bool,
}

impl CancelGuard {
    fn new(token: CancellationToken) -> Self {
        Self { token, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.token.cancel();
        }
    }
}

fn socket_addr(addr: Option<crate::StreamAddr>) -> Option<SocketAddr> {
    match addr {
        Some(crate::StreamAddr::Ip(addr)) => Some(addr),
        _ => None,
    }
}

async fn connect_inner(ctx: &DialContext) -> Result<MasqueConn, TransportError> {
    let settings = Settings::parse(&ctx.stream_config)?;
    if let Some(tag) = ctx
        .dialer_proxy
        .as_deref()
        .filter(|tag| !tag.is_empty())
        .or_else(|| ctx.stream_config.dialer_proxy())
    {
        return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
    }
    let identity = match &settings.warp {
        Some(warp_settings) => Some(warp::client_identity(warp_settings)?),
        None => None,
    };
    let warp_spki = settings.warp.as_ref().map(|w| w.public_key.clone());
    let mut destination = ctx.clone();
    destination.destination = Destination::new(
        Network::Tcp,
        ctx.destination.address.clone(),
        ctx.destination.port,
    )?;
    let conn = if settings.uses_http2 {
        dial_h2(&settings, &destination, identity, warp_spki).await?
    } else {
        dial_h3(&settings, &destination, identity, warp_spki).await?
    };
    finish_tunnel(&settings, conn).await
}

async fn dial_h2(
    settings: &Settings,
    ctx: &DialContext,
    identity: Option<tls::ClientIdentity>,
    warp_spki: Option<Vec<u8>>,
) -> Result<MasqueConn, TransportError> {
    let (client_config, server_name, server_name_text) =
        tls::masque_client_config(ctx, settings.tls.clone(), false, identity, warp_spki)?;
    let stream = raw::dial_raw(ctx, ctx.stream_config.sockopt.as_ref()).await?;
    let local = socket_addr(stream.local_addr().ok().flatten());
    let remote = socket_addr(stream.peer_addr().ok().flatten());
    let connector = TlsConnector::from(client_config);
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(TransportError::TlsHandshake)?;
    let alpn = tls_stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let warp = settings.warp.is_some();
    let valid_alpn = if warp {
        alpn.is_none() || alpn.as_deref() == Some(b"h2")
    } else {
        alpn.as_deref() == Some(b"h2")
    };
    if !valid_alpn {
        let negotiated = alpn
            .as_deref()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        return Err(TransportError::TlsHandshake(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("server negotiated {negotiated:?} instead of h2"),
        )));
    }
    let conn_cancel = CancellationToken::new();
    let mut guard = CancelGuard::new(conn_cancel.clone());
    let mut client =
        h2::H2Client::handshake(tls_stream, local, remote, settings, conn_cancel.clone()).await?;
    let conn = client
        .connect(
            settings,
            &server_name_text,
            ctx.destination.port.get(),
            conn_cancel.clone(),
        )
        .await?;
    guard.disarm();
    Ok(conn)
}

async fn dial_h3(
    settings: &Settings,
    ctx: &DialContext,
    identity: Option<tls::ClientIdentity>,
    warp_spki: Option<Vec<u8>>,
) -> Result<MasqueConn, TransportError> {
    let tls_h3 = tls::masque_h3_settings(&ctx.stream_config)?;
    let profile = quic::Profile::Masque {
        keep_alive: settings.h3_keep_alive,
        connection_id_len: settings.h3_cid_len,
    };
    let setup = quic::Setup::parse_with_tls(&ctx.stream_config, profile, tls_h3.clone())?;
    let (client_config, _server_name, server_name_text) =
        tls::masque_client_config(ctx, tls_h3, true, identity, warp_spki)?;
    let link = setup
        .connect_rustls(ctx, client_config, server_name_text.clone())
        .await?;
    let request = config::client_request(settings, &server_name_text, ctx.destination.port.get())?;
    let conn_cancel = CancellationToken::new();
    let mut guard = CancelGuard::new(conn_cancel.clone());
    let parts = match h3::client_connect(link.conn.clone(), &request, conn_cancel.clone()).await {
        Ok(parts) => parts,
        Err(error) => {
            conn_cancel.cancel();
            link.conn.close(quinn::VarInt::from_u32(0x100), b"");
            return Err(error);
        }
    };
    let ip =
        crate::connectip::ConnectIpConn::new(parts.reader, parts.writer, parts.datagrams, false);
    let local_addrs = settings
        .warp
        .as_ref()
        .map(|w| w.local_addrs.clone())
        .unwrap_or_default();
    let remote = link.conn.remote_address();
    let metadata = MasqueRequest {
        method: "CONNECT".into(),
        protocol: if request.warp {
            "cf-connect-ip".into()
        } else {
            "connect-ip".into()
        },
        path: request.h3_path,
        authority: request.authority,
        headers: request.headers,
        warp: request.warp,
    };
    let conn = MasqueConn::new(
        ip,
        Some(link.local),
        Some(remote),
        local_addrs,
        Some(metadata),
    );
    conn.set_shutdown(TransportShutdown::H3 {
        cancel: conn_cancel,
        conn: link.conn,
    });
    guard.disarm();
    Ok(conn)
}

async fn finish_tunnel(
    settings: &Settings,
    conn: MasqueConn,
) -> Result<MasqueConn, TransportError> {
    let result: Result<(), TransportError> = async {
        let max = conn.max_packet_size();
        if max < MIN_PACKET_SIZE {
            return Err(InvalidConfig(
                "MASQUE tunnel cannot carry the minimum 1280-byte packet",
            ));
        }
        if let Some(warp) = &settings.warp {
            conn.connectip()
                .set_assigned_addresses(warp.prefixes.clone());
            conn.set_local_addrs(warp.local_addrs.clone());
        } else {
            let prefixes = [
                IpPrefix::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 32)
                    .ok_or(InvalidConfig("invalid IPv4 prefix"))?,
                IpPrefix::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 128)
                    .ok_or(InvalidConfig("invalid IPv6 prefix"))?,
            ];
            conn.connectip().request_addresses(&prefixes)?;
            loop {
                let assigned = conn.connectip().receive_address_assignment().await?;
                let local = assigned_local_addrs(assigned.as_slice());
                if !local.is_empty() {
                    conn.set_local_addrs(local);
                    break;
                }
            }
        }
        Ok(())
    }
    .await;
    if let Err(error) = result {
        conn.close().await;
        return Err(error);
    }
    Ok(conn)
}
