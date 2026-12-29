use std::{io, sync::Arc};

use bytes::Bytes;
use http::{HeaderValue, Request};
use quinn::{
    ClientConfig, Endpoint, EndpointConfig, TokioRuntime, crypto::rustls::QuicClientConfig,
};
use quinn_proto::RandomConnectionIdGenerator;
use xrustcore_core::async_trait;
use xrustcore_net::{Address, DialOptions};
use xrustcore_session::CancellationToken;

use super::{
    AUTH, AUTH_OK, CLOSE_ERROR, Hysteria, MAX_HEADERS, PADDING, RX, Rate, Settings, UDP,
    datagram::Sessions, padding, parameters, stream::Link, udp,
};
use crate::{BoxStream, DialContext, StreamDialer, TransportError, raw, stream::with_budget, tls};

pub(super) struct Client {
    link: Arc<Link>,
    udp: Option<Arc<Sessions>>,
}

#[async_trait]
impl StreamDialer for Hysteria {
    async fn dial(&self, mut ctx: DialContext) -> Result<BoxStream, TransportError> {
        with_budget(&ctx.cancel.clone(), ctx.timeout, async {
            if let Some(tag) = ctx
                .dialer_proxy
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| ctx.stream_config.dialer_proxy())
            {
                return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
            }
            ctx.destination = udp(&ctx.destination)?;
            let slot = self.0.slot(&ctx).await;
            let client = {
                let mut cached = slot.lock().await;
                match &*cached {
                    Some(client) if client.link.conn.close_reason().is_none() => client.clone(),
                    _ => {
                        let client = Arc::new(Client::connect(&ctx).await?);
                        *cached = Some(client.clone());
                        client
                    }
                }
            };
            if ctx.hysteria_datagram {
                let sessions = client
                    .udp
                    .as_ref()
                    .ok_or(TransportError::UnsupportedSetting(
                        "Hysteria peer did not enable UDP",
                    ))?;
                return Ok(client.link.datagram(sessions.client()?, &ctx.cancel));
            }
            let (mut send, recv) = client.link.conn.open_bi().await?;
            // QUIC varint 0x401. Send it at dial so accept also works for
            // applications that wait for a greeting before their first write.
            send.write_all(&[0x44, 0x01])
                .await
                .map_err(io::Error::from)?;
            Ok(client.link.tcp(send, recv, &ctx.cancel))
        })
        .await
    }
}

impl Client {
    async fn connect(ctx: &DialContext) -> Result<Self, TransportError> {
        let (settings, tls, masks) = Settings::parse(&ctx.stream_config)?;
        raw::socket_options(ctx.stream_config.sockopt.as_ref(), false)?;
        let mut dest = ctx.destination.clone();
        if let Some(ip) = ctx.resolved_addr {
            if !matches!(dest.address, Address::Domain(_)) {
                return Err(TransportError::InvalidConfig(
                    "resolved_addr requires a domain destination",
                ));
            }
            dest.address = ip.into();
        }
        let (tls, name) = tls::Client::h3(ctx, &tls).await?;
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|_| TransportError::InvalidConfig("invalid QUIC client TLS"))?;
        let mut config = ClientConfig::new(Arc::new(parameters::Client(Arc::new(crypto))));
        let rate = Arc::new(Rate::default());
        config.transport_config(settings.transport(false, &rate));
        let mut endpoint_config = EndpointConfig::default();
        if !settings.quic.disable_chrome_parrot {
            // A dedicated UDP socket per destination allows an empty client CID.
            endpoint_config.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
        }
        let socket = DialOptions {
            connect_timeout: ctx.timeout,
            address_family: ctx.address_family,
            domain_strategy: ctx.resolve_strategy,
            ..DialOptions::default()
        }
        .dial_udp(&dest)
        .await?;
        let peer = socket.peer_addr()?;
        let local = socket.local_addr()?;
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            super::socket::wrap(socket, masks, true)?,
            Arc::new(TokioRuntime),
        )?;
        let conn = endpoint
            .connect_with(config, peer, &name)
            .map_err(io::Error::other)?
            .await?;
        let stop = CancellationToken::new();
        let link = Arc::new(Link::new(
            conn.clone(),
            rate,
            local,
            Some(stop.clone().drop_guard()),
        )?);
        let (mut driver, mut sender) = h3::client::builder()
            .max_field_section_size(MAX_HEADERS)
            .send_grease(false)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await?;
        let request = Request::post("https://hysteria/auth")
            .header(AUTH, settings.auth.clone())
            .header(RX, settings.quic.brutal_down)
            .header(PADDING, padding())
            .body(())
            .map_err(io::Error::other)?;
        let response = tokio::select! {
            result = async {
                let mut stream = sender.send_request(request).await?;
                stream.finish().await?;
                stream.recv_response().await
            } => result?,
            error = driver.wait_idle() => return Err(error.into()),
        };
        if response.status().as_u16() != AUTH_OK {
            conn.close(CLOSE_ERROR, b"");
            return Err(TransportError::HttpStatus(response.status().as_u16()));
        }
        settings.authenticated(&conn, &link.rate, response.headers());
        let udp = response
            .headers()
            .get(UDP)
            .and_then(|v| HeaderValue::to_str(v).ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("true") || s == "1")
            && conn.max_datagram_size().is_some();
        let udp = udp.then(|| Arc::new(Sessions::new()));
        let sessions = udp.clone();
        tokio::spawn(async move {
            // Dropping the last SendRequest closes the whole H3 connection.
            tokio::select! {
                () = stop.cancelled() => (),
                _ = driver.wait_idle() => (),
                _ = conn.closed() => (),
                () = async {
                    if let Some(sessions) = &sessions {
                        sessions.run(&conn, None).await;
                    } else {
                        std::future::pending().await
                    }
                } => (),
            }
            if let Some(sessions) = sessions {
                sessions.close();
            }
            drop(sender);
            drop(endpoint);
        });
        Ok(Self { link, udp })
    }
}
