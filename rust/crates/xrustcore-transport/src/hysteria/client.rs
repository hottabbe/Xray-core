use std::{io, sync::Arc};

use bytes::Bytes;
use http::{HeaderValue, Request};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    AUTH, AUTH_OK, CLOSE_ERROR, Hysteria, MAX_HEADERS, PADDING, RX, Settings, UDP,
    datagram::Sessions, padding, remote_rx, stream::Link,
};
use crate::{BoxStream, DialContext, StreamDialer, TransportError, quic, raw, stream::with_budget};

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
            ctx.destination = quic::udp(&ctx.destination)?;
            let slot = self.0.slot(&ctx).await;
            let client = {
                let mut cached = slot.lock().await;
                match &*cached {
                    Some(client) if client.link.quic.conn.close_reason().is_none() => {
                        client.clone()
                    }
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
            let (mut send, recv) = client.link.quic.conn.open_bi().await?;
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
        let (settings, setup) = Settings::parse(&ctx.stream_config)?;
        raw::socket_options(ctx.stream_config.sockopt.as_ref(), false)?;
        let quic = setup.connect(ctx).await?;
        let conn = quic.conn.clone();
        let stop = CancellationToken::new();
        let link = Arc::new(Link::new(quic, Some(stop.clone().drop_guard())));
        let (mut driver, mut sender) = h3::client::builder()
            .max_field_section_size(MAX_HEADERS)
            .send_grease(false)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await?;
        let request = Request::post("https://hysteria/auth")
            .header(AUTH, settings.auth.clone())
            .header(RX, link.quic.brutal_down())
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
        link.quic.authenticated(remote_rx(response.headers()));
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
        });
        Ok(Self { link, udp })
    }
}
