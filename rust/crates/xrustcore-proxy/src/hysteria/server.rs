//! Per-stream inbound handlers. The listener owns HTTP/3 authentication,
//! connection reuse, stream dispatch and datagram session expiry.

use std::{io, sync::Arc};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use xrustcore_mux::UdpConnector;
use xrustcore_net::Network;
use xrustcore_transport::PrefixedStream;

use super::{
    HysteriaServerConfig, INVALID_TARGET, parse_target,
    protocol::{read_tcp_request, write_tcp_response},
    udp::{Datagrams, MAX_UDP_PAYLOAD},
};
use crate::{BoxStream, Connector, ProxyError, timed};

/// Handle one authenticated TCP stream (the transport removed `0x401`).
/// Dropping this future cancels the dial or relay and releases both streams.
pub async fn handle_hysteria<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &HysteriaServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    let request = timed(config.handshake_timeout, "Hysteria handshake", async {
        let addr = read_tcp_request(&mut stream).await?;
        parse_target(&addr, Network::Tcp).ok_or(ProxyError::InvalidMessage(INVALID_TARGET))
    })
    .await;
    let destination = match request {
        Ok(destination) => destination,
        Err(error) => {
            if matches!(error, ProxyError::InvalidMessage(_))
                || matches!(&error, ProxyError::Io(e) if e.kind() == io::ErrorKind::InvalidData)
            {
                let _ = respond(&mut stream, config, Some(INVALID_TARGET)).await;
            }
            return Err(error);
        }
    };

    // Xray sends OK before DispatchLink. Never inject a second header into
    // the application stream when a subsequent dial fails.
    let early = !config.confirm_after_dial || connector.inspects_payload();
    if early {
        respond(&mut stream, config, None).await?;
    }
    let mut prefix = Vec::new();
    let mut target = match timed(
        config.handshake_timeout,
        "dial",
        connector.connect_with_payload(destination, &mut stream, &mut prefix),
    )
    .await
    {
        Ok(target) => target,
        Err(error) => {
            if !early {
                let _ = respond(&mut stream, config, Some("dial failed")).await;
            }
            return Err(error);
        }
    };
    if !early {
        respond(&mut stream, config, None).await?;
    }
    let mut stream = PrefixedStream::new(prefix, stream);
    timed(config.relay_timeout, "relay", async {
        copy_bidirectional(&mut stream, &mut target).await?;
        Ok(())
    })
    .await
}

async fn respond(
    stream: &mut (impl AsyncWrite + Unpin),
    config: &HysteriaServerConfig,
    error: Option<&str>,
) -> Result<(), ProxyError> {
    timed(config.handshake_timeout, "Hysteria response", async {
        write_tcp_response(
            stream,
            error.is_none(),
            error.unwrap_or_default().as_bytes(),
        )
        .await?;
        if error.is_some() {
            stream.shutdown().await?;
        }
        Ok(())
    })
    .await
}

/// Relay one authenticated DATAGRAM session. Like Go's DispatchLink, the
/// first packet selects the flow; later packets can have different targets.
/// The mux crate's multi-target UDP interface is reused without mux framing.
pub async fn handle_hysteria_udp(
    stream: BoxStream,
    connector: &dyn UdpConnector,
    config: &HysteriaServerConfig,
) -> Result<(), ProxyError> {
    let packets = Datagrams::new(stream)?;
    let mut upload = vec![0; MAX_UDP_PAYLOAD];
    let Some((size, first)) = timed(
        config.handshake_timeout,
        "Hysteria first datagram",
        packets.recv_from(&mut upload),
    )
    .await?
    else {
        return Ok(());
    };
    let target = timed(config.handshake_timeout, "dial", async {
        Ok(connector.connect_udp(first.clone()).await?)
    })
    .await?;
    timed(config.relay_timeout, "relay", async {
        let uplink = async {
            target.send_to(&first, &upload[..size]).await?;
            while let Some((size, addr)) = packets.recv_from(&mut upload).await? {
                target.send_to(&addr, &upload[..size]).await?;
            }
            Ok(())
        };
        let downlink = async {
            let mut reply = vec![0; MAX_UDP_PAYLOAD + 1];
            loop {
                let (size, from) = target.recv_from(&mut reply).await?;
                if (1..=MAX_UDP_PAYLOAD).contains(&size) {
                    packets.send_to(&from, &reply[..size]).await?;
                }
            }
        };
        tokio::select! {
            result = uplink => result,
            result = downlink => result,
        }
    })
    .await
}
