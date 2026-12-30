//! VMess Mux (`0x03`) client helpers.
//!
//! Go `proxy/vmess/encoding/client.go` skips the address/port field whenever
//! the command is `Mux` (`if header.Command != protocol.RequestCommandMux`),
//! exactly like VLESS. The server substitutes the virtual destination
//! `v1.mux.cool:0` while decoding; real targets arrive in mux.cool `New`
//! frames inside the VMess body stream. A VMess Mux carrier is therefore the
//! encrypted body stream (`VmessStream`) handed to an ordinary
//! `xrustcore_mux::MuxClient`.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use xrustcore_mux::{BoxStream as MuxBoxStream, MuxClient, MuxOptions};
use xrustcore_net::{Address, Destination, Network, Port};

use super::client::{
    VmessClientConfig, VmessHandshakeInputs, prepare_request, read_response_header,
    with_pending_response, write_request_wire,
};
use super::stream::VmessStream;
use super::{MUX_DOMAIN, RequestCommand};
use crate::ProxyError;

/// Client type for a VMess Mux session (`MuxClient` over a [`VmessStream`]).
pub type VmessMuxClient<S> = MuxClient<VmessStream<S>>;

/// Optimistic VMess Mux client whose response header is validated lazily.
pub type OptimisticVmessMuxClient = MuxClient<VmessStream<MuxBoxStream>>;

fn mux_destination() -> Destination {
    Destination {
        network: Network::Tcp,
        address: Address::Domain(MUX_DOMAIN.to_owned()),
        port: Port::default(),
    }
}

fn prepare_mux_request(
    config: &VmessClientConfig,
) -> Result<super::client::PreparedRequest, ProxyError> {
    prepare_request(
        config,
        RequestCommand::Mux,
        mux_destination(),
        &VmessHandshakeInputs::default(),
        |_writer, _wire| Ok(()),
    )
}

/// Performs the VMess Mux handshake with client-default mux options.
///
/// Sends the Mux (`0x03`) request header (no address field, matching Go),
/// reads and validates the AEAD response header, and wraps the decrypted body
/// stream in a [`MuxClient`]. Bytes after the response header remain in the
/// stream and are consumed by the mux reader, so early frames are not lost.
///
/// Use [`MuxClient::open_stream`] for TCP logical streams and
/// [`MuxClient::open_udp_session`] for UDP/XUDP datagram sessions (the server
/// needs a UDP connector for the latter).
pub async fn connect_vmess_mux<S>(
    stream: S,
    config: &VmessClientConfig,
) -> Result<VmessMuxClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_vmess_mux_with_options(stream, config, MuxOptions::client_default()).await
}

/// Performs the VMess Mux handshake with explicit [`MuxOptions`].
pub async fn connect_vmess_mux_with_options<S>(
    mut stream: S,
    config: &VmessClientConfig,
    options: MuxOptions,
) -> Result<VmessMuxClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prepared = prepare_mux_request(config)?;
    write_request_wire(&mut stream, config.handshake_timeout, &prepared.wire).await?;
    let _response = crate::timed(
        config.handshake_timeout,
        "VMess response",
        read_response_header(
            &mut stream,
            &prepared.response_keys,
            prepared.response_header,
            prepared.behavior_seed,
        ),
    )
    .await?;
    let vmess = VmessStream::new_client(
        stream,
        prepared.body_key,
        prepared.body_iv,
        prepared.security,
        config.option,
        !config.no_termination_signal,
    )?;
    Ok(MuxClient::new(vmess, options))
}

/// Optimistic VMess Mux handshake for servers that flush the response header
/// lazily (including Go Xray).
///
/// Writes the Mux request header and returns a [`MuxClient`] immediately. The
/// response header is validated under `config.handshake_timeout` by the first
/// body read (the mux reader task). Any validation failure closes the carrier
/// and fails its logical streams.
pub async fn connect_vmess_mux_optimistic<S>(
    stream: S,
    config: &VmessClientConfig,
    options: MuxOptions,
) -> Result<OptimisticVmessMuxClient, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_vmess_mux_optimistic_with_response_timeout(stream, config, options, None).await
}

/// Opens an optimistic VMess Mux carrier with an optional separate deadline
/// for the first byte of the response, which may depend on application traffic.
/// The request write and remaining response header use `config.handshake_timeout`.
pub async fn connect_vmess_mux_optimistic_with_response_timeout<S>(
    mut stream: S,
    config: &VmessClientConfig,
    options: MuxOptions,
    response_start_timeout: Option<Duration>,
) -> Result<OptimisticVmessMuxClient, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prepared = prepare_mux_request(config)?;
    write_request_wire(&mut stream, config.handshake_timeout, &prepared.wire).await?;
    let pending = with_pending_response(
        stream,
        prepared.response_keys,
        prepared.response_header,
        config.handshake_timeout,
        response_start_timeout,
        prepared.behavior_seed,
    );
    let boxed: MuxBoxStream = Box::new(pending);
    let vmess = VmessStream::new_client(
        boxed,
        prepared.body_key,
        prepared.body_iv,
        prepared.security,
        config.option,
        !config.no_termination_signal,
    )?;
    Ok(MuxClient::new(vmess, options))
}
