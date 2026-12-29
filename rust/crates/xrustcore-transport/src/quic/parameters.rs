//! For Hysteria, quic-go advertises a DATAGRAM frame size independently of its
//! receive queue, omit it on the client and assume 1200 on the server. Quinn
//! ties these to the receive queue. Adapt just parameter 0x20 at the public
//! QUIC/TLS boundary; all TLS and packet protection stay with Quinn/rustls.

use std::{any::Any, sync::Arc};

use quinn::{
    ConnectError, ConnectionId, Side, VarInt,
    crypto::{
        self,
        rustls::{QuicClientConfig, QuicServerConfig},
    },
};
use quinn_proto::{TransportError, coding::Codec, transport_parameters::TransportParameters};

enum Mode {
    Omit,
    Advertise,
    Assume,
}

fn datagrams(params: &TransportParameters, mode: Mode) -> Option<TransportParameters> {
    let mut encoded = Vec::new();
    params.write(&mut encoded);
    let mut input = encoded.as_slice();
    let mut output = Vec::with_capacity(input.len() + 4);
    while !input.is_empty() {
        let start = input;
        let id = VarInt::decode(&mut input).ok()?.into_inner();
        let len = usize::try_from(VarInt::decode(&mut input).ok()?.into_inner()).ok()?;
        input = input.get(len..)?;
        if id != 0x20 {
            output.extend_from_slice(&start[..start.len() - input.len()]);
        } else if matches!(mode, Mode::Assume) {
            // Never replace a peer's explicit limit.
            return None;
        }
    }
    if !matches!(mode, Mode::Omit) {
        output.extend_from_slice(&[0x20, 2]);
        VarInt::from(super::HYSTERIA_MAX_FRAME).encode(&mut output);
    }
    // read() takes the receiving side.
    let side = if matches!(mode, Mode::Advertise) {
        Side::Client
    } else {
        Side::Server
    };
    TransportParameters::read(side, &mut output.as_slice()).ok()
}

pub(super) struct Client(pub(super) Arc<QuicClientConfig>);

impl crypto::ClientConfig for Client {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let local = datagrams(params, Mode::Omit);
        self.0
            .clone()
            .start_session(version, name, local.as_ref().unwrap_or(params))
    }
}

pub(super) struct Server(pub(super) Arc<QuicServerConfig>);

impl crypto::ServerConfig for Server {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let local = datagrams(params, Mode::Advertise);
        Box::new(Session(
            self.0
                .clone()
                .start_session(version, local.as_ref().unwrap_or(params)),
        ))
    }

    fn initial_keys(
        &self,
        version: u32,
        cid: &ConnectionId,
    ) -> Result<crypto::Keys, crypto::UnsupportedVersion> {
        self.0.initial_keys(version, cid)
    }

    fn retry_tag(&self, version: u32, cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.0.retry_tag(version, cid, packet)
    }
}

struct Session(Box<dyn crypto::Session>);

impl crypto::Session for Session {
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self
            .0
            .transport_parameters()?
            .map(|p| datagrams(&p, Mode::Assume).unwrap_or(p)))
    }

    fn initial_keys(&self, dst: &ConnectionId, side: Side) -> crypto::Keys {
        self.0.initial_keys(dst, side)
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0.handshake_data()
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.0.peer_identity()
    }
    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        self.0.early_crypto()
    }
    fn early_data_accepted(&self) -> Option<bool> {
        self.0.early_data_accepted()
    }
    fn is_handshaking(&self) -> bool {
        self.0.is_handshaking()
    }
    fn read_handshake(&mut self, data: &[u8]) -> Result<bool, TransportError> {
        self.0.read_handshake(data)
    }
    fn write_handshake(&mut self, data: &mut Vec<u8>) -> Option<crypto::Keys> {
        self.0.write_handshake(data)
    }
    fn next_1rtt_keys(&mut self) -> Option<crypto::KeyPair<Box<dyn crypto::PacketKey>>> {
        self.0.next_1rtt_keys()
    }
    fn is_valid_retry(&self, cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.0.is_valid_retry(cid, header, payload)
    }
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), crypto::ExportKeyingMaterialError> {
        self.0.export_keying_material(output, label, context)
    }
}
