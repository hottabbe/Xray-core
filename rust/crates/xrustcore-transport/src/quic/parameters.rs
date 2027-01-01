//! Hysteria QUIC transport-parameter adaptation.
//!
//! Go's Hysteria transport:
//! - server: advertises DATAGRAM frame size 1200, assumes 1200 when the peer
//!   omits it, and sends no `min_ack_delay`/`grease_quic_bit` or
//!   `disable_active_migration`;
//! - client (default ChromeParrot): omits DATAGRAM when disabled, or emits
//!   Chrome's parameter set (65536 DATAGRAM, 1472 UDP payload,
//!   version_information, google_connection_options, large-id GREASE, shuffled
//!   order, omitted default params) when enabled.
//!
//! Quinn/rustls own TLS and packet protection; only the encoded QUIC
//! transport-parameter TLVs are rewritten here at the public crypto boundary.

use std::{any::Any, sync::Arc};

use quinn::{
    ConnectError, ConnectionId, Side, VarInt,
    crypto::{
        self,
        rustls::{QuicClientConfig, QuicServerConfig},
    },
};
use quinn_proto::{TransportError, coding::Codec, transport_parameters::TransportParameters};

#[cfg(test)]
const ID_MAX_IDLE_TIMEOUT: u64 = 0x01;
const ID_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const ID_ACK_DELAY_EXPONENT: u64 = 0x0A;
const ID_MAX_ACK_DELAY: u64 = 0x0B;
const ID_DISABLE_ACTIVE_MIGRATION: u64 = 0x0C;
const ID_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0E;
const ID_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const ID_VERSION_INFORMATION: u64 = 0x11;
const ID_GOOGLE_CONNECTION_OPTIONS: u64 = 0x3128;
const ID_GREASE_QUIC_BIT: u64 = 0x2AB2;
const ID_MIN_ACK_DELAY_DRAFT07: u64 = 0xFF04DE1B;

const CHROME_MAX_UDP_PAYLOAD_SIZE: u64 = 1472;
const CHROME_MAX_DATAGRAM_FRAME_SIZE: u64 = 65536;
const HYSTERIA_MAX_DATAGRAM_FRAME_SIZE: u64 = 1200;
const HYSTERIA_MAX_UDP_PAYLOAD_SIZE: u64 = 1452;

pub(super) fn decode_tlvs(bytes: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut input = bytes;
    let mut out = Vec::new();
    while !input.is_empty() {
        let id = VarInt::decode(&mut input).ok()?.into_inner();
        let len = usize::try_from(VarInt::decode(&mut input).ok()?.into_inner()).ok()?;
        if input.len() < len {
            return None;
        }
        out.push((id, input[..len].to_vec()));
        input = &input[len..];
    }
    Some(out)
}

fn encode_tlvs(tlvs: &[(u64, Vec<u8>)]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (id, value) in tlvs {
        VarInt::from_u64(*id).ok()?.encode(&mut out);
        VarInt::from_u64(value.len() as u64).ok()?.encode(&mut out);
        out.extend_from_slice(value);
    }
    Some(out)
}

fn varint_value(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    VarInt::from_u64(value)
        .expect("small varint")
        .encode(&mut out);
    out
}

fn upsert(tlvs: &mut Vec<(u64, Vec<u8>)>, id: u64, value: Vec<u8>) {
    tlvs.retain(|(existing, _)| *existing != id);
    tlvs.push((id, value));
}

fn chrome_grease_version() -> u32 {
    let mut bytes = [0u8; 4];
    for byte in &mut bytes {
        *byte = (fastrand::u8(..) & 0xf0) | 0x0a;
    }
    u32::from_be_bytes(bytes)
}

fn chrome_version_information() -> Vec<u8> {
    let version1 = 1u32.to_be_bytes();
    let grease = chrome_grease_version().to_be_bytes();
    let available = if fastrand::bool() {
        [version1, grease]
    } else {
        [grease, version1]
    };
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&version1);
    out.extend_from_slice(&available[0]);
    out.extend_from_slice(&available[1]);
    out
}

fn chrome_grease_param() -> (u64, Vec<u8>) {
    let n_min = ((1u64 << 30) - 27).div_ceil(31);
    let n_max = ((1u64 << 62) - 1 - 27) / 31;
    let n = n_min + fastrand::u64(0..(n_max - n_min));
    let id = 31 * n + 27;
    let len = fastrand::u64(0..16) as usize;
    let mut value = vec![0u8; len];
    fastrand::fill(&mut value);
    (id, value)
}

// quic-go internal/wire.TransportParameters.Marshal (non-Chrome).
// The server still includes a token when reset responses are disabled:
// quic-go's nil-key statelessResetter also generates a private random key.
fn standard_order(tlvs: &mut Vec<(u64, Vec<u8>)>) {
    const ORDER: [u64; 16] = [5, 6, 7, 4, 8, 9, 1, 3, 11, 10, 2, 0, 14, 15, 16, 32];
    tlvs.retain(|(id, _)| *id % 31 != 27 && *id != ID_ACK_DELAY_EXPONENT);
    // MaxAckDelay (25ms) plus TimerGranularity; default exponent 3 omitted.
    upsert(tlvs, ID_MAX_ACK_DELAY, varint_value(26));
    upsert(tlvs, ID_ACTIVE_CONNECTION_ID_LIMIT, varint_value(4));
    tlvs.sort_by_key(|(id, _)| ORDER.iter().position(|v| v == id).unwrap_or(ORDER.len()));
    let mut grease = vec![0; fastrand::usize(0..16)];
    fastrand::fill(&mut grease);
    tlvs.insert(0, (27 + 31 * u64::from(fastrand::u8(..)), grease));
}

fn rewrite_client_local(params_bytes: &[u8], chrome: bool) -> Option<Vec<u8>> {
    let mut tlvs = decode_tlvs(params_bytes)?;
    // Neither Go Hysteria client sends quinn's min_ack_delay extension or the
    // grease_quic_bit transport parameter.
    tlvs.retain(|(id, _)| *id != ID_MIN_ACK_DELAY_DRAFT07 && *id != ID_GREASE_QUIC_BIT);

    if chrome {
        // Go's chromeParrotTransportParameters + marshalChrome.
        tlvs.retain(|(id, _)| {
            !matches!(
                *id,
                ID_ACK_DELAY_EXPONENT
                    | ID_MAX_ACK_DELAY
                    | ID_DISABLE_ACTIVE_MIGRATION
                    | ID_ACTIVE_CONNECTION_ID_LIMIT
            ) && *id % 31 != 27
        });
        upsert(
            &mut tlvs,
            ID_MAX_UDP_PAYLOAD_SIZE,
            varint_value(CHROME_MAX_UDP_PAYLOAD_SIZE),
        );
        upsert(
            &mut tlvs,
            ID_MAX_DATAGRAM_FRAME_SIZE,
            varint_value(CHROME_MAX_DATAGRAM_FRAME_SIZE),
        );
        upsert(
            &mut tlvs,
            ID_VERSION_INFORMATION,
            chrome_version_information(),
        );
        upsert(&mut tlvs, ID_GOOGLE_CONNECTION_OPTIONS, b"ORIG".to_vec());
        let (grease_id, grease_value) = chrome_grease_param();
        upsert(&mut tlvs, grease_id, grease_value);

        // Fisher-Yates shuffle, like Go's crypto/rand backed shuffleParams.
        let mut rng = fastrand::Rng::new();
        rng.shuffle(&mut tlvs);
    } else {
        // OmitMaxDatagramFrameSize: true (client does not advertise a local
        // limit; the server advertises 1200).
        tlvs.retain(|(id, _)| {
            *id != ID_MAX_DATAGRAM_FRAME_SIZE && *id != ID_DISABLE_ACTIVE_MIGRATION
        });
        // Quinn omits zero-valued defaults; quic-go explicitly encodes this one.
        upsert(&mut tlvs, 0x08, varint_value(0));
        standard_order(&mut tlvs);
    }
    encode_tlvs(&tlvs)
}

fn rewrite_server_local(params_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut tlvs = decode_tlvs(params_bytes)?;
    tlvs.retain(|(id, _)| {
        !matches!(
            *id,
            ID_MIN_ACK_DELAY_DRAFT07 | ID_GREASE_QUIC_BIT | ID_DISABLE_ACTIVE_MIGRATION
        )
    });
    upsert(
        &mut tlvs,
        ID_MAX_DATAGRAM_FRAME_SIZE,
        varint_value(HYSTERIA_MAX_DATAGRAM_FRAME_SIZE),
    );
    upsert(
        &mut tlvs,
        ID_MAX_UDP_PAYLOAD_SIZE,
        varint_value(HYSTERIA_MAX_UDP_PAYLOAD_SIZE),
    );
    standard_order(&mut tlvs);
    encode_tlvs(&tlvs)
}

fn assume_datagram(params_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut tlvs = decode_tlvs(params_bytes)?;
    if !tlvs.iter().any(|(id, _)| *id == ID_MAX_DATAGRAM_FRAME_SIZE) {
        tlvs.push((
            ID_MAX_DATAGRAM_FRAME_SIZE,
            varint_value(HYSTERIA_MAX_DATAGRAM_FRAME_SIZE),
        ));
    }
    encode_tlvs(&tlvs)
}

fn parse_local(params_bytes: &[u8], side: Side) -> Option<TransportParameters> {
    let mut input = params_bytes;
    TransportParameters::read(side, &mut input).ok()
}

pub(super) struct Client {
    inner: Arc<QuicClientConfig>,
    chrome: bool,
}

impl Client {
    pub(super) fn new(inner: Arc<QuicClientConfig>, chrome: bool) -> Self {
        Self { inner, chrome }
    }
}

impl crypto::ClientConfig for Client {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        // Parsing these local bytes back into TransportParameters drops
        // version_information, ORIG, large-id GREASE and the shuffled order.
        let local = rewrite_client_local(&encoded, self.chrome).unwrap_or(encoded);
        self.inner.start_session_with_params(version, name, local)
    }
}

pub(super) struct Server {
    inner: Arc<QuicServerConfig>,
}

impl Server {
    pub(super) fn new(inner: Arc<QuicServerConfig>) -> Self {
        Self { inner }
    }
}

impl crypto::ServerConfig for Server {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let local = rewrite_server_local(&encoded).unwrap_or(encoded);
        Box::new(Session(
            self.inner.clone().start_session_with_params(version, local),
        ))
    }

    fn initial_keys(
        &self,
        version: u32,
        cid: &ConnectionId,
    ) -> Result<crypto::Keys, crypto::UnsupportedVersion> {
        self.inner.initial_keys(version, cid)
    }

    fn retry_tag(&self, version: u32, cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.inner.retry_tag(version, cid, packet)
    }
}

struct Session(Box<dyn crypto::Session>);

impl crypto::Session for Session {
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(params) = self.0.transport_parameters()? else {
            return Ok(None);
        };
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let rewritten = assume_datagram(&encoded).and_then(|b| parse_local(&b, Side::Server));
        Ok(Some(rewritten.unwrap_or(params)))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tlvs(bytes: &[u8]) -> Vec<(u64, Vec<u8>)> {
        decode_tlvs(bytes).unwrap()
    }

    fn find(bytes: &[u8], id: u64) -> Option<Vec<u8>> {
        tlvs(bytes)
            .into_iter()
            .find(|(existing, _)| *existing == id)
            .map(|(_, value)| value)
    }

    fn decode_varint_value(value: &[u8]) -> u64 {
        VarInt::decode(&mut &value[..]).unwrap().into_inner()
    }

    fn sample_local_params() -> Vec<u8> {
        // Minimal client transport parameters as Quinn would encode them.
        let mut params = vec![
            (ID_MAX_IDLE_TIMEOUT, varint_value(30_000)),
            (ID_MAX_UDP_PAYLOAD_SIZE, varint_value(1472)),
            (0x04, varint_value(15 * 1024 * 1024)),
            (0x05, varint_value(6 * 1024 * 1024)),
            (0x06, varint_value(6 * 1024 * 1024)),
            (0x07, varint_value(6 * 1024 * 1024)),
            (0x08, varint_value(100)),
            (0x09, varint_value(103)),
            (0x0F, vec![]),
            (ID_MAX_DATAGRAM_FRAME_SIZE, varint_value(65535)),
            (ID_MIN_ACK_DELAY_DRAFT07, varint_value(1000)),
            (ID_GREASE_QUIC_BIT, vec![]),
            (0x1B, vec![1, 2, 3]),
        ];
        params.sort_by_key(|(id, _)| *id);
        encode_tlvs(&params).unwrap()
    }

    #[test]
    fn non_chrome_client_omits_datagram_and_quinn_extensions() {
        let out = rewrite_client_local(&sample_local_params(), false).unwrap();
        assert!(find(&out, ID_MAX_DATAGRAM_FRAME_SIZE).is_none());
        assert!(find(&out, ID_MIN_ACK_DELAY_DRAFT07).is_none());
        assert!(find(&out, ID_GREASE_QUIC_BIT).is_none());
        assert_eq!(tlvs(&out)[0].0 % 31, 27);
        assert_eq!(
            find(&out, ID_MAX_IDLE_TIMEOUT).unwrap(),
            varint_value(30_000)
        );
        // Must still be parseable as client-sent parameters.
        let parsed = parse_local(&out, Side::Server).unwrap();
        let mut reencoded = Vec::new();
        parsed.write(&mut reencoded);
        assert!(find(&reencoded, ID_MAX_DATAGRAM_FRAME_SIZE).is_none());
    }

    #[test]
    fn chrome_client_emits_go_chrome_parameter_set() {
        let out = rewrite_client_local(&sample_local_params(), true).unwrap();
        let list = tlvs(&out);
        // Omitted Chrome parameters.
        for id in [
            ID_ACK_DELAY_EXPONENT,
            ID_MAX_ACK_DELAY,
            ID_DISABLE_ACTIVE_MIGRATION,
            ID_ACTIVE_CONNECTION_ID_LIMIT,
            ID_MIN_ACK_DELAY_DRAFT07,
            ID_GREASE_QUIC_BIT,
        ] {
            assert!(find(&out, id).is_none(), "id {id:#x} must be omitted");
        }
        // Chrome pins.
        assert_eq!(
            decode_varint_value(&find(&out, ID_MAX_UDP_PAYLOAD_SIZE).unwrap()),
            1472
        );
        assert_eq!(
            decode_varint_value(&find(&out, ID_MAX_DATAGRAM_FRAME_SIZE).unwrap()),
            65536
        );
        assert_eq!(
            decode_varint_value(&find(&out, ID_MAX_IDLE_TIMEOUT).unwrap()),
            30_000
        );
        assert_eq!(
            decode_varint_value(&find(&out, 0x04).unwrap()),
            15 * 1024 * 1024
        );
        assert_eq!(
            decode_varint_value(&find(&out, 0x05).unwrap()),
            6 * 1024 * 1024
        );
        assert_eq!(decode_varint_value(&find(&out, 0x08).unwrap()), 100);
        assert_eq!(decode_varint_value(&find(&out, 0x09).unwrap()), 103);
        assert_eq!(find(&out, 0x0F).unwrap(), Vec::<u8>::new());

        // version_information: QUIC v1 + one GREASE version.
        let version = find(&out, ID_VERSION_INFORMATION).unwrap();
        assert_eq!(version.len(), 12);
        assert_eq!(&version[..4], &1u32.to_be_bytes());
        let available = [&version[4..8], &version[8..12]];
        assert!(available.contains(&&1u32.to_be_bytes()[..]));
        let grease = if available[0] == &1u32.to_be_bytes()[..] {
            available[1]
        } else {
            available[0]
        };
        assert!(grease.iter().all(|b| (b & 0x0f) == 0x0a));
        assert_eq!(find(&out, ID_GOOGLE_CONNECTION_OPTIONS).unwrap(), b"ORIG");

        // Exactly one large-id GREASE parameter with random 0..16 byte value.
        let grease: Vec<_> = list
            .iter()
            .filter(|(id, _)| *id % 31 == 27 && !(*id < 0x100))
            .collect();
        assert_eq!(grease.len(), 1);
        let (grease_id, grease_value) = grease[0];
        assert!(
            *grease_id >= (1 << 30),
            "GREASE id must use an 8-byte varint"
        );
        assert!(grease_value.len() < 16);

        // Parses back through quinn-proto and remains valid.
        let parsed = parse_local(&out, Side::Server).unwrap();
        let mut reencoded = Vec::new();
        parsed.write(&mut reencoded);
        let parsed_list = tlvs(&reencoded);
        assert!(
            parsed_list
                .iter()
                .any(|(id, _)| *id == ID_MAX_DATAGRAM_FRAME_SIZE)
        );
        // The parameter order is shuffled per connection, but the set is stable.
        let mut ids: Vec<u64> = list
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| id % 31 != 27)
            .collect();
        ids.sort_unstable();
        let mut ids2: Vec<u64> = tlvs(&rewrite_client_local(&sample_local_params(), true).unwrap())
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| id % 31 != 27)
            .collect();
        ids2.sort_unstable();
        assert_eq!(ids, ids2);
    }

    #[test]
    fn server_advertises_1200_and_strips_quinn_parameters() {
        let params = vec![
            (0x02, vec![1; 16]),
            (0x00, vec![2; 8]),
            (0x10, vec![3; 4]),
            (ID_MAX_IDLE_TIMEOUT, varint_value(30_000)),
            (ID_MAX_UDP_PAYLOAD_SIZE, varint_value(1472)),
            (0x04, varint_value(20 * 1024 * 1024)),
            (0x05, varint_value(8 * 1024 * 1024)),
            (0x06, varint_value(8 * 1024 * 1024)),
            (0x07, varint_value(8 * 1024 * 1024)),
            (0x08, varint_value(1024)),
            (0x09, varint_value(100)),
            (ID_DISABLE_ACTIVE_MIGRATION, vec![]),
            (ID_MAX_DATAGRAM_FRAME_SIZE, varint_value(65535)),
            (ID_MIN_ACK_DELAY_DRAFT07, varint_value(1000)),
            (ID_GREASE_QUIC_BIT, vec![]),
            (0x0F, vec![]),
        ];
        let encoded = encode_tlvs(&params).unwrap();
        let rewritten = rewrite_server_local(&encoded).unwrap();
        let list = tlvs(&rewritten);
        assert_eq!(list[0].0 % 31, 27);
        assert_eq!(
            list[1..].iter().map(|e| e.0).collect::<Vec<_>>(),
            [5, 6, 7, 4, 8, 9, 1, 3, 11, 2, 0, 14, 15, 16, 32]
        );
        assert_eq!(find(&rewritten, 11), Some(vec![26]));
        assert_eq!(find(&rewritten, 14), Some(vec![4]));
        assert_eq!(
            decode_varint_value(&find(&rewritten, ID_MAX_DATAGRAM_FRAME_SIZE).unwrap()),
            1200
        );
        assert_eq!(
            decode_varint_value(&find(&rewritten, ID_MAX_UDP_PAYLOAD_SIZE).unwrap()),
            1452
        );
        assert!(find(&rewritten, ID_DISABLE_ACTIVE_MIGRATION).is_none());
        assert!(find(&rewritten, ID_MIN_ACK_DELAY_DRAFT07).is_none());
        assert!(find(&rewritten, ID_GREASE_QUIC_BIT).is_none());
        let parsed = parse_local(&rewritten, Side::Client).unwrap();
        let mut roundtrip = Vec::new();
        parsed.write(&mut roundtrip);
        assert!(!roundtrip.is_empty());
    }

    #[test]
    fn server_assumes_1200_only_when_peer_omits_datagram_size() {
        let without = encode_tlvs(&[(ID_MAX_IDLE_TIMEOUT, varint_value(30_000))]).unwrap();
        let out = assume_datagram(&without).unwrap();
        assert_eq!(
            decode_varint_value(&find(&out, ID_MAX_DATAGRAM_FRAME_SIZE).unwrap()),
            1200
        );
        let with = encode_tlvs(&[(
            ID_MAX_DATAGRAM_FRAME_SIZE,
            varint_value(CHROME_MAX_DATAGRAM_FRAME_SIZE),
        )])
        .unwrap();
        let out = assume_datagram(&with).unwrap();
        assert_eq!(
            decode_varint_value(&find(&out, ID_MAX_DATAGRAM_FRAME_SIZE).unwrap()),
            65536
        );
    }
}
