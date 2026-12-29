//! Shadowsocks 2022 (SIP022) TCP request and response header codecs.

use xrustcore_net::{Destination, Network};

use super::aead::{StreamReader, StreamWriter};
use super::kdf::{decrypt_eih, derive_user_psk_hash, encrypt_eih};
use super::{
    AEAD_TAG_SIZE, AES_BLOCK_SIZE, CipherMethod, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER,
    MAX_PACKET_SIZE, MAX_PADDING_LENGTH, REQUEST_HEADER_FIXED_CHUNK_LENGTH, Shadowsocks2022Error,
    encode_address_port, parse_address_port, validate_timestamp,
};

fn check_psk(method: CipherMethod, psk: &[u8]) -> Result<(), Shadowsocks2022Error> {
    if psk.len() != method.key_salt_length() {
        return Err(Shadowsocks2022Error::InvalidKeyLength {
            expected: method.key_salt_length(),
            actual: psk.len(),
        });
    }
    Ok(())
}

fn check_salt(method: CipherMethod, salt: &[u8]) -> Result<(), Shadowsocks2022Error> {
    if salt.len() != method.key_salt_length() {
        return Err(Shadowsocks2022Error::InvalidSaltLength {
            expected: method.key_salt_length(),
            actual: salt.len(),
        });
    }
    Ok(())
}

/// Decoded client TCP request header plus a stream reader positioned after the
/// variable-length header chunk.
#[derive(Debug)]
pub struct DecodedClientRequest {
    /// Client salt (also used to derive the session key).
    pub salt: Vec<u8>,
    /// Client timestamp in seconds from the fixed header.
    pub timestamp: u64,
    /// Requested TCP destination.
    pub destination: Destination,
    /// Early data carried in the variable-length header.
    pub early_data: Vec<u8>,
    /// Declared padding length.
    pub padding_len: usize,
    /// Declared variable header length.
    pub var_header_len: usize,
    /// Input bytes consumed (salt, optional EIH, fixed and variable chunks).
    pub consumed: usize,
    /// Stream reader positioned at nonce 2 for subsequent request chunks.
    pub reader: StreamReader,
}

/// Decoded server TCP response header plus a stream reader positioned after
/// the optional initial payload.
#[derive(Debug)]
pub struct DecodedServerResponse {
    /// Server salt from the wire.
    pub salt: Vec<u8>,
    /// Server timestamp in seconds from the fixed header.
    pub timestamp: u64,
    /// Initial response payload sealed directly after the fixed header.
    pub initial_payload: Vec<u8>,
    /// Input bytes consumed (server salt, fixed chunk, initial payload chunk).
    pub consumed: usize,
    /// Stream reader positioned at nonce 2 when an initial payload was present,
    /// otherwise nonce 1.
    pub reader: StreamReader,
}

/// Parsed fixed-length server response header chunk
/// (`type || timestamp || echoed client salt || initial payload length`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedServerFixedHeader {
    /// Server timestamp in seconds from the fixed header.
    pub timestamp: u64,
    /// Declared initial response payload length.
    pub initial_payload_len: usize,
}

fn parse_server_fixed_header(
    reader: &mut StreamReader,
    method: CipherMethod,
    client_salt: &[u8],
    fixed_cipher: &[u8],
    now: i64,
) -> Result<DecodedServerFixedHeader, Shadowsocks2022Error> {
    check_salt(method, client_salt)?;
    let salt_len = method.key_salt_length();
    let fixed_plain_len = 1 + 8 + salt_len + 2;
    let fixed_cipher_len = fixed_plain_len + AEAD_TAG_SIZE;
    let fixed_cipher = fixed_cipher
        .get(..fixed_cipher_len)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let fixed_plain = reader.open_raw(fixed_cipher)?;
    if fixed_plain.len() != fixed_plain_len {
        return Err(Shadowsocks2022Error::Authentication);
    }
    let header_type = *fixed_plain
        .first()
        .ok_or(Shadowsocks2022Error::Authentication)?;
    if header_type != HEADER_TYPE_SERVER {
        return Err(Shadowsocks2022Error::BadHeaderType(header_type));
    }
    let timestamp_bytes = fixed_plain
        .get(1..9)
        .ok_or(Shadowsocks2022Error::Authentication)?;
    let timestamp = u64::from_be_bytes(
        timestamp_bytes
            .try_into()
            .map_err(|_| Shadowsocks2022Error::Authentication)?,
    );
    validate_timestamp(timestamp, now)?;
    let echoed_salt = fixed_plain
        .get(9..9 + salt_len)
        .ok_or(Shadowsocks2022Error::Authentication)?;
    if echoed_salt != client_salt {
        return Err(Shadowsocks2022Error::BadRequestSalt);
    }
    let length_bytes = fixed_plain
        .get(9 + salt_len..11 + salt_len)
        .ok_or(Shadowsocks2022Error::Authentication)?;
    let [high, low] = length_bytes
        .try_into()
        .map_err(|_| Shadowsocks2022Error::Authentication)?;
    let initial_payload_len = usize::from(u16::from_be_bytes([high, low]));
    Ok(DecodedServerFixedHeader {
        timestamp,
        initial_payload_len,
    })
}

/// Decodes only the fixed-length server response header chunk, returning the
/// server timestamp and declared initial payload length without requiring the
/// optional initial payload chunk.
///
/// This is a streaming helper for async clients; [`decode_server_response`]
/// can be used once the initial payload (if any) is available.
pub fn decode_server_fixed_header(
    method: CipherMethod,
    psk: &[u8],
    client_salt: &[u8],
    server_salt: &[u8],
    fixed_cipher: &[u8],
    now: i64,
) -> Result<DecodedServerFixedHeader, Shadowsocks2022Error> {
    check_psk(method, psk)?;
    check_salt(method, client_salt)?;
    check_salt(method, server_salt)?;
    let mut reader = StreamReader::new(method, psk, server_salt)?;
    parse_server_fixed_header(&mut reader, method, client_salt, fixed_cipher, now)
}

#[allow(clippy::too_many_arguments)]
fn encode_client_request_inner(
    method: CipherMethod,
    psk_list: &[Vec<u8>],
    destination: &Destination,
    client_salt: &[u8],
    timestamp: u64,
    padding: &[u8],
    early_data: &[u8],
    output: &mut Vec<u8>,
) -> Result<StreamWriter, Shadowsocks2022Error> {
    if psk_list.is_empty() {
        return Err(Shadowsocks2022Error::EmptyPskList);
    }
    if method.is_chacha() && psk_list.len() > 1 {
        return Err(Shadowsocks2022Error::MultiKeyChaCha);
    }
    check_salt(method, client_salt)?;
    for psk in psk_list {
        check_psk(method, psk)?;
    }
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(Shadowsocks2022Error::PaddingTooLarge {
            length: padding.len(),
            max: MAX_PADDING_LENGTH,
        });
    }

    let mut address = Vec::new();
    encode_address_port(destination, &mut address)?;
    let var_header_len = address
        .len()
        .checked_add(2)
        .and_then(|value| value.checked_add(padding.len()))
        .and_then(|value| value.checked_add(early_data.len()))
        .ok_or(Shadowsocks2022Error::HeaderTooLarge(usize::MAX))?;
    let var_header_len_u16 = u16::try_from(var_header_len)
        .map_err(|_| Shadowsocks2022Error::HeaderTooLarge(var_header_len))?;
    if var_header_len == 0 {
        return Err(Shadowsocks2022Error::InvalidRequest);
    }

    let final_psk = psk_list.last().ok_or(Shadowsocks2022Error::EmptyPskList)?;
    let mut writer = StreamWriter::new(method, final_psk, client_salt)?;

    let mut encoded = Vec::new();
    encoded.extend_from_slice(client_salt);
    for (index, current_psk) in psk_list[..psk_list.len() - 1].iter().enumerate() {
        let next_psk = psk_list
            .get(index + 1)
            .ok_or(Shadowsocks2022Error::EmptyPskList)?;
        let next_hash = derive_user_psk_hash(next_psk);
        let eih = encrypt_eih(method, current_psk, client_salt, &next_hash)?;
        encoded.extend_from_slice(&eih);
    }

    let mut fixed = [0u8; REQUEST_HEADER_FIXED_CHUNK_LENGTH];
    fixed[0] = HEADER_TYPE_CLIENT;
    fixed[1..9].copy_from_slice(&timestamp.to_be_bytes());
    fixed[9..11].copy_from_slice(&var_header_len_u16.to_be_bytes());
    encoded.extend_from_slice(&writer.seal_raw(&fixed)?);

    let mut variable = Vec::with_capacity(var_header_len);
    variable.extend_from_slice(&address);
    let padding_len =
        u16::try_from(padding.len()).map_err(|_| Shadowsocks2022Error::PaddingTooLarge {
            length: padding.len(),
            max: MAX_PADDING_LENGTH,
        })?;
    variable.extend_from_slice(&padding_len.to_be_bytes());
    variable.extend_from_slice(padding);
    variable.extend_from_slice(early_data);
    encoded.extend_from_slice(&writer.seal_raw(&variable)?);

    output.extend_from_slice(&encoded);
    Ok(writer)
}

/// Encodes a SIP022 client TCP request header into `output` and returns a
/// stream writer positioned for subsequent request body chunks.
///
/// `psk_list` supports multi-key relay chains for AES methods; the last PSK is
/// the final destination PSK. `timestamp`, `padding` and `early_data` are
/// explicit for deterministic vectors. `output` is unchanged on error.
#[allow(clippy::too_many_arguments)]
pub fn encode_client_request(
    method: CipherMethod,
    psk_list: &[Vec<u8>],
    destination: &Destination,
    client_salt: &[u8],
    timestamp: u64,
    padding: &[u8],
    early_data: &[u8],
    output: &mut Vec<u8>,
) -> Result<StreamWriter, Shadowsocks2022Error> {
    encode_client_request_inner(
        method,
        psk_list,
        destination,
        client_salt,
        timestamp,
        padding,
        early_data,
        output,
    )
}

/// Parsed fixed-length client request header chunk
/// (`type || timestamp || variable header length`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedClientFixedHeader {
    /// Client timestamp in seconds from the fixed header.
    pub timestamp: u64,
    /// Declared variable header length.
    pub var_header_len: usize,
}

fn parse_client_fixed_header(
    reader: &mut StreamReader,
    fixed_cipher: &[u8],
    now: i64,
) -> Result<DecodedClientFixedHeader, Shadowsocks2022Error> {
    let fixed_cipher_len = REQUEST_HEADER_FIXED_CHUNK_LENGTH + AEAD_TAG_SIZE;
    let fixed_cipher = fixed_cipher
        .get(..fixed_cipher_len)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let fixed_plain = reader.open_raw(fixed_cipher)?;
    if fixed_plain.len() != REQUEST_HEADER_FIXED_CHUNK_LENGTH {
        return Err(Shadowsocks2022Error::Authentication);
    }
    let header_type = *fixed_plain
        .first()
        .ok_or(Shadowsocks2022Error::Authentication)?;
    if header_type != HEADER_TYPE_CLIENT {
        return Err(Shadowsocks2022Error::BadHeaderType(header_type));
    }
    let timestamp_bytes = fixed_plain
        .get(1..9)
        .ok_or(Shadowsocks2022Error::Authentication)?;
    let timestamp = u64::from_be_bytes(
        timestamp_bytes
            .try_into()
            .map_err(|_| Shadowsocks2022Error::Authentication)?,
    );
    validate_timestamp(timestamp, now)?;
    let length_bytes = fixed_plain
        .get(9..REQUEST_HEADER_FIXED_CHUNK_LENGTH)
        .ok_or(Shadowsocks2022Error::Authentication)?;
    let [high, low] = length_bytes
        .try_into()
        .map_err(|_| Shadowsocks2022Error::Authentication)?;
    let var_header_len = usize::from(u16::from_be_bytes([high, low]));
    if var_header_len == 0 {
        return Err(Shadowsocks2022Error::InvalidRequest);
    }
    Ok(DecodedClientFixedHeader {
        timestamp,
        var_header_len,
    })
}

/// Decodes only the fixed-length client request header chunk
/// (`type || timestamp || variable header length`), returning its timestamp
/// and variable header length without requiring the variable header chunk.
///
/// This is a streaming helper for async servers; full request validation is
/// still performed by [`decode_client_request`] or
/// [`decode_client_request_with_user_psk`] once the variable header arrives.
pub fn decode_client_fixed_header(
    method: CipherMethod,
    psk: &[u8],
    salt: &[u8],
    fixed_cipher: &[u8],
    now: i64,
) -> Result<DecodedClientFixedHeader, Shadowsocks2022Error> {
    check_psk(method, psk)?;
    check_salt(method, salt)?;
    let mut reader = StreamReader::new(method, psk, salt)?;
    parse_client_fixed_header(&mut reader, fixed_cipher, now)
}

struct DecodedRequestBody {
    timestamp: u64,
    destination: Destination,
    early_data: Vec<u8>,
    padding_len: usize,
    var_header_len: usize,
    consumed: usize,
    reader: StreamReader,
}

fn decode_request_body(
    method: CipherMethod,
    psk: &[u8],
    salt: &[u8],
    body: &[u8],
    now: i64,
) -> Result<DecodedRequestBody, Shadowsocks2022Error> {
    let fixed_cipher_len = REQUEST_HEADER_FIXED_CHUNK_LENGTH + AEAD_TAG_SIZE;
    let fixed_cipher = body
        .get(..fixed_cipher_len)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let mut reader = StreamReader::new(method, psk, salt)?;
    let fixed = parse_client_fixed_header(&mut reader, fixed_cipher, now)?;
    let timestamp = fixed.timestamp;
    let var_header_len = fixed.var_header_len;
    let var_cipher_len = var_header_len
        .checked_add(AEAD_TAG_SIZE)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let var_start = fixed_cipher_len;
    let var_end = var_start
        .checked_add(var_cipher_len)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let var_cipher = body
        .get(var_start..var_end)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let var_plain = reader.open_raw(var_cipher)?;
    let (destination, addr_len) = parse_address_port(&var_plain, Network::Tcp)?;
    let padding_offset = addr_len
        .checked_add(2)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let padding_bytes = var_plain
        .get(addr_len..padding_offset)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let padding_len = usize::from(u16::from_be_bytes([padding_bytes[0], padding_bytes[1]]));
    let payload_offset = padding_offset
        .checked_add(padding_len)
        .ok_or(Shadowsocks2022Error::NoPadding)?;
    if var_plain.len() < payload_offset {
        return Err(Shadowsocks2022Error::NoPadding);
    }
    let early_data = var_plain
        .get(payload_offset..)
        .ok_or(Shadowsocks2022Error::NoPadding)?
        .to_vec();
    if padding_len == 0 && early_data.is_empty() {
        return Err(Shadowsocks2022Error::EmptyRequest);
    }
    Ok(DecodedRequestBody {
        timestamp,
        destination,
        early_data,
        padding_len,
        var_header_len,
        consumed: var_end,
        reader,
    })
}

/// Decodes a single-user client TCP request (salt followed by fixed and
/// variable header chunks). `now` is the Unix timestamp used for the ±30s
/// check, keeping the codec deterministic.
pub fn decode_client_request(
    method: CipherMethod,
    psk: &[u8],
    input: &[u8],
    now: i64,
) -> Result<DecodedClientRequest, Shadowsocks2022Error> {
    check_psk(method, psk)?;
    let salt_len = method.key_salt_length();
    let salt = input
        .get(..salt_len)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let body = input
        .get(salt_len..)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let parts = decode_request_body(method, psk, salt, body, now)?;
    let consumed = salt_len
        .checked_add(parts.consumed)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    Ok(DecodedClientRequest {
        salt: salt.to_vec(),
        timestamp: parts.timestamp,
        destination: parts.destination,
        early_data: parts.early_data,
        padding_len: parts.padding_len,
        var_header_len: parts.var_header_len,
        consumed,
        reader: parts.reader,
    })
}

/// Decodes a multi-user/relay client TCP request (`salt || EIH || fixed || var`)
/// by decrypting the EIH with `master_psk` and looking up the user PSK hash.
///
/// `lookup` receives the 16-byte user PSK hash and returns the matching user
/// PSK. All returned `consumed` offsets are relative to `input`.
pub fn decode_client_request_with_user_psk<F>(
    method: CipherMethod,
    master_psk: &[u8],
    input: &[u8],
    now: i64,
    lookup: F,
) -> Result<DecodedClientRequest, Shadowsocks2022Error>
where
    F: FnOnce(&[u8; AES_BLOCK_SIZE]) -> Option<Vec<u8>>,
{
    check_psk(method, master_psk)?;
    let salt_len = method.key_salt_length();
    let salt = input
        .get(..salt_len)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let eih = input
        .get(salt_len..salt_len + AES_BLOCK_SIZE)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let hash = decrypt_eih(method, master_psk, salt, eih)?;
    let user_psk = lookup(&hash).ok_or(Shadowsocks2022Error::InvalidRequest)?;
    check_psk(method, &user_psk)?;
    let body_start = salt_len + AES_BLOCK_SIZE;
    let body = input
        .get(body_start..)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let parts = decode_request_body(method, &user_psk, salt, body, now)?;
    let consumed = body_start
        .checked_add(parts.consumed)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    Ok(DecodedClientRequest {
        salt: salt.to_vec(),
        timestamp: parts.timestamp,
        destination: parts.destination,
        early_data: parts.early_data,
        padding_len: parts.padding_len,
        var_header_len: parts.var_header_len,
        consumed,
        reader: parts.reader,
    })
}

/// Encodes a SIP022 server TCP response header (and optional initial payload
/// sealed directly after the fixed header) into `output`, returning a stream
/// writer positioned for subsequent response chunks.
///
/// `output` is unchanged on error.
#[allow(clippy::too_many_arguments)]
pub fn encode_server_response(
    method: CipherMethod,
    psk: &[u8],
    client_salt: &[u8],
    server_salt: &[u8],
    timestamp: u64,
    initial_payload: &[u8],
    output: &mut Vec<u8>,
) -> Result<StreamWriter, Shadowsocks2022Error> {
    check_psk(method, psk)?;
    check_salt(method, client_salt)?;
    check_salt(method, server_salt)?;
    if initial_payload.len() > MAX_PACKET_SIZE {
        return Err(Shadowsocks2022Error::PayloadTooLarge {
            length: initial_payload.len(),
            max: MAX_PACKET_SIZE,
        });
    }
    let initial_len = u16::try_from(initial_payload.len()).map_err(|_| {
        Shadowsocks2022Error::PayloadTooLarge {
            length: initial_payload.len(),
            max: MAX_PACKET_SIZE,
        }
    })?;
    let mut writer = StreamWriter::new(method, psk, server_salt)?;
    let fixed_len = 1 + 8 + method.key_salt_length() + 2;
    let mut fixed = Vec::with_capacity(fixed_len);
    fixed.push(HEADER_TYPE_SERVER);
    fixed.extend_from_slice(&timestamp.to_be_bytes());
    fixed.extend_from_slice(client_salt);
    fixed.extend_from_slice(&initial_len.to_be_bytes());

    let mut encoded = Vec::new();
    encoded.extend_from_slice(server_salt);
    encoded.extend_from_slice(&writer.seal_raw(&fixed)?);
    if !initial_payload.is_empty() {
        encoded.extend_from_slice(&writer.seal_raw(initial_payload)?);
    }
    output.extend_from_slice(&encoded);
    Ok(writer)
}

/// Decodes a SIP022 server TCP response header and optional initial payload.
/// `now` is the Unix timestamp used for the ±30s check; `client_salt` is
/// compared against the echoed salt in the fixed header.
pub fn decode_server_response(
    method: CipherMethod,
    psk: &[u8],
    client_salt: &[u8],
    input: &[u8],
    now: i64,
) -> Result<DecodedServerResponse, Shadowsocks2022Error> {
    check_psk(method, psk)?;
    check_salt(method, client_salt)?;
    let salt_len = method.key_salt_length();
    let fixed_plain_len = 1 + 8 + salt_len + 2;
    let fixed_cipher_len = fixed_plain_len + AEAD_TAG_SIZE;
    let header_len = salt_len
        .checked_add(fixed_cipher_len)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    if input.len() < header_len {
        return Err(Shadowsocks2022Error::PacketTooShort);
    }
    let server_salt = &input[..salt_len];
    let fixed_cipher = &input[salt_len..header_len];
    let mut reader = StreamReader::new(method, psk, server_salt)?;
    let fixed = parse_server_fixed_header(&mut reader, method, client_salt, fixed_cipher, now)?;
    let timestamp = fixed.timestamp;
    let initial_len = fixed.initial_payload_len;
    let mut consumed = header_len;
    let mut initial_payload = Vec::new();
    if initial_len > 0 {
        let initial_cipher_len = initial_len
            .checked_add(AEAD_TAG_SIZE)
            .ok_or(Shadowsocks2022Error::PacketTooShort)?;
        let end = header_len
            .checked_add(initial_cipher_len)
            .ok_or(Shadowsocks2022Error::PacketTooShort)?;
        let initial_cipher = input
            .get(header_len..end)
            .ok_or(Shadowsocks2022Error::PacketTooShort)?;
        initial_payload = reader.open_raw(initial_cipher)?;
        if initial_payload.len() != initial_len {
            return Err(Shadowsocks2022Error::Authentication);
        }
        consumed = end;
    }
    Ok(DecodedServerResponse {
        salt: server_salt.to_vec(),
        timestamp,
        initial_payload,
        consumed,
        reader,
    })
}
