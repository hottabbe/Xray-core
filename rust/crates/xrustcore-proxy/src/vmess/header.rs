//! VMess plaintext and AEAD request/response header codecs.
//!
//! The plaintext request layout follows Go `proxy/vmess/encoding/client.go`
//! and `server.go`. Request AEAD sealing/opening matches
//! `SealVMessAEADHeader` / `OpenVMessAEADHeader`; response headers use the
//! AES-GCM blocks from `EncodeResponseHeader` / `DecodeResponseHeader`.

use xrustcore_net::{Address, AddressCodec, Destination, Network, Port};

use super::aead::{
    AUTH_ID_LEN, CONNECTION_NONCE_LEN, aes_gcm_decrypt, aes_gcm_encrypt, decode_auth_id, kdf12,
    open_aead_request_header, seal_aead_request_header,
};
use super::kdf::{
    KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
    KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV, KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY, kdf,
    kdf16,
};
use super::{
    RequestCommand, RequestOption, ResponseOption, SecurityType, VMESS_VERSION, VmessError,
};

/// Length of the request body IV.
pub const BODY_IV_LEN: usize = 16;
/// Length of the request body key.
pub const BODY_KEY_LEN: usize = 16;
/// Virtual destination written in decoded Mux request headers.
pub const MUX_DOMAIN: &str = "v1.mux.cool";

const RESPONSE_HEADER_PLAIN_LEN: usize = 4;
const AEAD_LENGTH_CIPHERTEXT_LEN: usize = 2 + 16;
const AEAD_TAG_LEN: usize = 16;

/// Decoded VMess request header fields.
#[derive(Clone, Eq, PartialEq)]
pub struct RequestHeader {
    /// Protocol version byte; must be [`VMESS_VERSION`].
    pub version: u8,
    /// 16-byte body initialization vector.
    pub body_iv: [u8; BODY_IV_LEN],
    /// 16-byte body key.
    pub body_key: [u8; BODY_KEY_LEN],
    /// Random byte echoed in the response header.
    pub response_header: u8,
    /// Request option bits.
    pub option: RequestOption,
    /// Body cipher security type.
    pub security: SecurityType,
    /// Request command.
    pub command: RequestCommand,
    /// Target destination; ignored for Mux and replaced with `v1.mux.cool`.
    pub destination: Destination,
}

impl std::fmt::Debug for RequestHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestHeader")
            .field("version", &self.version)
            .field("body_iv", &"<redacted>")
            .field("body_key", &"<redacted>")
            .field("response_header", &self.response_header)
            .field("option", &self.option)
            .field("security", &self.security)
            .field("command", &self.command)
            .field("destination", &self.destination)
            .finish()
    }
}

/// Decoded VMess response header fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResponseHeader {
    /// Response header byte matching the request's `response_header` value.
    pub response_header: u8,
    /// Response option bits.
    pub option: ResponseOption,
}

/// Computes Go `vmess/encoding.Authenticate`, FNV-1a 32-bit over `data`.
pub fn authenticate(data: &[u8]) -> u32 {
    const OFFSET_BASIS: u32 = 0x811c_9dc5;
    const PRIME: u32 = 0x0100_0193;
    let mut hash = OFFSET_BASIS;
    for &byte in data {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn virtual_mux_destination() -> Destination {
    Destination {
        network: Network::Tcp,
        address: Address::Domain(MUX_DOMAIN.to_owned()),
        port: Port::default(),
    }
}

/// Encodes a plaintext VMess request header and appends it to `output`.
///
/// `padding` must be at most 15 bytes; its length is stored in the upper
/// nibble of the security byte. The FNV-1a checksum covers every preceding
/// header byte, matching Go `ClientSession.EncodeRequestHeader`. The function
/// leaves `output` unchanged on error.
pub fn encode_request_header_plain(
    header: &RequestHeader,
    padding: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), VmessError> {
    let start = output.len();
    let result = (|| {
        if header.version != VMESS_VERSION {
            return Err(VmessError::InvalidVersion(header.version));
        }
        if !header.security.is_supported() {
            return Err(VmessError::UnsupportedSecurity(header.security.as_u8()));
        }
        let padding_len =
            u8::try_from(padding.len()).map_err(|_| VmessError::PaddingTooLarge(padding.len()))?;
        if padding_len > 15 {
            return Err(VmessError::PaddingTooLarge(padding.len()));
        }
        if !header.command.is_mux() && header.destination.network != header.command.network() {
            return Err(VmessError::NetworkMismatch(header.destination.network));
        }

        output.push(header.version);
        output.extend_from_slice(&header.body_iv);
        output.extend_from_slice(&header.body_key);
        output.push(header.response_header);
        output.push(header.option.bits());
        output.push((padding_len << 4) | header.security.as_u8());
        output.push(0);
        output.push(header.command.as_u8());
        if !header.command.is_mux() {
            AddressCodec::Xray.encode(
                &header.destination.address,
                header.destination.port,
                output,
            )?;
        }
        output.extend_from_slice(padding);
        let checksum = authenticate(&output[start..]);
        output.extend_from_slice(&checksum.to_be_bytes());
        Ok(())
    })();
    if result.is_err() {
        output.truncate(start);
    }
    result
}

/// Decodes a plaintext VMess request header.
///
/// Returns the header and the number of consumed bytes (including the trailing
/// FNV-1a checksum). Padding bytes are consumed and discarded, as in Go.
pub fn decode_request_header_plain(input: &[u8]) -> Result<(RequestHeader, usize), VmessError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != VMESS_VERSION {
        return Err(VmessError::InvalidVersion(version));
    }
    let body_iv = take_array::<BODY_IV_LEN>(&mut rest)?;
    let body_key = take_array::<BODY_KEY_LEN>(&mut rest)?;
    let response_header = take_u8(&mut rest)?;
    let option = RequestOption::from_bits(take_u8(&mut rest)?);
    let security_byte = take_u8(&mut rest)?;
    let padding_len = usize::from(security_byte >> 4);
    let security_raw = security_byte & 0x0f;
    let security = SecurityType::try_from(security_raw)?;
    if !security.is_supported() {
        return Err(VmessError::UnsupportedSecurity(security_raw));
    }
    let reserved = take_u8(&mut rest)?;
    if reserved != 0 {
        return Err(VmessError::InvalidReserved(reserved));
    }
    let command = RequestCommand::try_from(take_u8(&mut rest)?)?;
    let destination = if command.is_mux() {
        virtual_mux_destination()
    } else {
        let (address, port, consumed) = AddressCodec::Xray.decode(rest)?;
        rest = rest.get(consumed..).ok_or(VmessError::Truncated)?;
        Destination::new(command.network(), address, port)?
    };

    rest = rest.get(padding_len..).ok_or(VmessError::Truncated)?;
    let checksum_offset = input.len() - rest.len();
    let wire_checksum = u32::from_be_bytes(take_array::<4>(&mut rest)?);
    let computed_checksum = authenticate(&input[..checksum_offset]);
    if wire_checksum != computed_checksum {
        return Err(VmessError::ChecksumMismatch {
            expected: computed_checksum,
            actual: wire_checksum,
        });
    }
    let consumed = input.len() - rest.len();
    Ok((
        RequestHeader {
            version,
            body_iv,
            body_key,
            response_header,
            option,
            security,
            command,
            destination,
        },
        consumed,
    ))
}

/// Encodes a VMess AEAD request header from explicit deterministic inputs and
/// appends it to `output`.
///
/// The plaintext is built with [`encode_request_header_plain`] and sealed with
/// [`seal_aead_request_header`]. The function leaves `output` unchanged on
/// error.
pub fn encode_request_header(
    header: &RequestHeader,
    cmd_key: &[u8; 16],
    auth_id: &[u8; AUTH_ID_LEN],
    connection_nonce: &[u8; CONNECTION_NONCE_LEN],
    padding: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), VmessError> {
    let mut plain = Vec::new();
    encode_request_header_plain(header, padding, &mut plain)?;
    let start = output.len();
    let result = seal_aead_request_header(cmd_key, auth_id, connection_nonce, &plain, output);
    if result.is_err() {
        output.truncate(start);
    }
    result
}

/// Decodes and authenticates a VMess AEAD request header using `cmd_key`.
///
/// The AuthID CRC32 is verified; timestamp window and replay checks remain the
/// caller's responsibility. Trailing bytes after the AEAD header belong to the
/// request body.
pub fn decode_request_header(
    input: &[u8],
    cmd_key: &[u8; 16],
) -> Result<(RequestHeader, usize), VmessError> {
    let auth_id_slice = input.get(..AUTH_ID_LEN).ok_or(VmessError::Truncated)?;
    let auth_id: [u8; AUTH_ID_LEN] = auth_id_slice
        .try_into()
        .map_err(|_| VmessError::Truncated)?;
    decode_auth_id(cmd_key, &auth_id)?;
    let aead_input = input.get(AUTH_ID_LEN..).ok_or(VmessError::Truncated)?;
    let (plain, aead_consumed) = open_aead_request_header(cmd_key, &auth_id, aead_input)?;
    let (header, _) = decode_request_header_plain(&plain)?;
    let consumed = AUTH_ID_LEN
        .checked_add(aead_consumed)
        .ok_or(VmessError::Truncated)?;
    Ok((header, consumed))
}

/// Encodes a plaintext VMess response header (`responseHeader`, `option`, and
/// the two zero command bytes written when no response command is set).
pub fn encode_response_header_plain(header: &ResponseHeader, output: &mut Vec<u8>) {
    output.push(header.response_header);
    output.push(header.option.bits());
    output.push(0);
    output.push(0);
}

/// Decodes a plaintext VMess response header.
///
/// Matches Go `ClientSession.DecodeResponseHeader`: it reads four bytes,
/// verifies the echoed response header byte, and tolerates unknown response
/// commands (consuming `command_len` bytes when the command id is non-zero)
/// without interpreting them.
pub fn decode_response_header_plain(
    input: &[u8],
    expected_response_header: u8,
) -> Result<(ResponseHeader, usize), VmessError> {
    let first = input
        .get(..RESPONSE_HEADER_PLAIN_LEN)
        .ok_or(VmessError::Truncated)?;
    let [actual_response_header, option, command_id, command_len] = first else {
        return Err(VmessError::Truncated);
    };
    if *actual_response_header != expected_response_header {
        return Err(VmessError::ResponseHeaderMismatch {
            expected: expected_response_header,
            actual: *actual_response_header,
        });
    }
    let mut consumed = RESPONSE_HEADER_PLAIN_LEN;
    if *command_id != 0 {
        let total = RESPONSE_HEADER_PLAIN_LEN
            .checked_add(usize::from(*command_len))
            .ok_or(VmessError::Truncated)?;
        if input.len() < total {
            return Err(VmessError::Truncated);
        }
        consumed = total;
    }
    Ok((
        ResponseHeader {
            response_header: *actual_response_header,
            option: ResponseOption::from_bits(*option),
        },
        consumed,
    ))
}

/// Encodes a VMess AEAD response header and appends it to `output`.
///
/// Wire format: AES-GCM(`u16 BE len`, 18 bytes) followed by AES-GCM(plaintext,
/// len + 16 bytes). Both blocks use no AAD, matching Go
/// `ServerSession.EncodeResponseHeader`. The function leaves `output`
/// unchanged on error.
pub fn encode_response_header(
    header: &ResponseHeader,
    response_body_key: &[u8; 16],
    response_body_iv: &[u8; 16],
    output: &mut Vec<u8>,
) -> Result<(), VmessError> {
    let mut plain = Vec::with_capacity(RESPONSE_HEADER_PLAIN_LEN);
    encode_response_header_plain(header, &mut plain);
    let length = u16::try_from(plain.len()).map_err(|_| VmessError::HeaderTooLarge(plain.len()))?;

    let length_key = kdf16(
        response_body_key,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY.as_bytes()],
    );
    let length_nonce = kdf12(&kdf(
        response_body_iv,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV.as_bytes()],
    ));
    let length_cipher = aes_gcm_encrypt(&length_key, &length_nonce, &length.to_be_bytes(), b"")?;

    let payload_key = kdf16(
        response_body_key,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY.as_bytes()],
    );
    let payload_nonce = kdf12(&kdf(
        response_body_iv,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV.as_bytes()],
    ));
    let payload_cipher = aes_gcm_encrypt(&payload_key, &payload_nonce, &plain, b"")?;

    output.extend_from_slice(&length_cipher);
    output.extend_from_slice(&payload_cipher);
    Ok(())
}

/// Decodes and authenticates a VMess AEAD response header.
///
/// Returns the response header and the number of consumed bytes. Checks the
/// echoed response header byte against `expected_response_header`.
pub fn decode_response_header(
    input: &[u8],
    response_body_key: &[u8; 16],
    response_body_iv: &[u8; 16],
    expected_response_header: u8,
) -> Result<(ResponseHeader, usize), VmessError> {
    let length_cipher = input
        .get(..AEAD_LENGTH_CIPHERTEXT_LEN)
        .ok_or(VmessError::Truncated)?;
    let length = open_response_header_length(response_body_key, response_body_iv, length_cipher)?;

    let payload_len = length
        .checked_add(AEAD_TAG_LEN)
        .ok_or(VmessError::Truncated)?;
    let payload_end = AEAD_LENGTH_CIPHERTEXT_LEN
        .checked_add(payload_len)
        .ok_or(VmessError::Truncated)?;
    let payload_cipher = input
        .get(AEAD_LENGTH_CIPHERTEXT_LEN..payload_end)
        .ok_or(VmessError::Truncated)?;

    let payload =
        open_response_header_payload(response_body_key, response_body_iv, payload_cipher)?;
    let (header, _) = decode_response_header_plain(&payload, expected_response_header)?;
    Ok((header, payload_end))
}

/// Decrypts the 18-byte AEAD response header length block.
pub(crate) fn open_response_header_length(
    response_body_key: &[u8; 16],
    response_body_iv: &[u8; 16],
    length_cipher: &[u8],
) -> Result<usize, VmessError> {
    if length_cipher.len() != AEAD_LENGTH_CIPHERTEXT_LEN {
        return Err(VmessError::Truncated);
    }
    let length_key = kdf16(
        response_body_key,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY.as_bytes()],
    );
    let length_nonce = kdf12(&kdf(
        response_body_iv,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV.as_bytes()],
    ));
    let length_plain = aes_gcm_decrypt(&length_key, &length_nonce, length_cipher, b"")
        .map_err(|()| VmessError::Aead("response header length"))?;
    match length_plain.as_slice() {
        [high, low] => Ok(usize::from(u16::from_be_bytes([*high, *low]))),
        _ => Err(VmessError::Aead("response header length")),
    }
}

/// Decrypts the AEAD response header payload block (ciphertext + tag).
pub(crate) fn open_response_header_payload(
    response_body_key: &[u8; 16],
    response_body_iv: &[u8; 16],
    payload_cipher: &[u8],
) -> Result<Vec<u8>, VmessError> {
    if payload_cipher.len() < AEAD_TAG_LEN {
        return Err(VmessError::Truncated);
    }
    let payload_key = kdf16(
        response_body_key,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY.as_bytes()],
    );
    let payload_nonce = kdf12(&kdf(
        response_body_iv,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV.as_bytes()],
    ));
    aes_gcm_decrypt(&payload_key, &payload_nonce, payload_cipher, b"")
        .map_err(|()| VmessError::Aead("response header payload"))
}

fn take_u8(input: &mut &[u8]) -> Result<u8, VmessError> {
    let (&byte, rest) = input.split_first().ok_or(VmessError::Truncated)?;
    *input = rest;
    Ok(byte)
}

fn take_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], VmessError> {
    let (bytes, rest) = input
        .split_first_chunk::<N>()
        .ok_or(VmessError::Truncated)?;
    *input = rest;
    Ok(*bytes)
}
