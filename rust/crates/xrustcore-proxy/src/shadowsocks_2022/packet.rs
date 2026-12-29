//! Shadowsocks 2022 (SIP022) UDP packet codecs (client and server directions).

use xrustcore_net::{Destination, Network};

use super::aead::AeadCipher;
use super::kdf::{
    aes_decrypt_block, aes_encrypt_block, decrypt_udp_eih, derive_session_subkey,
    derive_user_psk_hash, encrypt_udp_eih,
};
use super::{
    AEAD_TAG_SIZE, AES_BLOCK_SIZE, CipherMethod, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER,
    MAX_PADDING_LENGTH, MAX_UDP_PACKET_SIZE, PACKET_MINIMAL_HEADER_SIZE, PACKET_NONCE_SIZE,
    REQUEST_HEADER_FIXED_CHUNK_LENGTH, Shadowsocks2022Error, encode_address_port,
    parse_address_port, validate_timestamp,
};

/// Decoded Shadowsocks 2022 UDP packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedUdpPacket {
    /// Client/server session ID (8 bytes, big-endian).
    pub session_id: u64,
    /// Packet ID within the session (8 bytes, big-endian).
    pub packet_id: u64,
    /// Header type byte (`0` client, `1` server).
    pub header_type: u8,
    /// Timestamp in seconds.
    pub timestamp: u64,
    /// Client session ID echoed by server packets; zero for client packets.
    pub client_session_id: u64,
    /// Destination address/port.
    pub destination: Destination,
    /// Datagram payload.
    pub payload: Vec<u8>,
}

fn check_psk(method: CipherMethod, psk: &[u8]) -> Result<(), Shadowsocks2022Error> {
    if psk.len() != method.key_salt_length() {
        return Err(Shadowsocks2022Error::InvalidKeyLength {
            expected: method.key_salt_length(),
            actual: psk.len(),
        });
    }
    Ok(())
}

fn build_plain_body(
    header_type: u8,
    timestamp: u64,
    client_session_id: Option<u64>,
    padding: &[u8],
    destination: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>, Shadowsocks2022Error> {
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(Shadowsocks2022Error::PaddingTooLarge {
            length: padding.len(),
            max: MAX_PADDING_LENGTH,
        });
    }
    let padding_len =
        u16::try_from(padding.len()).map_err(|_| Shadowsocks2022Error::PaddingTooLarge {
            length: padding.len(),
            max: MAX_PADDING_LENGTH,
        })?;
    let mut body = Vec::with_capacity(19 + padding.len() + payload.len() + 260);
    body.push(header_type);
    body.extend_from_slice(&timestamp.to_be_bytes());
    if header_type == HEADER_TYPE_SERVER {
        let client_session_id = client_session_id.ok_or(Shadowsocks2022Error::InvalidRequest)?;
        body.extend_from_slice(&client_session_id.to_be_bytes());
    } else if client_session_id.is_some() {
        return Err(Shadowsocks2022Error::InvalidRequest);
    }
    body.extend_from_slice(&padding_len.to_be_bytes());
    body.extend_from_slice(padding);
    encode_address_port(destination, &mut body)?;
    body.extend_from_slice(payload);
    Ok(body)
}

fn parse_plain_udp_packet(
    session_id: u64,
    packet_id: u64,
    body: &[u8],
    now: i64,
) -> Result<DecodedUdpPacket, Shadowsocks2022Error> {
    if body.len() < 1 + 8 + 2 {
        return Err(Shadowsocks2022Error::PacketTooShort);
    }
    let header_type = body[0];
    if header_type != HEADER_TYPE_CLIENT && header_type != HEADER_TYPE_SERVER {
        return Err(Shadowsocks2022Error::BadHeaderType(header_type));
    }
    let timestamp = u64::from_be_bytes(
        body[1..9]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
    );
    validate_timestamp(timestamp, now)?;
    let mut offset = 9usize;
    let mut client_session_id = 0u64;
    if header_type == HEADER_TYPE_SERVER {
        if body.len() < offset + 8 + 2 {
            return Err(Shadowsocks2022Error::PacketTooShort);
        }
        client_session_id = u64::from_be_bytes(
            body[offset..offset + 8]
                .try_into()
                .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
        );
        offset += 8;
    }
    let padding_bytes = body
        .get(offset..offset + 2)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?;
    let padding_len = usize::from(u16::from_be_bytes([padding_bytes[0], padding_bytes[1]]));
    offset += 2;
    let padding_end = offset
        .checked_add(padding_len)
        .ok_or(Shadowsocks2022Error::NoPadding)?;
    if body.len() < padding_end {
        return Err(Shadowsocks2022Error::NoPadding);
    }
    offset = padding_end;
    let (destination, addr_len) = parse_address_port(
        body.get(offset..)
            .ok_or(Shadowsocks2022Error::PacketTooShort)?,
        Network::Udp,
    )?;
    let payload = body
        .get(offset + addr_len..)
        .ok_or(Shadowsocks2022Error::PacketTooShort)?
        .to_vec();
    Ok(DecodedUdpPacket {
        session_id,
        packet_id,
        header_type,
        timestamp,
        client_session_id,
        destination,
        payload,
    })
}

fn aes_block(
    method: CipherMethod,
    key: &[u8],
    data: [u8; AES_BLOCK_SIZE],
    encrypt: bool,
) -> Result<[u8; AES_BLOCK_SIZE], Shadowsocks2022Error> {
    check_psk(method, key)?;
    let mut block = data;
    if encrypt {
        aes_encrypt_block(key, &mut block)?;
    } else {
        aes_decrypt_block(key, &mut block)?;
    }
    Ok(block)
}

/// Encodes a client UDP packet for `method`.
///
/// For AES methods `psk_list` may contain multiple keys (relay chain) and
/// `chacha_nonce` is ignored. For ChaCha20-Poly1305 `psk_list` must contain a
/// single PSK and `chacha_nonce` must provide the 24-byte XChaCha nonce.
/// `output` is unchanged on error and packet size is limited to 8192 bytes as
/// in the Go client codec.
#[allow(clippy::too_many_arguments)]
pub fn encode_client_udp_packet(
    method: CipherMethod,
    psk_list: &[Vec<u8>],
    session_id: u64,
    packet_id: u64,
    timestamp: u64,
    padding: &[u8],
    destination: &Destination,
    payload: &[u8],
    chacha_nonce: Option<&[u8; PACKET_NONCE_SIZE]>,
    output: &mut Vec<u8>,
) -> Result<(), Shadowsocks2022Error> {
    if psk_list.is_empty() {
        return Err(Shadowsocks2022Error::EmptyPskList);
    }
    for psk in psk_list {
        check_psk(method, psk)?;
    }
    let mut encoded = Vec::new();
    if method.is_chacha() {
        if psk_list.len() != 1 {
            return Err(Shadowsocks2022Error::MultiKeyChaCha);
        }
        let nonce = chacha_nonce.ok_or(Shadowsocks2022Error::MissingNonce)?;
        let body = build_plain_body(
            HEADER_TYPE_CLIENT,
            timestamp,
            None,
            padding,
            destination,
            payload,
        )?;
        let mut plain = Vec::with_capacity(16 + body.len());
        plain.extend_from_slice(&session_id.to_be_bytes());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.extend_from_slice(&body);
        let cipher = AeadCipher::new_udp_chacha(&psk_list[0])?;
        let sealed = cipher.seal_at(nonce, &plain)?;
        let total = PACKET_NONCE_SIZE
            .checked_add(sealed.len())
            .ok_or(Shadowsocks2022Error::PacketTooLarge)?;
        if total > MAX_UDP_PACKET_SIZE {
            return Err(Shadowsocks2022Error::PacketTooLarge);
        }
        encoded.extend_from_slice(nonce);
        encoded.extend_from_slice(&sealed);
    } else {
        let final_psk = psk_list.last().ok_or(Shadowsocks2022Error::EmptyPskList)?;
        let mut raw_header = [0u8; AES_BLOCK_SIZE];
        raw_header[..8].copy_from_slice(&session_id.to_be_bytes());
        raw_header[8..16].copy_from_slice(&packet_id.to_be_bytes());
        let body_key =
            derive_session_subkey(final_psk, &raw_header[..8], method.key_salt_length())?;
        let body_cipher = AeadCipher::new_stream(method, &body_key)?;
        let body = build_plain_body(
            HEADER_TYPE_CLIENT,
            timestamp,
            None,
            padding,
            destination,
            payload,
        )?;
        let sealed_body = body_cipher.seal_at(&raw_header[4..16], &body)?;
        let eih_count = psk_list.len() - 1;
        let total = AES_BLOCK_SIZE
            .checked_add(eih_count * AES_BLOCK_SIZE)
            .and_then(|value| value.checked_add(sealed_body.len()))
            .ok_or(Shadowsocks2022Error::PacketTooLarge)?;
        if total > MAX_UDP_PACKET_SIZE {
            return Err(Shadowsocks2022Error::PacketTooLarge);
        }
        let encrypted_header = aes_block(method, &psk_list[0], raw_header, true)?;
        encoded.extend_from_slice(&encrypted_header);
        for index in 0..eih_count {
            let current_psk = &psk_list[index];
            let next_psk = &psk_list[index + 1];
            let next_hash = derive_user_psk_hash(next_psk);
            let eih = encrypt_udp_eih(method, current_psk, &raw_header, &next_hash)?;
            encoded.extend_from_slice(&eih);
        }
        encoded.extend_from_slice(&sealed_body);
    }
    output.extend_from_slice(&encoded);
    Ok(())
}

/// Decodes a single-user client UDP packet (AES or ChaCha method).
pub fn decode_client_udp_packet(
    method: CipherMethod,
    psk: &[u8],
    input: &[u8],
    now: i64,
) -> Result<DecodedUdpPacket, Shadowsocks2022Error> {
    check_psk(method, psk)?;
    if input.len() < PACKET_MINIMAL_HEADER_SIZE {
        return Err(Shadowsocks2022Error::PacketTooShort);
    }
    if method.is_chacha() {
        if input.len() < PACKET_NONCE_SIZE + AEAD_TAG_SIZE {
            return Err(Shadowsocks2022Error::PacketTooShort);
        }
        let nonce: [u8; PACKET_NONCE_SIZE] = input[..PACKET_NONCE_SIZE]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?;
        let cipher = AeadCipher::new_udp_chacha(psk)?;
        let plain = cipher.open_at(&nonce, &input[PACKET_NONCE_SIZE..])?;
        if plain.len() < 16 + 1 + 8 + 2 {
            return Err(Shadowsocks2022Error::PacketTooShort);
        }
        let session_id = u64::from_be_bytes(
            plain[..8]
                .try_into()
                .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
        );
        let packet_id = u64::from_be_bytes(
            plain[8..16]
                .try_into()
                .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
        );
        let decoded = parse_plain_udp_packet(session_id, packet_id, &plain[16..], now)?;
        if decoded.header_type != HEADER_TYPE_CLIENT {
            return Err(Shadowsocks2022Error::BadHeaderType(decoded.header_type));
        }
        return Ok(decoded);
    }

    let mut raw_header: [u8; AES_BLOCK_SIZE] = input[..AES_BLOCK_SIZE]
        .try_into()
        .map_err(|_| Shadowsocks2022Error::PacketTooShort)?;
    let raw_header = {
        aes_decrypt_block(psk, &mut raw_header)?;
        raw_header
    };
    let session_id = u64::from_be_bytes(
        raw_header[..8]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
    );
    let packet_id = u64::from_be_bytes(
        raw_header[8..16]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
    );
    let body_key = derive_session_subkey(psk, &raw_header[..8], method.key_salt_length())?;
    let body_cipher = AeadCipher::new_stream(method, &body_key)?;
    let body_plain = body_cipher.open_at(&raw_header[4..16], &input[AES_BLOCK_SIZE..])?;
    let decoded = parse_plain_udp_packet(session_id, packet_id, &body_plain, now)?;
    if decoded.header_type != HEADER_TYPE_CLIENT {
        return Err(Shadowsocks2022Error::BadHeaderType(decoded.header_type));
    }
    Ok(decoded)
}

/// Decodes a multi-user/relay client UDP packet (AES methods only) by
/// decrypting the UDP EIH with `master_psk` and resolving the returned 16-byte
/// PSK hash via `lookup`.
pub fn decode_client_udp_packet_multi<F>(
    method: CipherMethod,
    master_psk: &[u8],
    input: &[u8],
    now: i64,
    lookup: F,
) -> Result<DecodedUdpPacket, Shadowsocks2022Error>
where
    F: FnOnce(&[u8; AES_BLOCK_SIZE]) -> Option<Vec<u8>>,
{
    if method.is_chacha() {
        return Err(Shadowsocks2022Error::UnsupportedMethod(
            "shadowsocks 2022 multi-user is not supported for chacha20-poly1305".to_owned(),
        ));
    }
    check_psk(method, master_psk)?;
    let minimum = 2 * AES_BLOCK_SIZE + AEAD_TAG_SIZE + REQUEST_HEADER_FIXED_CHUNK_LENGTH;
    if input.len() < minimum {
        return Err(Shadowsocks2022Error::PacketTooShort);
    }
    let mut raw_header: [u8; AES_BLOCK_SIZE] = input[..AES_BLOCK_SIZE]
        .try_into()
        .map_err(|_| Shadowsocks2022Error::PacketTooShort)?;
    aes_decrypt_block(master_psk, &mut raw_header)?;
    let session_id = u64::from_be_bytes(
        raw_header[..8]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
    );
    let packet_id = u64::from_be_bytes(
        raw_header[8..16]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
    );
    let hash = decrypt_udp_eih(
        method,
        master_psk,
        &raw_header,
        &input[AES_BLOCK_SIZE..2 * AES_BLOCK_SIZE],
    )?;
    let user_psk = lookup(&hash).ok_or(Shadowsocks2022Error::UserNotFound)?;
    check_psk(method, &user_psk)?;
    let body_key = derive_session_subkey(&user_psk, &raw_header[..8], method.key_salt_length())?;
    let body_cipher = AeadCipher::new_stream(method, &body_key)?;
    let body_plain = body_cipher.open_at(&raw_header[4..16], &input[2 * AES_BLOCK_SIZE..])?;
    let decoded = parse_plain_udp_packet(session_id, packet_id, &body_plain, now)?;
    if decoded.header_type != HEADER_TYPE_CLIENT {
        return Err(Shadowsocks2022Error::BadHeaderType(decoded.header_type));
    }
    Ok(decoded)
}

/// Encodes a server UDP reply packet.
///
/// For AES methods `chacha_nonce` is ignored; for ChaCha it must provide the
/// 24-byte XChaCha nonce. `output` is unchanged on error and limited to 8192
/// bytes.
#[allow(clippy::too_many_arguments)]
pub fn encode_server_udp_packet(
    method: CipherMethod,
    psk: &[u8],
    server_session_id: u64,
    packet_id: u64,
    client_session_id: u64,
    timestamp: u64,
    padding: &[u8],
    destination: &Destination,
    payload: &[u8],
    chacha_nonce: Option<&[u8; PACKET_NONCE_SIZE]>,
    output: &mut Vec<u8>,
) -> Result<(), Shadowsocks2022Error> {
    check_psk(method, psk)?;
    let body = build_plain_body(
        HEADER_TYPE_SERVER,
        timestamp,
        Some(client_session_id),
        padding,
        destination,
        payload,
    )?;
    let mut encoded = Vec::new();
    if method.is_chacha() {
        let nonce = chacha_nonce.ok_or(Shadowsocks2022Error::MissingNonce)?;
        let mut plain = Vec::with_capacity(16 + body.len());
        plain.extend_from_slice(&server_session_id.to_be_bytes());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.extend_from_slice(&body);
        let cipher = AeadCipher::new_udp_chacha(psk)?;
        let sealed = cipher.seal_at(nonce, &plain)?;
        let total = PACKET_NONCE_SIZE
            .checked_add(sealed.len())
            .ok_or(Shadowsocks2022Error::PacketTooLarge)?;
        if total > MAX_UDP_PACKET_SIZE {
            return Err(Shadowsocks2022Error::PacketTooLarge);
        }
        encoded.extend_from_slice(nonce);
        encoded.extend_from_slice(&sealed);
    } else {
        let mut raw_header = [0u8; AES_BLOCK_SIZE];
        raw_header[..8].copy_from_slice(&server_session_id.to_be_bytes());
        raw_header[8..16].copy_from_slice(&packet_id.to_be_bytes());
        let body_key = derive_session_subkey(psk, &raw_header[..8], method.key_salt_length())?;
        let body_cipher = AeadCipher::new_stream(method, &body_key)?;
        let sealed_body = body_cipher.seal_at(&raw_header[4..16], &body)?;
        let total = AES_BLOCK_SIZE
            .checked_add(sealed_body.len())
            .ok_or(Shadowsocks2022Error::PacketTooLarge)?;
        if total > MAX_UDP_PACKET_SIZE {
            return Err(Shadowsocks2022Error::PacketTooLarge);
        }
        let encrypted_header = aes_block(method, psk, raw_header, true)?;
        encoded.extend_from_slice(&encrypted_header);
        encoded.extend_from_slice(&sealed_body);
    }
    output.extend_from_slice(&encoded);
    Ok(())
}

/// Decodes a server UDP reply packet and verifies that it echoes
/// `expected_client_session_id`.
pub fn decode_server_udp_packet(
    method: CipherMethod,
    psk: &[u8],
    input: &[u8],
    expected_client_session_id: u64,
    now: i64,
) -> Result<DecodedUdpPacket, Shadowsocks2022Error> {
    check_psk(method, psk)?;
    if input.len() < PACKET_MINIMAL_HEADER_SIZE {
        return Err(Shadowsocks2022Error::PacketTooShort);
    }
    let decoded = if method.is_chacha() {
        if input.len() < PACKET_NONCE_SIZE + AEAD_TAG_SIZE {
            return Err(Shadowsocks2022Error::PacketTooShort);
        }
        let nonce: [u8; PACKET_NONCE_SIZE] = input[..PACKET_NONCE_SIZE]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?;
        let cipher = AeadCipher::new_udp_chacha(psk)?;
        let plain = cipher.open_at(&nonce, &input[PACKET_NONCE_SIZE..])?;
        if plain.len() < 16 + 1 + 8 + 2 {
            return Err(Shadowsocks2022Error::PacketTooShort);
        }
        let session_id = u64::from_be_bytes(
            plain[..8]
                .try_into()
                .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
        );
        let packet_id = u64::from_be_bytes(
            plain[8..16]
                .try_into()
                .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
        );
        parse_plain_udp_packet(session_id, packet_id, &plain[16..], now)?
    } else {
        let mut raw_header: [u8; AES_BLOCK_SIZE] = input[..AES_BLOCK_SIZE]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?;
        aes_decrypt_block(psk, &mut raw_header)?;
        let session_id = u64::from_be_bytes(
            raw_header[..8]
                .try_into()
                .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
        );
        let packet_id = u64::from_be_bytes(
            raw_header[8..16]
                .try_into()
                .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
        );
        let body_key = derive_session_subkey(psk, &raw_header[..8], method.key_salt_length())?;
        let body_cipher = AeadCipher::new_stream(method, &body_key)?;
        let body_plain = body_cipher.open_at(&raw_header[4..16], &input[AES_BLOCK_SIZE..])?;
        parse_plain_udp_packet(session_id, packet_id, &body_plain, now)?
    };
    if decoded.header_type != HEADER_TYPE_SERVER {
        return Err(Shadowsocks2022Error::BadHeaderType(decoded.header_type));
    }
    if decoded.client_session_id != expected_client_session_id {
        return Err(Shadowsocks2022Error::ClientSessionMismatch);
    }
    Ok(decoded)
}
