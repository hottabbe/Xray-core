//! Legacy Shadowsocks AEAD UDP packet codec.

use xrustcore_net::{AddressCodec, Destination, Network};

use super::aead::AeadCipher;
use super::{LegacyMethod, ShadowsocksError, TAG_LEN, derive_subkey};

/// Decoded legacy Shadowsocks UDP packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedUdpPacket {
    /// Destination read from the SOCKS address/port prefix (`Network::Udp`).
    pub destination: Destination,
    /// Datagram payload following the address.
    pub payload: Vec<u8>,
}

/// Encodes a legacy Shadowsocks UDP packet:
/// `salt/IV || AEAD(nonce=0, SOCKS address/port || payload)`.
///
/// `destination`'s address and port are serialized in SOCKS format; its network
/// is ignored, as in Go `EncodeUDPPacket`. `output` is unchanged on error.
pub fn encode_udp_packet(
    method: LegacyMethod,
    master_key: &[u8],
    salt: &[u8],
    destination: &Destination,
    payload: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), ShadowsocksError> {
    if master_key.len() != method.key_len() {
        return Err(ShadowsocksError::InvalidKeyLength {
            expected: method.key_len(),
            actual: master_key.len(),
        });
    }
    if salt.len() != method.iv_len() {
        return Err(ShadowsocksError::InvalidSaltLength {
            expected: method.iv_len(),
            actual: salt.len(),
        });
    }
    let mut plaintext = Vec::with_capacity(payload.len() + 260);
    AddressCodec::Socks.encode(&destination.address, destination.port, &mut plaintext)?;
    plaintext.extend_from_slice(payload);

    let subkey = derive_subkey(master_key, salt, method.key_len())?;
    let cipher = AeadCipher::new(method, &subkey)?;
    let nonce = vec![0u8; method.nonce_len()];
    let mut encoded = Vec::with_capacity(salt.len() + plaintext.len() + TAG_LEN);
    encoded.extend_from_slice(salt);
    cipher.seal(&nonce, &plaintext, &mut encoded)?;
    output.extend_from_slice(&encoded);
    Ok(())
}

/// Decodes a legacy Shadowsocks UDP packet, verifying the AEAD tag with the
/// all-zero nonce. The first address byte is masked with `0x0F` before parsing,
/// matching Go `DecodeUDPPacket`.
pub fn decode_udp_packet(
    method: LegacyMethod,
    master_key: &[u8],
    packet: &[u8],
) -> Result<DecodedUdpPacket, ShadowsocksError> {
    if master_key.len() != method.key_len() {
        return Err(ShadowsocksError::InvalidKeyLength {
            expected: method.key_len(),
            actual: master_key.len(),
        });
    }
    let iv_len = method.iv_len();
    if packet.len() < iv_len.saturating_add(TAG_LEN) {
        return Err(ShadowsocksError::Truncated);
    }
    let salt = &packet[..iv_len];
    let ciphertext = &packet[iv_len..];
    let subkey = derive_subkey(master_key, salt, method.key_len())?;
    let cipher = AeadCipher::new(method, &subkey)?;
    let nonce = vec![0u8; method.nonce_len()];
    let mut plaintext = cipher.open(&nonce, ciphertext)?;
    let first = plaintext.first_mut().ok_or(ShadowsocksError::Truncated)?;
    *first &= 0x0f;
    let (address, port, addr_len) = AddressCodec::Socks.decode(&plaintext)?;
    let destination = Destination::new(Network::Udp, address, port)?;
    let payload = plaintext
        .get(addr_len..)
        .ok_or(ShadowsocksError::Truncated)?
        .to_vec();
    Ok(DecodedUdpPacket {
        destination,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::shadowsocks::aead::AeadCipher;
    use crate::shadowsocks::{derive_key, derive_subkey};

    #[test]
    fn masks_low_address_type_nibble() {
        let method = LegacyMethod::Aes128Gcm;
        let key = derive_key(b"password", 16).unwrap();
        let salt = [0x10u8; 16];
        let mut plaintext = vec![0x11, 192, 0, 2, 1, 0, 53];
        plaintext.extend_from_slice(b"hi");
        let subkey = derive_subkey(&key, &salt, method.key_len()).unwrap();
        let cipher = AeadCipher::new(method, &subkey).unwrap();
        let mut packet = salt.to_vec();
        cipher.seal(&[0u8; 12], &plaintext, &mut packet).unwrap();
        let decoded = decode_udp_packet(method, &key, &packet).unwrap();
        assert_eq!(
            decoded.destination,
            Destination::new(
                Network::Udp,
                xrustcore_net::Address::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                xrustcore_net::Port::new(53)
            )
            .unwrap()
        );
        assert_eq!(decoded.payload, b"hi");
    }
}
