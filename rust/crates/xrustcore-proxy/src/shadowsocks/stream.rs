//! Legacy Shadowsocks AEAD TCP stream writer/reader.

use xrustcore_net::{AddressCodec, AddressError, Destination, Network};

use super::aead::{AeadCipher, NonceState};
use super::{
    LegacyMethod, MAX_CHUNK_PAYLOAD, STREAM_CHUNK_PAYLOAD, ShadowsocksError, TAG_LEN, derive_key,
    derive_subkey,
};

/// Result of decoding one legacy TCP AEAD chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodedChunk {
    /// A payload chunk was appended to the output buffer.
    Data {
        /// Number of input bytes consumed by this chunk.
        consumed: usize,
        /// Number of plaintext bytes appended to the output.
        payload_len: usize,
    },
    /// An encrypted length of zero was decoded; this is treated as end of
    /// stream by Go `AuthenticationReader` and consumes only the 18-byte
    /// encrypted length field.
    End {
        /// Number of input bytes consumed (always 18).
        consumed: usize,
    },
}

/// Stateful AEAD writer for the TCP side of legacy Shadowsocks.
///
/// The caller writes the clear salt/IV before the chunks. A nonce starts at
/// all zero bytes and increments little-endian after every AEAD operation
/// (length and payload chunks each consume one nonce step).
pub struct AeadStreamWriter {
    method: LegacyMethod,
    cipher: AeadCipher,
    nonce: NonceState,
}

impl AeadStreamWriter {
    /// Creates a writer from an already-derived master key and fixed salt/IV.
    pub fn new(
        method: LegacyMethod,
        master_key: &[u8],
        salt: &[u8],
    ) -> Result<Self, ShadowsocksError> {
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
        let subkey = derive_subkey(master_key, salt, method.key_len())?;
        let cipher = AeadCipher::new(method, &subkey)?;
        Ok(Self {
            method,
            cipher,
            nonce: NonceState::new(method.nonce_len()),
        })
    }

    /// Creates a writer from a password, deriving the master key first.
    pub fn from_password(
        method: LegacyMethod,
        password: &[u8],
        salt: &[u8],
    ) -> Result<Self, ShadowsocksError> {
        let key = derive_key(password, method.key_len())?;
        Self::new(method, &key, salt)
    }

    /// Cipher method.
    pub const fn method(&self) -> LegacyMethod {
        self.method
    }

    /// Current AEAD nonce (next nonce to be used).
    pub fn nonce(&self) -> &[u8] {
        self.nonce.current()
    }

    /// Encrypts one chunk: encrypted length (`u16` big-endian + tag) followed by
    /// encrypted payload (payload + tag). Emits a length of zero plus an empty
    /// payload tag when `payload` is empty, matching Go
    /// `AuthenticationWriter.seal`.
    pub fn seal_chunk(
        &mut self,
        payload: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), ShadowsocksError> {
        if payload.len() > MAX_CHUNK_PAYLOAD {
            return Err(ShadowsocksError::ChunkTooLarge {
                length: payload.len(),
                max: MAX_CHUNK_PAYLOAD,
            });
        }
        let length = u16::try_from(payload.len()).map_err(|_| ShadowsocksError::ChunkTooLarge {
            length: payload.len(),
            max: MAX_CHUNK_PAYLOAD,
        })?;
        let mut nonce = self.nonce.clone();
        let mut chunk = Vec::with_capacity(2 + TAG_LEN + payload.len() + TAG_LEN);
        self.cipher
            .seal(nonce.current(), &length.to_be_bytes(), &mut chunk)?;
        nonce.increment();
        self.cipher.seal(nonce.current(), payload, &mut chunk)?;
        nonce.increment();
        output.extend_from_slice(&chunk);
        self.nonce = nonce;
        Ok(())
    }

    /// Splits `data` into chunks of at most [`STREAM_CHUNK_PAYLOAD`] (8174)
    /// bytes, matching the Go writer, and encrypts each chunk.
    pub fn seal_data(&mut self, data: &[u8], output: &mut Vec<u8>) -> Result<(), ShadowsocksError> {
        for chunk in data.chunks(STREAM_CHUNK_PAYLOAD) {
            self.seal_chunk(chunk, output)?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for AeadStreamWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadStreamWriter")
            .field("method", &self.method)
            .field("nonce", &self.nonce.current())
            .finish()
    }
}

/// Stateful AEAD reader for the TCP side of legacy Shadowsocks.
pub struct AeadStreamReader {
    method: LegacyMethod,
    cipher: AeadCipher,
    nonce: NonceState,
}

impl AeadStreamReader {
    /// Creates a reader from an already-derived master key and fixed salt/IV.
    pub fn new(
        method: LegacyMethod,
        master_key: &[u8],
        salt: &[u8],
    ) -> Result<Self, ShadowsocksError> {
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
        let subkey = derive_subkey(master_key, salt, method.key_len())?;
        let cipher = AeadCipher::new(method, &subkey)?;
        Ok(Self {
            method,
            cipher,
            nonce: NonceState::new(method.nonce_len()),
        })
    }

    /// Creates a reader from a password, deriving the master key first.
    pub fn from_password(
        method: LegacyMethod,
        password: &[u8],
        salt: &[u8],
    ) -> Result<Self, ShadowsocksError> {
        let key = derive_key(password, method.key_len())?;
        Self::new(method, &key, salt)
    }

    /// Cipher method.
    pub const fn method(&self) -> LegacyMethod {
        self.method
    }

    /// Current AEAD nonce (next nonce to be used).
    pub fn nonce(&self) -> &[u8] {
        self.nonce.current()
    }

    /// Decrypts the next 18-byte length block at the current nonce without
    /// advancing the reader state and returns the declared payload length.
    ///
    /// Returns `Ok(None)` when the authenticated length is zero (end-of-stream
    /// chunk), and rejects payload lengths above [`MAX_CHUNK_PAYLOAD`].
    pub fn peek_chunk_payload_len(&self, input: &[u8]) -> Result<Option<usize>, ShadowsocksError> {
        let length_block_len = 2 + TAG_LEN;
        let length_cipher = input
            .get(..length_block_len)
            .ok_or(ShadowsocksError::Truncated)?;
        let length_plain = self.cipher.open(self.nonce.current(), length_cipher)?;
        let [high, low] = length_plain
            .as_slice()
            .try_into()
            .map_err(|_| ShadowsocksError::Authentication)?;
        let length = u16::from_be_bytes([high, low]);
        if length == 0 {
            return Ok(None);
        }
        let payload_len = usize::from(length);
        if payload_len > MAX_CHUNK_PAYLOAD {
            return Err(ShadowsocksError::ChunkTooLarge {
                length: payload_len,
                max: MAX_CHUNK_PAYLOAD,
            });
        }
        Ok(Some(payload_len))
    }

    /// Decrypts one chunk from the start of `input`, appending plaintext to
    /// `output`. On any error neither `output` nor the nonce state changes.
    pub fn open_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<DecodedChunk, ShadowsocksError> {
        let length_block_len = 2 + TAG_LEN;
        let length_cipher = input
            .get(..length_block_len)
            .ok_or(ShadowsocksError::Truncated)?;
        let mut nonce = self.nonce.clone();
        let length_plain = self.cipher.open(nonce.current(), length_cipher)?;
        if length_plain.len() != 2 {
            return Err(ShadowsocksError::Authentication);
        }
        let length = u16::from_be_bytes([length_plain[0], length_plain[1]]);
        nonce.increment();

        if length == 0 {
            self.nonce = nonce;
            return Ok(DecodedChunk::End {
                consumed: length_block_len,
            });
        }

        let payload_len = usize::from(length);
        if payload_len > MAX_CHUNK_PAYLOAD {
            return Err(ShadowsocksError::ChunkTooLarge {
                length: payload_len,
                max: MAX_CHUNK_PAYLOAD,
            });
        }
        let total = length_block_len
            .checked_add(payload_len)
            .and_then(|n| n.checked_add(TAG_LEN))
            .ok_or(ShadowsocksError::Truncated)?;
        let payload_cipher = input
            .get(length_block_len..total)
            .ok_or(ShadowsocksError::Truncated)?;
        let payload = self.cipher.open(nonce.current(), payload_cipher)?;
        if payload.len() != payload_len {
            return Err(ShadowsocksError::Authentication);
        }
        nonce.increment();
        output.extend_from_slice(&payload);
        self.nonce = nonce;
        Ok(DecodedChunk::Data {
            consumed: total,
            payload_len,
        })
    }
}

impl std::fmt::Debug for AeadStreamReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadStreamReader")
            .field("method", &self.method)
            .field("nonce", &self.nonce.current())
            .finish()
    }
}

/// Decoded legacy TCP request prefix.
pub struct DecodedTcpRequest {
    /// Requested destination (`Network::Tcp`).
    pub destination: Destination,
    /// Payload bytes that followed the address inside the same chunk, if any.
    pub early_data: Vec<u8>,
    /// Input bytes consumed (salt plus every stream chunk read for the address).
    pub consumed: usize,
    /// Reader positioned after the consumed chunks for subsequent body data.
    pub reader: AeadStreamReader,
}

impl std::fmt::Debug for DecodedTcpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodedTcpRequest")
            .field("destination", &self.destination)
            .field("early_data_len", &self.early_data.len())
            .field("consumed", &self.consumed)
            .finish()
    }
}

/// Writes the clear salt and the encrypted SOCKS address/port as the first
/// stream chunk, matching Go `WriteTCPRequest`, and returns the writer for the
/// subsequent body. `output` is unchanged on error.
pub fn encode_tcp_request_header(
    method: LegacyMethod,
    master_key: &[u8],
    salt: &[u8],
    destination: &Destination,
    output: &mut Vec<u8>,
) -> Result<AeadStreamWriter, ShadowsocksError> {
    let mut writer = AeadStreamWriter::new(method, master_key, salt)?;
    let mut address = Vec::new();
    AddressCodec::Socks.encode(&destination.address, destination.port, &mut address)?;
    let mut encoded = Vec::with_capacity(salt.len() + address.len() + 2 * TAG_LEN + 2);
    encoded.extend_from_slice(salt);
    writer.seal_chunk(&address, &mut encoded)?;
    output.extend_from_slice(&encoded);
    Ok(writer)
}

/// Reads the clear salt and enough encrypted stream chunks to decode the
/// SOCKS destination address, matching Go `ReadTCPSession` for a single user.
///
/// The returned reader is positioned after the consumed chunks; remaining
/// bytes of `input` after [`DecodedTcpRequest::consumed`] belong to the body.
pub fn decode_tcp_request_header(
    method: LegacyMethod,
    master_key: &[u8],
    input: &[u8],
) -> Result<DecodedTcpRequest, ShadowsocksError> {
    if master_key.len() != method.key_len() {
        return Err(ShadowsocksError::InvalidKeyLength {
            expected: method.key_len(),
            actual: master_key.len(),
        });
    }
    let iv_len = method.iv_len();
    let salt = input.get(..iv_len).ok_or(ShadowsocksError::Truncated)?;
    let mut reader = AeadStreamReader::new(method, master_key, salt)?;
    let mut rest = &input[iv_len..];
    let mut buffer = Vec::new();
    let mut consumed = iv_len;
    loop {
        let decoded = reader.open_chunk(rest, &mut buffer)?;
        let chunk_consumed = match decoded {
            DecodedChunk::Data { consumed, .. } => consumed,
            DecodedChunk::End { .. } => return Err(ShadowsocksError::Truncated),
        };
        if chunk_consumed == 0 || chunk_consumed > rest.len() {
            return Err(ShadowsocksError::Truncated);
        }
        rest = &rest[chunk_consumed..];
        consumed = consumed
            .checked_add(chunk_consumed)
            .ok_or(ShadowsocksError::Truncated)?;
        match AddressCodec::Socks.decode(&buffer) {
            Ok((address, port, addr_len)) => {
                let destination = Destination::new(Network::Tcp, address, port)?;
                let early_data = buffer
                    .get(addr_len..)
                    .ok_or(ShadowsocksError::Truncated)?
                    .to_vec();
                return Ok(DecodedTcpRequest {
                    destination,
                    early_data,
                    consumed,
                    reader,
                });
            }
            Err(AddressError::Truncated) => {
                if rest.is_empty() {
                    return Err(ShadowsocksError::Truncated);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shadowsocks::{MAX_CHUNK_PAYLOAD, derive_key, derive_subkey};

    #[test]
    fn rejects_oversized_encrypted_chunk_length() {
        let method = LegacyMethod::Aes128Gcm;
        let key = derive_key(b"password", method.key_len()).unwrap();
        let salt = [0x10u8; 16];
        let subkey = derive_subkey(&key, &salt, method.key_len()).unwrap();
        let cipher = AeadCipher::new(method, &subkey).unwrap();
        let mut length_block = Vec::new();
        cipher
            .seal(&[0u8; 12], &0xfff0u16.to_be_bytes(), &mut length_block)
            .unwrap();
        let mut reader = AeadStreamReader::new(method, &key, &salt).unwrap();
        let mut output = vec![0x55u8];
        assert_eq!(
            reader.open_chunk(&length_block, &mut output),
            Err(ShadowsocksError::ChunkTooLarge {
                length: 65520,
                max: MAX_CHUNK_PAYLOAD,
            })
        );
        assert_eq!(output, [0x55]);
        assert_eq!(reader.nonce(), &[0u8; 12]);
    }
}
