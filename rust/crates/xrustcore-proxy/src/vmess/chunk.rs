//! VMess chunk-size codecs and SHAKE128 padding length generation.
//!
//! Matches Go `common/crypto/chunk.go` (`PlainChunkSizeParser`) and
//! `proxy/vmess/encoding/auth.go` (`ShakeSizeParser`). Both encoders emit a
//! big-endian `u16`; the SHAKE variant XORs the size with the next two bytes
//! of a SHAKE128 stream seeded with the body IV. Padding length generation
//! draws the next two bytes and reduces them modulo 64.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake128Reader};

use super::VmessError;

/// Number of bytes in a plain or SHAKE-masked chunk-size field.
pub const CHUNK_SIZE_BYTES: usize = 2;
/// Maximum padding length returned by Go `ShakeSizeParser.MaxPaddingLen`.
pub const MAX_PADDING_LEN: u16 = 64;

/// Encodes chunk sizes into wire bytes.
pub trait ChunkSizeEncoder {
    /// Number of bytes written per chunk size.
    fn size_bytes(&self) -> usize {
        CHUNK_SIZE_BYTES
    }

    /// Encodes `size` and appends its bytes to `output`.
    fn encode(&mut self, size: u16, output: &mut Vec<u8>);
}

/// Decodes chunk sizes from wire bytes.
pub trait ChunkSizeDecoder {
    /// Number of bytes read per chunk size.
    fn size_bytes(&self) -> usize {
        CHUNK_SIZE_BYTES
    }

    /// Decodes one size from the start of `input`.
    fn decode(&mut self, input: &[u8]) -> Result<u16, VmessError>;
}

/// Generates per-chunk clear-text padding lengths.
pub trait PaddingLengthGenerator {
    /// Maximum padding length (exclusive upper bound of 64).
    fn max_padding_len(&self) -> u16;

    /// Consumes the stream and returns the next padding length in `0..64`.
    fn next_padding_len(&mut self) -> u16;
}

/// Stateless plain `u16` big-endian chunk-size codec.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PlainChunkSizeParser;

impl PlainChunkSizeParser {
    /// Creates a plain chunk-size parser.
    pub const fn new() -> Self {
        Self
    }
}

impl ChunkSizeEncoder for PlainChunkSizeParser {
    fn encode(&mut self, size: u16, output: &mut Vec<u8>) {
        output.extend_from_slice(&size.to_be_bytes());
    }
}

impl ChunkSizeDecoder for PlainChunkSizeParser {
    fn decode(&mut self, input: &[u8]) -> Result<u16, VmessError> {
        match input {
            [high, low, ..] => Ok(u16::from_be_bytes([*high, *low])),
            _ => Err(VmessError::Truncated),
        }
    }
}

/// Stateful SHAKE128 chunk-size masking codec and padding generator.
pub struct ShakeSizeParser {
    reader: Shake128Reader,
}

impl ShakeSizeParser {
    /// Seeds a SHAKE128 stream with `iv` (normally the 16-byte body IV).
    pub fn new(iv: &[u8]) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(iv);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    fn next(&mut self) -> u16 {
        let mut buffer = [0u8; CHUNK_SIZE_BYTES];
        self.reader.read(&mut buffer);
        u16::from_be_bytes(buffer)
    }

    /// Maximum padding length returned by [`Self::next_padding_len`].
    pub const fn max_padding_len(&self) -> u16 {
        MAX_PADDING_LEN
    }

    /// Returns the next padding length (`next_u16 % 64`) in `0..64`.
    pub fn next_padding_len(&mut self) -> u16 {
        self.next() % MAX_PADDING_LEN
    }
}

impl ChunkSizeEncoder for ShakeSizeParser {
    fn encode(&mut self, size: u16, output: &mut Vec<u8>) {
        let mask = self.next();
        output.extend_from_slice(&(mask ^ size).to_be_bytes());
    }
}

impl ChunkSizeDecoder for ShakeSizeParser {
    fn decode(&mut self, input: &[u8]) -> Result<u16, VmessError> {
        let encoded = match input {
            [high, low, ..] => u16::from_be_bytes([*high, *low]),
            _ => return Err(VmessError::Truncated),
        };
        let mask = self.next();
        Ok(encoded ^ mask)
    }
}

impl PaddingLengthGenerator for ShakeSizeParser {
    fn max_padding_len(&self) -> u16 {
        Self::max_padding_len(self)
    }

    fn next_padding_len(&mut self) -> u16 {
        Self::next_padding_len(self)
    }
}
