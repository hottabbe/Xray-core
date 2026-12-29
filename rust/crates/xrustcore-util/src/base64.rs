//! RFC 4648 encodings and Xray's prefixed, optionally gzip-compressed values.

use std::io::{self, Read, Write};

pub use ::base64::DecodeError;
use ::base64::{
    Engine, alphabet,
    engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, NO_PAD, PAD},
};
use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};

/// Standard alphabet with required padding.
pub static STANDARD: Encoding = Encoding::new(&alphabet::STANDARD, PAD);
/// Standard alphabet without padding.
pub static STANDARD_NO_PAD: Encoding = Encoding::new(&alphabet::STANDARD, NO_PAD);
/// URL-safe alphabet with required padding.
pub static URL_SAFE: Encoding = Encoding::new(&alphabet::URL_SAFE, PAD);
/// URL-safe alphabet without padding.
pub static URL_SAFE_NO_PAD: Encoding = Encoding::new(&alphabet::URL_SAFE, NO_PAD);

/// A fixed alphabet and padding policy, as in Go `encoding/base64`.
pub struct Encoding(GeneralPurpose);

impl Encoding {
    const fn new(alphabet: &alphabet::Alphabet, config: GeneralPurposeConfig) -> Self {
        // Go's non-Strict encodings ignore unused low bits in the final symbol.
        Self(GeneralPurpose::new(
            alphabet,
            config.with_decode_allow_trailing_bits(true),
        ))
    }

    /// Encodes bytes without a prefix or line breaks.
    pub fn encode(&self, data: &[u8]) -> String {
        self.0.encode(data)
    }

    /// Decodes bare Base64. Only CR and LF are ignored, as in Go.
    pub fn decode(&self, value: &str) -> Result<Vec<u8>, DecodeError> {
        if value.contains(['\r', '\n']) {
            self.0.decode(value.replace(['\r', '\n'], ""))
        } else {
            self.0.decode(value)
        }
    }
}

/// Prefix for standard padded Base64 in Xray.
pub const PREFIX: &str = "base64:";
/// Prefix for gzip data in standard padded Base64 in Xray.
pub const GZIP_PREFIX: &str = "base64+gzip:";

/// Encodes an Xray value, using the highest gzip compression level if requested.
pub fn encode_xray(data: &[u8], gzip: bool) -> io::Result<String> {
    let mut value = String::from(if gzip { GZIP_PREFIX } else { PREFIX });
    if gzip {
        let mut writer = GzEncoder::new(Vec::new(), Compression::best());
        writer.write_all(data)?;
        STANDARD.0.encode_string(writer.finish()?, &mut value);
    } else {
        STANDARD.0.encode_string(data, &mut value);
    }
    Ok(value)
}

/// Failure decoding a possibly compressed Xray value.
#[derive(Debug, thiserror::Error)]
pub enum XrayDecodeError {
    /// Malformed alphabet, length or padding.
    #[error("failed to decode base64: {0}")]
    Base64(#[from] DecodeError),
    /// The gzip stream is invalid, truncated or corrupt.
    #[error("failed to decompress gzip: {0}")]
    Gzip(#[source] io::Error),
    /// The decoded or expanded data exceeds the caller's byte limit.
    #[error("decoded data exceeds {0} bytes")]
    TooLarge(usize),
}

/// Decodes bare or prefixed standard Base64. `force_gzip` corresponds to
/// `base64 decode -gzip`; the gzip prefix always enables decompression.
/// `max_output` bounds the result and gzip expansion across all members.
pub fn decode_xray(
    value: &str,
    force_gzip: bool,
    max_output: usize,
) -> Result<Vec<u8>, XrayDecodeError> {
    let (payload, gzip) = match value.strip_prefix(GZIP_PREFIX) {
        Some(payload) => (payload, true),
        None => (value.strip_prefix(PREFIX).unwrap_or(value), force_gzip),
    };
    let mut data = STANDARD.decode(payload)?;
    if gzip {
        let mut expanded = Vec::new();
        MultiGzDecoder::new(data.as_slice())
            .take((max_output as u64).saturating_add(1))
            .read_to_end(&mut expanded)
            .map_err(XrayDecodeError::Gzip)?;
        data = expanded;
    }
    if data.len() > max_output {
        return Err(XrayDecodeError::TooLarge(max_output));
    }
    Ok(data)
}
