//! Wire-level uTLS presets and REALITY authentication for a TLS backend.
//!
//! Build a fresh [`ClientHelloParams`] per connection. After any SessionID
//! edits, hash the final handshake (including its 4-byte header) into the TLS
//! transcript; only [`record`] adds the TCP TLS record header. No socket I/O,
//! negotiation, record protection or PKI fallback happens here.

mod hello;
mod keys;
mod parse;
mod preset;
pub mod reality;

pub use hello::{
    ClientHelloLayout, ClientHelloParams, EchGrease, build_client_hello, build_with_ticket,
    chrome_quic_extensions, record,
};
pub use keys::{
    ClientKeys, MLKEM1024, P256, P256_MLKEM768, P384, P384_MLKEM1024, P521, ServerShare, X25519,
    X25519_KYBER, X25519_MLKEM768, server_key_share,
};
pub use parse::{ClientHello, KeyShare, agent_len, parse_client_hello};
pub use preset::{ALPS, ALPS_NEW, ClientHelloSpec, SUPPORTED_FINGERPRINTS, known_fingerprint};

/// One complete initial handshake in one TLSPlaintext record.
pub const MAX_HELLO_LEN: usize = 1 << 14;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("unsupported uTLS fingerprint (see SUPPORTED_FINGERPRINTS)")]
    UnsupportedFingerprint,
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    #[error("invalid ClientHello: {0}")]
    Hello(&'static str),
    #[error("message exceeds wire size limit")]
    TooLarge,
    #[error("missing, invalid or unsupported key share")]
    KeyShare,
    #[error("randomness unavailable")]
    Entropy,
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("REALITY requires TLS 1.3 and X25519MLKEM768 before optional X25519")]
    RealityOffer,
    #[error("unrecognized REALITY server name")]
    ServerName,
    #[error("REALITY session authentication failed")]
    Authentication,
    #[error("REALITY client version outside permitted range")]
    Version,
    #[error("REALITY client timestamp outside permitted range")]
    Time,
    #[error("unrecognized REALITY short ID")]
    ShortId,
    #[error("invalid REALITY leaf certificate or Ed25519 proof")]
    Certificate,
    #[error("invalid REALITY ML-DSA-65 proof")]
    MlDsa,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Entropy)?;
    Ok(bytes)
}

// Rejection sampling for the small preset/shuffle tables; bound retries
// even on a broken random source.
fn index(len: u8) -> Result<u8> {
    let threshold = len.wrapping_neg() % len;
    for _ in 0..32 {
        let [v] = random()?;
        if v >= threshold {
            return Ok(v % len);
        }
    }
    Err(Error::Entropy)
}
