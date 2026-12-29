//! Xray `mlkem768x25519plus`, layered **before** the VLESS request header.
//!
//! Keep one [`Client`] per outbound and one [`Server`] per inbound to share
//! tickets across connections. Pass the result of `handshake` directly to
//! [`super::connect_vless`] or [`super::handle_vless`]. The caller owns the
//! deadline and cancels by dropping the handshake/stream.
//!
//! The TLS-shaped records here are not TLS. There is no negotiation through
//! VLESS Addons, no close_notify, and no automatic replay of application data.

mod config;
mod crypto;
mod exchange;
mod handshake;
mod kdf;
mod stream;
mod tickets;

pub use config::{EncryptionConfig, Mode, Timing};
pub use crypto::CipherSuite;
pub use handshake::{Client, ClientHandshake, Server};
pub use stream::EncryptedStream;

use std::io;

type Result<T> = std::result::Result<T, EncryptionError>;

/// Errors never include the supplied key, decrypted bytes or ticket.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EncryptionError {
    #[error("VLESS encryption configuration: {0}")]
    Config(&'static str),
    #[error("invalid VLESS encryption message: {0}")]
    Invalid(&'static str),
    #[error("VLESS encryption authentication failed")]
    Authentication,
    #[error("invalid ML-KEM-768 encapsulation key")]
    KemKey,
    #[error("invalid X25519 public key")]
    X25519,
    #[error("VLESS encryption: expired or unknown ticket")]
    ExpiredTicket,
    #[error("VLESS encryption: replay detected")]
    Replay,
    #[error("VLESS encryption: new handshake needed")]
    NewHandshake,
    #[error("VLESS encryption: random number generation failed")]
    Random(#[from] getrandom::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<EncryptionError> for io::Error {
    fn from(error: EncryptionError) -> Self {
        match error {
            EncryptionError::Io(e) => e,
            _ => io::Error::new(io::ErrorKind::InvalidData, error),
        }
    }
}
