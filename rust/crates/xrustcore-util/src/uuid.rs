use std::{fmt, io, str::FromStr};

use sha1::{Digest, Sha1};

use crate::fill_random;

/// A 16-byte UUID in wire order. `FromStr` accepts canonical or compact hex.
/// Use [`Uuid::parse_xray`] for Xray user IDs, including short names.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Uuid([u8; 16]);

/// A malformed UUID or an unsupported Xray identifier length.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("invalid UUID")]
pub struct ParseUuidError;

impl Uuid {
    /// The all-zero UUID, also Xray's namespace for short user IDs.
    pub const NIL: Self = Self([0; 16]);
    /// The RFC 9562 DNS namespace.
    pub const NAMESPACE_DNS: Self = Self(0x6ba7b8109dad11d180b400c04fd430c8_u128.to_be_bytes());
    /// The RFC 9562 URL namespace.
    pub const NAMESPACE_URL: Self = Self(0x6ba7b8119dad11d180b400c04fd430c8_u128.to_be_bytes());
    /// Maximum byte length of a user ID that Xray maps to UUIDv5.
    pub const MAX_NAME_LEN: usize = 30;

    /// Constructs a UUID from its 16 wire bytes, preserving all bits.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrows the UUID's wire bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Generates a UUIDv4 or returns the OS random source's error.
    pub fn new_v4() -> io::Result<Self> {
        let mut bytes = [0; 16];
        fill_random(&mut bytes)?;
        Ok(Self::with_version(bytes, 4))
    }

    /// Derives UUIDv5 from the namespace bytes followed by the unmodified name.
    pub fn new_v5(namespace: &Self, name: &[u8]) -> Self {
        let digest = Sha1::new()
            .chain_update(namespace.as_bytes())
            .chain_update(name)
            .finalize();
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&digest[..16]);
        Self::with_version(bytes, 5)
    }

    fn with_version(mut bytes: [u8; 16], version: u8) -> Self {
        bytes[6] = (bytes[6] & 0x0f) | (version << 4);
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Matches Go `common/uuid.ParseString`: 1–30 bytes are names in the nil
    /// namespace. At 32–36 bytes Go accepts an optional dash before each group
    /// (even the first) and ignores any bytes left after the fifth group.
    pub fn parse_xray(input: &str) -> Result<Self, ParseUuidError> {
        let text = input.as_bytes();
        match text.len() {
            1..=Self::MAX_NAME_LEN => Ok(Self::new_v5(&Self::NIL, text)),
            32..=36 => {
                Self::parse_groups(text.strip_prefix(b"-").unwrap_or(text)).map(|(id, _)| id)
            }
            _ => Err(ParseUuidError),
        }
    }

    fn parse_groups(mut text: &[u8]) -> Result<(Self, &[u8]), ParseUuidError> {
        let mut bytes = [0; 16];
        for (i, byte) in bytes.iter_mut().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                text = text.strip_prefix(b"-").unwrap_or(text);
            }
            let [high, low, rest @ ..] = text else {
                return Err(ParseUuidError);
            };
            let high = char::from(*high).to_digit(16).ok_or(ParseUuidError)?;
            let low = char::from(*low).to_digit(16).ok_or(ParseUuidError)?;
            *byte = (high << 4 | low) as u8;
            text = rest;
        }
        Ok((Self(bytes), text))
    }
}

impl TryFrom<&[u8]> for Uuid {
    type Error = ParseUuidError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        bytes.try_into().map(Self).map_err(|_| ParseUuidError)
    }
}

impl FromStr for Uuid {
    type Err = ParseUuidError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if !matches!(input.len(), 32 | 36) {
            return Err(ParseUuidError);
        }
        match Self::parse_groups(input.as_bytes())? {
            (id, []) => Ok(id),
            _ => Err(ParseUuidError),
        }
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
