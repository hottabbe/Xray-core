use std::fmt;
use std::str::FromStr;

/// A 16-byte UUID used as a VLESS user identifier.
///
/// This is a small, local representation until `xrustcore-util` owns the shared
/// UUID helpers. It accepts canonical (`8-4-4-4-12`) and compact (32 hex digits)
/// text forms, the two forms used by Xray configuration UUIDs.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Uuid([u8; 16]);

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Uuid(<redacted>)")
    }
}

/// Errors returned when parsing a UUID string.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum UuidError {
    /// The input is neither 32 nor 36 characters long.
    #[error("UUID must be 32 compact or 36 canonical hex characters")]
    Length,
    /// A character outside hexadecimal digits or hyphens was found.
    #[error("UUID contains a non-hexadecimal character")]
    Hex,
    /// A canonical UUID does not have hyphens at positions 8, 13, 18 and 23.
    #[error("invalid UUID hyphen placement")]
    Hyphen,
}

impl Uuid {
    /// Wraps raw UUID bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Consumes the UUID and returns its raw 16 bytes.
    pub const fn into_bytes(self) -> [u8; 16] {
        self.0
    }

    /// Returns a copy matching Go `vless.ProcessUUID`: bytes 6 and 7 are zeroed.
    ///
    /// Go's VLESS validator keys users by this processed form, allowing the
    /// bytes 6–7 of the wire UUID to carry the `VlessRoute` value.
    pub const fn processed(self) -> Self {
        let mut bytes = self.0;
        bytes[6] = 0;
        bytes[7] = 0;
        Self(bytes)
    }

    /// Returns the `VlessRoute` value carried in raw UUID bytes 6 and 7.
    ///
    /// The two bytes are interpreted as a big-endian port, matching Go
    /// `net.PortFromBytes(userSentID[6:8])`.
    pub const fn route(self) -> u16 {
        u16::from_be_bytes([self.0[6], self.0[7]])
    }

    /// Parses canonical or compact hexadecimal UUID text.
    ///
    /// Uppercase hex digits are accepted and normalized by [`fmt::Display`] to
    /// lowercase.
    pub fn parse(text: &str) -> Result<Self, UuidError> {
        let bytes = text.as_bytes();
        let canonical = match bytes.len() {
            32 => false,
            36 => true,
            _ => return Err(UuidError::Length),
        };
        let mut hex = [0u8; 32];
        let mut index = 0usize;
        for (position, &byte) in bytes.iter().enumerate() {
            if canonical && matches!(position, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return Err(UuidError::Hyphen);
                }
                continue;
            }
            let Some(slot) = hex.get_mut(index) else {
                return Err(UuidError::Length);
            };
            *slot = byte;
            index += 1;
        }
        if index != 32 {
            return Err(UuidError::Length);
        }
        let mut uuid = [0u8; 16];
        let (pairs, remainder) = hex.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(UuidError::Length);
        }
        for (slot, pair) in uuid.iter_mut().zip(pairs) {
            let &[high, low] = pair;
            *slot = (nibble(high)? << 4) | nibble(low)?;
        }
        Ok(Self(uuid))
    }
}

fn nibble(byte: u8) -> Result<u8, UuidError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(UuidError::Hex),
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = &self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[0],
            bytes[1],
            bytes[2],
            bytes[3],
            bytes[4],
            bytes[5],
            bytes[6],
            bytes[7],
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15],
        )
    }
}

impl From<[u8; 16]> for Uuid {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl From<Uuid> for [u8; 16] {
    fn from(uuid: Uuid) -> Self {
        uuid.into_bytes()
    }
}

impl From<xrustcore_util::Uuid> for Uuid {
    fn from(uuid: xrustcore_util::Uuid) -> Self {
        Self(*uuid.as_bytes())
    }
}

impl From<Uuid> for xrustcore_util::Uuid {
    fn from(uuid: Uuid) -> Self {
        Self::from_bytes(uuid.into_bytes())
    }
}

impl FromStr for Uuid {
    type Err = UuidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
