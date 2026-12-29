use std::fmt;
use std::str::FromStr;

/// A 16-byte UUID used as a VLESS user identifier.
///
/// This is a small, local representation until `xrustcore-util` owns the shared
/// UUID helpers. It accepts canonical (`8-4-4-4-12`) and compact (32 hex digits)
/// text forms, the two forms used by Xray configuration UUIDs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Uuid([u8; 16]);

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

impl FromStr for Uuid {
    type Err = UuidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
