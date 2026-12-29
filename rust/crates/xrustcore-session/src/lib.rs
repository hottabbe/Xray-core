//! Per-session metadata shared by inbound and outbound handlers.

use std::num::NonZeroU32;

/// A session identifier for correlating events, not an authentication token.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SessionId(NonZeroU32);

impl SessionId {
    /// Rejects zero, which `common/session.NewID` never issues.
    pub fn new(value: u32) -> Option<Self> {
        NonZeroU32::new(value).map(Self)
    }

    /// Returns the numeric identifier for diagnostics.
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

#[cfg(test)]
mod tests {
    use super::SessionId;

    #[test]
    fn reserves_zero_and_preserves_high_bits() {
        assert_eq!(SessionId::new(0), None);
        assert_eq!(SessionId::new(u32::MAX).map(SessionId::get), Some(u32::MAX));
    }
}
