//! Network address and destination types shared by listeners and dialers.

use std::num::TryFromIntError;

/// TCP or UDP port. Zero is representable, as in `common/net.PortFromInt`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Port(u16);

impl TryFrom<u32> for Port {
    type Error = TryFromIntError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        u16::try_from(value).map(Self)
    }
}

impl Port {
    /// Returns the port number in host byte order.
    pub const fn get(self) -> u16 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::Port;

    #[test]
    fn accepts_the_full_port_range_without_truncating() {
        assert_eq!(Port::try_from(0).map(Port::get), Ok(0));
        assert_eq!(Port::try_from(65535).map(Port::get), Ok(u16::MAX));
        assert!(Port::try_from(65536).is_err());
        assert!(Port::try_from(u32::MAX).is_err());
    }
}
