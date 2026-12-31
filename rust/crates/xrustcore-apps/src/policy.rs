//! Resolves per-level policy into the immutable snapshot used by sessions.

use std::{collections::BTreeMap, time::Duration};

pub use xrustcore_session::{PolicySnapshot, Timeouts};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UserStats {
    pub uplink: bool,
    pub downlink: bool,
    pub online: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SystemStats {
    pub inbound_uplink: bool,
    pub inbound_downlink: bool,
    pub outbound_uplink: bool,
    pub outbound_downlink: bool,
}

/// Overrides for one user level. An omitted field inherits its default.
#[derive(Clone, Debug, Default)]
pub struct PolicyLevel {
    pub handshake: Option<Duration>,
    pub connection_idle: Option<Duration>,
    pub uplink_only: Option<Duration>,
    pub downlink_only: Option<Duration>,
    /// Bytes, with `0` for no buffering and `-1` for unlimited buffering.
    pub buffer_size: Option<i32>,
    pub stats: UserStats,
}

#[derive(Clone, Debug, Default)]
pub struct PolicyConfig {
    pub levels: BTreeMap<u32, PolicyLevel>,
    pub system_stats: SystemStats,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("invalid buffer size {0} bytes: expected -1 or a nonnegative byte count")]
pub struct InvalidBufferSize(pub i32);

/// Resolved session settings and the per-user statistics switches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub session: PolicySnapshot,
    pub stats: UserStats,
}

impl Default for Policy {
    fn default() -> Self {
        let buffer_size = if cfg!(any(target_arch = "arm", target_arch = "mips")) {
            0
        } else if cfg!(any(target_arch = "aarch64", target_arch = "mips64")) {
            4 * 1024
        } else {
            512 * 1024
        };
        Self {
            session: PolicySnapshot {
                buffer_size: Some(buffer_size),
                ..PolicySnapshot::default()
            },
            stats: UserStats::default(),
        }
    }
}

/// Go's zero-value manager treats level one specially until a policy
/// application is configured (even an empty one).
pub fn default_connection_idle(level: u32, configured: bool) -> Duration {
    if !configured && level == 1 {
        Duration::from_secs(600)
    } else {
        Timeouts::default().connection_idle
    }
}

impl Policy {
    /// Resolves an exact level match. An absent policy section (`None`), as
    /// opposed to an explicitly empty one, gives level 1 a 600s idle timeout.
    pub fn for_level(level: u32, config: Option<&PolicyConfig>) -> Result<Self, InvalidBufferSize> {
        let mut policy = Self::default();
        policy.session.timeouts.connection_idle = default_connection_idle(level, config.is_some());
        let Some(overrides) = config.and_then(|config| config.levels.get(&level)) else {
            return Ok(policy);
        };
        let timeouts = &mut policy.session.timeouts;
        timeouts.handshake = overrides.handshake.unwrap_or(timeouts.handshake);
        timeouts.connection_idle = overrides
            .connection_idle
            .unwrap_or(timeouts.connection_idle);
        timeouts.uplink_only = overrides.uplink_only.unwrap_or(timeouts.uplink_only);
        timeouts.downlink_only = overrides.downlink_only.unwrap_or(timeouts.downlink_only);
        if let Some(size) = overrides.buffer_size {
            policy.session.buffer_size = match size {
                -1 => None,
                _ => Some(usize::try_from(size).map_err(|_| InvalidBufferSize(size))?),
            };
        }
        policy.stats = overrides.stats;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_timeouts_and_absent_level_one_match_go() {
        let defaults = Policy::for_level(0, None).unwrap();
        assert_eq!(
            defaults.session.timeouts,
            Timeouts {
                handshake: Duration::from_secs(60),
                connection_idle: Duration::from_secs(300),
                uplink_only: Duration::from_secs(1),
                downlink_only: Duration::from_secs(1),
            }
        );
        assert_eq!(defaults.stats, UserStats::default());
        assert_eq!(
            Policy::for_level(1, None)
                .unwrap()
                .session
                .timeouts
                .connection_idle,
            Duration::from_secs(600)
        );
        assert_eq!(
            Policy::for_level(1, Some(&PolicyConfig::default())).unwrap(),
            defaults
        );
    }

    #[test]
    fn overrides_exact_level_and_preserves_explicit_zero() {
        let overrides = PolicyLevel {
            handshake: Some(Duration::ZERO),
            buffer_size: Some(0),
            stats: UserStats {
                online: true,
                ..UserStats::default()
            },
            ..PolicyLevel::default()
        };
        let config = PolicyConfig {
            levels: [(7, overrides)].into(),
            ..PolicyConfig::default()
        };
        let policy = Policy::for_level(7, Some(&config)).unwrap();
        assert_eq!(policy.session.buffer_size, Some(0));
        assert_eq!(policy.session.timeouts.handshake, Duration::ZERO);
        assert_eq!(
            policy.session.timeouts.connection_idle,
            Duration::from_secs(300)
        );
        assert!(policy.stats.online);
        assert_eq!(
            Policy::for_level(8, Some(&config)).unwrap(),
            Policy::default()
        );
    }

    #[test]
    fn accepts_unlimited_and_rejects_other_negative_buffer_sizes() {
        let mut config = PolicyConfig::default();
        config.levels.insert(
            0,
            PolicyLevel {
                buffer_size: Some(-1),
                ..PolicyLevel::default()
            },
        );
        assert_eq!(
            Policy::for_level(0, Some(&config))
                .unwrap()
                .session
                .buffer_size,
            None
        );
        config.levels.get_mut(&0).unwrap().buffer_size = Some(-2);
        assert_eq!(
            Policy::for_level(0, Some(&config)),
            Err(InvalidBufferSize(-2))
        );
    }
}
