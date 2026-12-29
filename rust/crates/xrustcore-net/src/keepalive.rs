use std::{io, time::Duration};

use socket2::{SockRef, TcpKeepalive};

/// TCP keepalive policy. The probe count is left at the OS default (Go's `-1`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpKeepAliveConfig {
    Disabled,
    Enabled { idle: Duration, interval: Duration },
}

impl Default for TcpKeepAliveConfig {
    fn default() -> Self {
        Self::Enabled {
            idle: Duration::from_secs(120),
            interval: Duration::from_secs(60),
        }
    }
}

/// Nonzero idle and interval values with opposite signs are invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: {idle} {interval}")]
pub struct TcpKeepAliveError {
    pub idle: i32,
    pub interval: i32,
}

/// Maps Xray `sockopt` keepalive values (in seconds) to the Hray TCP policy.
pub fn hray_tcp_keepalive(
    idle: Option<i32>,
    interval: Option<i32>,
) -> Result<TcpKeepAliveConfig, TcpKeepAliveError> {
    let (idle, interval) = (idle.unwrap_or(0), interval.unwrap_or(0));
    if idle == 0 && interval == 0 {
        return Ok(TcpKeepAliveConfig::default());
    }
    if i64::from(idle) * i64::from(interval) < 0 {
        return Err(TcpKeepAliveError { idle, interval });
    }
    if idle < 0 || interval < 0 {
        return Ok(TcpKeepAliveConfig::Disabled);
    }
    let seconds = |value| Duration::from_secs(if value == 0 { 45 } else { value as u64 });
    Ok(TcpKeepAliveConfig::Enabled {
        idle: seconds(idle),
        interval: seconds(interval),
    })
}

impl TcpKeepAliveConfig {
    pub(crate) fn apply(self, socket: &SockRef<'_>) -> io::Result<()> {
        match self {
            Self::Disabled => socket.set_keepalive(false),
            Self::Enabled { idle, interval } => {
                let keepalive = TcpKeepalive::new().with_time(idle);
                // Match the targets where socket2 exposes TCP_KEEPINTVL.
                #[cfg(any(
                    target_os = "android",
                    target_os = "dragonfly",
                    target_os = "emscripten",
                    target_os = "freebsd",
                    target_os = "fuchsia",
                    target_os = "illumos",
                    target_os = "ios",
                    target_os = "visionos",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "netbsd",
                    target_os = "tvos",
                    target_os = "watchos",
                    target_os = "windows",
                    target_os = "cygwin",
                    target_os = "nuttx",
                    all(target_os = "wasi", not(target_env = "p1")),
                ))]
                let keepalive = keepalive.with_interval(interval);
                let _ = interval;
                socket.set_tcp_keepalive(&keepalive)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_hray_keepalive_cases() {
        let enabled = |idle, interval| TcpKeepAliveConfig::Enabled {
            idle: Duration::from_secs(idle),
            interval: Duration::from_secs(interval),
        };
        for (idle, interval, expected) in [
            (None, None, enabled(120, 60)),
            (Some(0), Some(0), enabled(120, 60)),
            (Some(-1), None, TcpKeepAliveConfig::Disabled),
            (Some(-1), Some(-1), TcpKeepAliveConfig::Disabled),
            (Some(0), Some(-1), TcpKeepAliveConfig::Disabled),
            (Some(90), None, enabled(90, 45)),
            (None, Some(20), enabled(45, 20)),
            (Some(90), Some(20), enabled(90, 20)),
        ] {
            assert_eq!(hray_tcp_keepalive(idle, interval), Ok(expected));
        }
        for (idle, interval) in [(-1, 30), (90, -1), (i32::MIN, i32::MAX)] {
            let error = hray_tcp_keepalive(Some(idle), Some(interval)).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: {idle} {interval}"
                )
            );
        }
    }
}
