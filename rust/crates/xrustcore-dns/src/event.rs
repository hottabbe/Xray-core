use std::{fmt, net::IpAddr, sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsStatus {
    Queried,
    CacheHit,
    Optimiste,
}

/// One nameserver result, before application-level IP filtering or fallback.
#[derive(Clone, Debug)]
pub struct DnsEvent {
    pub server: String,
    pub tag: String,
    pub domain: String,
    pub ips: Vec<IpAddr>,
    pub status: DnsStatus,
    pub elapsed: Duration,
    pub error: Option<String>,
}

impl fmt::Display for DnsEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = match self.status {
            DnsStatus::Queried => "got answer:",
            DnsStatus::CacheHit => "cache HIT:",
            DnsStatus::Optimiste => "cache OPTIMISTE:",
        };
        write!(f, "{} {status} {} -> [", self.server, self.domain)?;
        for (index, ip) in self.ips.iter().enumerate() {
            if index != 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}", ip.to_canonical())?;
        }
        f.write_str("]")?;
        if !self.elapsed.is_zero() {
            f.write_str(" ")?;
            write_duration(f, self.elapsed)?;
        }
        if let Some(error) = &self.error {
            write!(f, " <{error}>")?;
        }
        Ok(())
    }
}

fn write_duration(f: &mut fmt::Formatter<'_>, elapsed: Duration) -> fmt::Result {
    let seconds = elapsed.as_secs();
    let nanos = elapsed.subsec_nanos();
    let (whole, fraction, precision, unit) = if seconds != 0 {
        if seconds >= 3600 {
            write!(f, "{}h", seconds / 3600)?;
        }
        if seconds >= 60 {
            write!(f, "{}m", seconds / 60 % 60)?;
        }
        (seconds % 60, nanos, 9, "s")
    } else if nanos >= 1_000_000 {
        (u64::from(nanos / 1_000_000), nanos % 1_000_000, 6, "ms")
    } else if nanos >= 1_000 {
        (u64::from(nanos / 1_000), nanos % 1_000, 3, "µs")
    } else {
        (u64::from(nanos), 0, 0, "ns")
    };
    write!(f, "{whole}")?;
    if fraction != 0 {
        let fraction = format!("{fraction:0precision$}");
        write!(f, ".{}", fraction.trim_end_matches('0'))?;
    }
    f.write_str(unit)
}

/// A best-effort event receiver. The callback runs synchronously outside the
/// cache lock and must return promptly (e.g. use a bounded queue's `try_send`).
#[derive(Clone)]
pub struct DnsEventSink(Arc<dyn Fn(DnsEvent) + Send + Sync>);

impl DnsEventSink {
    pub fn new(send: impl Fn(DnsEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(send))
    }

    pub(crate) fn send(&self, event: DnsEvent) {
        (self.0)(event);
    }
}

impl fmt::Debug for DnsEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsEventSink").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_go_dns_records_and_duration_units() {
        let mut event = DnsEvent {
            server: "UDP:192.0.2.53:53".into(),
            tag: "routing".into(),
            domain: "Example.test.".into(),
            ips: ["192.0.2.2", "2001:db8::1", "::ffff:192.0.2.3"]
                .map(|ip| ip.parse().unwrap())
                .to_vec(),
            status: DnsStatus::Queried,
            elapsed: Duration::ZERO,
            error: None,
        };
        for (nanos, expected) in [
            (42, "42ns"),
            (23_125, "23.125µs"),
            (23_000_000, "23ms"),
            (23_000_001, "23.000001ms"),
            (1_200_000_000, "1.2s"),
            (60_000_000_000, "1m0s"),
            (3_600_000_000_001, "1h0m0.000000001s"),
        ] {
            event.elapsed = Duration::from_nanos(nanos);
            assert_eq!(
                event.to_string(),
                format!(
                    "UDP:192.0.2.53:53 got answer: Example.test. -> [192.0.2.2, 2001:db8::1, 192.0.2.3] {expected}"
                )
            );
        }
        event.ips.clear();
        event.elapsed = Duration::ZERO;
        event.error = Some("rcode: 3".into());
        for (status, text) in [
            (DnsStatus::CacheHit, "cache HIT:"),
            (DnsStatus::Optimiste, "cache OPTIMISTE:"),
        ] {
            event.status = status;
            assert_eq!(
                event.to_string(),
                format!("UDP:192.0.2.53:53 {text} Example.test. -> [] <rcode: 3>")
            );
        }
    }
}
