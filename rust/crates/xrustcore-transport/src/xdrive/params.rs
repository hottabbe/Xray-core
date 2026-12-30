use std::time::Duration;

use tokio::time::Instant;
use xrustcore_proto::xray::transport::internet::xdrive::Config;

use super::MAX_SEGMENT;

#[derive(Clone, Copy)]
pub(super) struct Params {
    pub segment: usize,
    pub flush: Duration,
    pub min_poll: Duration,
    pub max_poll: Duration,
    pub eager: Duration,
    pub hole: Duration,
    pub ttl: Duration,
    pub concurrency: usize,
}

impl Params {
    pub(super) fn new(c: &Config) -> Self {
        let default = |v: u32, fallback| if v == 0 { fallback } else { v };
        let ms = |v, fallback| Duration::from_millis(default(v, fallback).into());
        let min_poll = ms(c.poll_interval_ms, 50);
        let drive = matches!(c.service.as_str(), "google-drive" | "Google Drive");
        Self {
            segment: (default(c.segment_bytes, 512 << 10) as usize).min(MAX_SEGMENT),
            flush: ms(c.flush_interval_ms, 20),
            min_poll,
            max_poll: ms(c.max_poll_interval_ms, if drive { 200 } else { 500 }).max(min_poll),
            eager: ms(c.eager_window_ms, 2000),
            hole: ms(c.hole_timeout_ms, 30_000),
            ttl: Duration::from_secs(default(c.session_ttl_seconds, 300).into()),
            concurrency: default(c.concurrency, if drive { 64 } else { 8 }).min(256) as usize,
        }
    }

    pub(super) fn poller(self) -> Poller {
        Poller {
            p: self,
            active: Instant::now(),
            delay: self.min_poll,
        }
    }
}

pub(super) struct Poller {
    p: Params,
    active: Instant,
    delay: Duration,
}

impl Poller {
    pub(super) fn next(&mut self, advanced: bool) -> Duration {
        if advanced {
            self.active = Instant::now();
        }
        self.delay = if self.active.elapsed() < self.p.eager {
            self.p.min_poll
        } else {
            (2 * self.delay).min(self.p.max_poll)
        };
        self.delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn defaults_caps_and_eager_backoff() {
        let mut c = Config::default();
        let p = Params::new(&c);
        assert_eq!((p.segment, p.concurrency), (524288, 8));
        assert_eq!(
            (p.flush.as_millis(), p.hole.as_secs(), p.ttl.as_secs()),
            (20, 30, 300)
        );
        let mut poll = p.poller();
        assert_eq!(poll.next(false).as_millis(), 50);
        tokio::time::advance(p.eager).await;
        for expected in [100, 200, 400, 500, 500] {
            assert_eq!(poll.next(false).as_millis(), expected);
        }
        assert_eq!(poll.next(true), p.min_poll);
        c.service = "google-drive".into();
        let d = Params::new(&c);
        assert_eq!((d.max_poll.as_millis(), d.concurrency), (200, 64));
        c.segment_bytes = u32::MAX;
        c.concurrency = u32::MAX;
        c.poll_interval_ms = 5000;
        let p = Params::new(&c);
        assert_eq!(
            (p.segment, p.concurrency, p.max_poll.as_secs()),
            (MAX_SEGMENT, 256, 5)
        );
    }
}
