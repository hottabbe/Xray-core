use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use tokio::time::Instant;
use xrustcore_proto::xray::transport::internet::splithttp::{RangeConfig, XmuxConfig};

use super::{InvalidConfig, Result, Sockets};

pub(in crate::xdrive) struct Pool(XmuxConfig);

fn sample(range: Option<RangeConfig>) -> usize {
    let RangeConfig { from, to } = range.unwrap_or_default();
    if from == to {
        from as usize
    } else {
        fastrand::i32(from..to) as usize
    }
}

impl Pool {
    pub(in crate::xdrive) fn parse(xmux: Option<XmuxConfig>) -> Result<Self> {
        let x = xmux.unwrap_or_default();
        for r in [
            x.max_connections,
            x.max_concurrency,
            x.c_max_reuse_times,
            x.h_max_request_times,
            x.h_max_reusable_secs,
        ]
        .into_iter()
        .flatten()
        {
            if r.from < 0 || r.from > r.to {
                return Err(InvalidConfig("invalid XDrive xmux range"));
            }
        }
        if x.max_connections.is_some_and(|r| r.to > 0)
            && x.max_concurrency.is_some_and(|r| r.to > 0)
        {
            return Err(InvalidConfig(
                "XDrive maxConnections conflicts with maxConcurrency",
            ));
        }
        Ok(Self(x))
    }

    pub(in crate::xdrive) fn media_connections(&self) -> usize {
        self.0
            .max_connections
            .filter(|r| r.to > 0)
            .map_or(4, |r| r.to as usize)
            .min(256)
    }

    pub(super) fn keep_alive(&self) -> i64 {
        self.0.h_keep_alive_period.min(86_400)
    }

    pub(super) fn manager(&self, media: bool) -> Manager {
        Manager {
            limits: self.0,
            max_connections: sample(self.0.max_connections).min(256),
            max_concurrency: sample(self.0.max_concurrency),
            lanes: (0..if media { self.media_connections() } else { 1 })
                .map(|_| Lane::default())
                .collect(),
            next: 0,
        }
    }
}

#[derive(Default)]
struct Lane {
    available: Vec<Entry>,
    active: Arc<AtomicUsize>,
    cost: Arc<Mutex<Option<(Instant, f64)>>>,
}

struct Entry {
    lease: Arc<Lease>,
    uses: Option<usize>,
}

pub(super) struct Manager {
    limits: XmuxConfig,
    max_connections: usize,
    max_concurrency: usize,
    lanes: Vec<Lane>,
    next: usize,
}

pub(super) struct Lease {
    pub(super) sockets: Sockets,
    requests: AtomicUsize,
    expires: Option<Instant>,
    running: AtomicUsize,
}

impl Lease {
    fn reusable(&self) -> bool {
        self.requests.load(Relaxed) > 0 && self.expires.is_none_or(|t| Instant::now() < t)
    }
}

pub(super) struct Running(Arc<Lease>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Relaxed);
    }
}

impl Running {
    fn new(lease: Arc<Lease>) -> Self {
        lease.running.fetch_add(1, Relaxed);
        Self(lease)
    }
}

pub(super) struct RequestLease {
    lease: Running,
    lane: Arc<AtomicUsize>,
    cost: Arc<Mutex<Option<(Instant, f64)>>>,
    work: usize,
}

impl RequestLease {
    pub(super) fn sockets(&self) -> &Sockets {
        &self.lease.0.sockets
    }

    pub(super) fn delivered(&self, bytes: usize, elapsed: Duration) {
        let mut estimate = self.cost.lock().unwrap();
        let now = Instant::now();
        let sample = elapsed.as_secs_f64() / (bytes + (256 << 10)) as f64;
        *estimate = Some((
            now,
            estimate
                .filter(|(at, _)| at.elapsed() < Duration::from_secs(60))
                .map_or(sample, |(_, old)| (sample + old) / 2.0),
        ));
    }
}

impl Drop for RequestLease {
    fn drop(&mut self) {
        self.lane.fetch_sub(self.work, Relaxed);
    }
}

impl Manager {
    pub(super) fn acquire(
        &mut self,
        pinned: &Mutex<Option<Running>>,
        media: bool,
        work: usize,
    ) -> RequestLease {
        let mut pinned = pinned.lock().unwrap();
        let lane_sample = |lane: &Lane| {
            lane.cost
                .lock()
                .unwrap()
                .filter(|(at, _)| at.elapsed() < Duration::from_secs(60))
                .map(|(_, sample)| sample)
        };
        let fallback = if media {
            self.lanes.iter().find_map(lane_sample).unwrap_or(1.0)
        } else {
            1.0
        };
        let score = |i: usize| {
            let lane = &self.lanes[i];
            let cost = if media {
                lane_sample(lane).unwrap_or(fallback)
            } else {
                1.0
            };
            (lane.active.load(Relaxed) + work) as f64 * cost
        };
        let i = (0..self.lanes.len())
            .map(|offset| (self.next + offset) % self.lanes.len())
            .map(|i| (i, score(i)))
            .min_by(|(_, a), (_, b)| a.total_cmp(b))
            .map(|(i, _)| i)
            .unwrap_or_default();
        self.next = (i + 1) % self.lanes.len();
        let lane = &mut self.lanes[i];
        lane.available
            .retain(|c| c.uses != Some(0) && c.lease.reusable());
        let lease = match &*pinned {
            Some(p) if p.0.reusable() => p.0.clone(),
            _ => {
                *pinned = None;
                let max = if media { 1 } else { self.max_connections };
                let existing = if lane.available.len() < max {
                    None
                } else {
                    let eligible: Vec<_> = lane
                        .available
                        .iter_mut()
                        .filter(|c| {
                            self.max_concurrency == 0
                                || c.lease.running.load(Relaxed) < self.max_concurrency
                        })
                        .collect();
                    fastrand::choice(eligible)
                };
                let lease = if let Some(c) = existing {
                    if let Some(left) = &mut c.uses {
                        *left -= 1;
                    }
                    c.lease.clone()
                } else {
                    let uses = sample(self.limits.c_max_reuse_times).checked_sub(1);
                    let requests = sample(self.limits.h_max_request_times);
                    let lifetime = sample(self.limits.h_max_reusable_secs);
                    let lease = Arc::new(Lease {
                        sockets: Sockets::default(),
                        requests: AtomicUsize::new(if requests == 0 {
                            usize::MAX
                        } else {
                            requests
                        }),
                        expires: (lifetime > 0)
                            .then(|| Instant::now() + Duration::from_secs(lifetime as u64)),
                        running: AtomicUsize::new(0),
                    });
                    lane.available.push(Entry {
                        lease: lease.clone(),
                        uses,
                    });
                    lease
                };
                if !media {
                    *pinned = Some(Running::new(lease.clone()));
                }
                lease
            }
        };
        lease.requests.fetch_sub(1, Relaxed);
        lane.active.fetch_add(work, Relaxed);
        RequestLease {
            lease: Running::new(lease),
            lane: lane.active.clone(),
            cost: lane.cost.clone(),
            work,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed(n: i32) -> Option<RangeConfig> {
        Some(RangeConfig { from: n, to: n })
    }

    #[tokio::test(start_paused = true)]
    async fn rotation_counts_session_and_request_lifetimes() {
        let config = Pool::parse(Some(XmuxConfig {
            max_connections: fixed(1),
            c_max_reuse_times: fixed(2),
            h_max_request_times: fixed(3),
            h_max_reusable_secs: fixed(10),
            ..Default::default()
        }))
        .unwrap();
        let mut manager = config.manager(false);
        let first = Mutex::default();
        let second = Mutex::default();
        let third = Mutex::default();
        let a = manager.acquire(&first, false, 1);
        let b = manager.acquire(&second, false, 1);
        assert!(Arc::ptr_eq(&a.lease.0, &b.lease.0));
        assert_eq!(a.lease.0.running.load(Relaxed), 4);
        let c = manager.acquire(&third, false, 1);
        assert!(!Arc::ptr_eq(&a.lease.0, &c.lease.0));
        let last = manager.acquire(&first, false, 1);
        assert!(Arc::ptr_eq(&a.lease.0, &last.lease.0));
        let rotated = manager.acquire(&first, false, 1);
        assert!(!Arc::ptr_eq(&a.lease.0, &rotated.lease.0));
        let old = Arc::downgrade(&a.lease.0);
        drop((a, b, last, second));
        assert!(old.upgrade().is_none());
        tokio::time::advance(Duration::from_secs(11)).await;
        let fresh = manager.acquire(&third, false, 1);
        assert!(!Arc::ptr_eq(&c.lease.0, &fresh.lease.0));
    }

    #[test]
    fn concurrency_and_media_account_for_inflight_bodies() {
        let config = Pool::parse(Some(XmuxConfig {
            max_concurrency: fixed(2),
            ..Default::default()
        }))
        .unwrap();
        let mut pinned_manager = config.manager(false);
        let session = Mutex::default();
        let other = Mutex::default();
        let request = pinned_manager.acquire(&session, false, 1);
        let separate = pinned_manager.acquire(&other, false, 1);
        assert!(!Arc::ptr_eq(&request.lease.0, &separate.lease.0));
        let mut media = config.manager(true);
        let requests: Vec<_> = (0..5).map(|_| media.acquire(&session, true, 10)).collect();
        assert!(Arc::ptr_eq(&requests[0].lane, &requests[4].lane));
        assert_eq!(requests[0].lane.load(Relaxed), 20);
        assert_eq!(requests[1].lane.load(Relaxed), 10);
        drop(requests);
        assert!(
            media
                .lanes
                .iter()
                .all(|lane| lane.active.load(Relaxed) == 0)
        );
    }
}
