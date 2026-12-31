//! XMUX tunnel pool for MASQUE outbounds, matching Go `splithttp.XmuxManager`
//! as used by `proxy/masque.Client`.
//!
//! Go's MASQUE client keeps one `XmuxManager` per outbound. Each entry is one
//! CONNECT-IP tunnel with a userspace stack: `maxConnections` caps how many
//! tunnels are kept, `maxConcurrency` limits in-flight flows per tunnel and
//! opens another tunnel when all existing ones are busy, `cMaxReuseTimes`
//! rotates a tunnel after a bounded number of selections, and
//! `hMaxReusableSecs` expires a tunnel at a sampled age. `hKeepAlivePeriod` is
//! applied by the transport (`masque/config.rs`). Like Go, `hMaxRequestTimes`
//! is sampled and stored for the shared XMUX manager contract, but the MASQUE
//! client never decrements `LeftRequests` (XHTTP does, MASQUE does not), so it
//! does not rotate CONNECT-IP tunnels by itself.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::task::JoinHandle;
use xrustcore_proto::xray::transport::internet::splithttp::{RangeConfig, XmuxConfig};

use super::MasqueClientTunnel;

/// A tunnel handle usable by [`XmuxPool`]. The pool only asks whether the
/// tunnel is still alive and how to close it; protocol-specific dialing stays
/// with the caller.
pub trait XmuxTunnel: Send + Sync + 'static {
    fn is_alive(&self) -> bool;
    fn close_boxed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

impl XmuxTunnel for MasqueClientTunnel {
    fn is_alive(&self) -> bool {
        MasqueClientTunnel::is_alive(self)
    }

    fn close_boxed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(self.close())
    }
}

/// Result of an XMUX selection. `Create` means the caller must establish a
/// new tunnel and pass it to [`XmuxPool::insert`].
pub enum XmuxSelection<T: XmuxTunnel> {
    Lease(XmuxLease<T>),
    Create,
    Empty,
    Closed,
}

struct Slot<T: XmuxTunnel> {
    tunnel: Arc<T>,
    running: AtomicUsize,
    evicted: AtomicBool,
    closing: AtomicBool,
}

type CloseTasks = Arc<Mutex<Vec<JoinHandle<()>>>>;

fn close_tasks() -> CloseTasks {
    Arc::new(Mutex::new(Vec::new()))
}

fn schedule_close<T: XmuxTunnel>(slot: &Arc<Slot<T>>, tasks: &CloseTasks) {
    let mut tasks = tasks.lock().unwrap_or_else(|poison| poison.into_inner());
    if slot.closing.swap(true, Ordering::AcqRel) {
        return;
    }
    let tunnel = slot.tunnel.clone();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        slot.closing.store(false, Ordering::Release);
        return;
    };
    let task = handle.spawn(async move {
        tunnel.close_boxed().await;
    });
    tasks.push(task);
}

fn prune_finished(tasks: &CloseTasks) {
    let mut tasks = tasks.lock().unwrap_or_else(|poison| poison.into_inner());
    tasks.retain(|task| !task.is_finished());
}

/// One running flow holding its tunnel in the pool. Dropping the lease
/// decrements the tunnel's running count and closes an evicted idle tunnel,
/// matching Go's `AddRunning`/`DoneRunning`/`maybeClose`.
pub struct XmuxLease<T: XmuxTunnel> {
    slot: Arc<Slot<T>>,
    close_tasks: CloseTasks,
}

impl<T: XmuxTunnel> XmuxLease<T> {
    pub fn tunnel(&self) -> Arc<T> {
        self.slot.tunnel.clone()
    }
}

impl<T: XmuxTunnel> Drop for XmuxLease<T> {
    fn drop(&mut self) {
        let previous = self.slot.running.fetch_sub(1, Ordering::AcqRel);
        if previous <= 1
            && self.slot.running.load(Ordering::Acquire) == 0
            && self.slot.evicted.load(Ordering::Acquire)
        {
            schedule_close(&self.slot, &self.close_tasks);
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Range {
    from: i32,
    to: i32,
}

impl Range {
    fn from_proto(range: Option<RangeConfig>) -> Self {
        let range = range.unwrap_or_default();
        if range.from > range.to {
            Self {
                from: range.to,
                to: range.from,
            }
        } else {
            Self {
                from: range.from,
                to: range.to,
            }
        }
    }

    /// Go `crypto.RandBetween`: swap inverted bounds, and sample `[from, to)`.
    fn sample(self) -> i32 {
        let width = i64::from(self.to) - i64::from(self.from);
        if width <= 1 {
            self.from
        } else {
            self.from + fastrand::i64(0..width) as i32
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Limits {
    c_max_reuse_times: Range,
    h_max_request_times: Range,
    h_max_reusable_secs: Range,
}

struct Entry<T: XmuxTunnel> {
    slot: Arc<Slot<T>>,
    left_usage: i32,
    left_requests: i32,
    unusable_at: Option<Instant>,
}

struct Inner<T: XmuxTunnel> {
    entries: Vec<Entry<T>>,
    slots: Vec<Weak<Slot<T>>>,
    closed: bool,
    max_connections: i32,
    max_concurrency: i32,
    limits: Limits,
}

/// Tunnel pool with Go MASQUE XMUX semantics.
pub struct XmuxPool<T: XmuxTunnel> {
    inner: Mutex<Inner<T>>,
    close_tasks: CloseTasks,
}

impl<T: XmuxTunnel> Default for XmuxPool<T> {
    fn default() -> Self {
        Self::new(None)
    }
}

impl<T: XmuxTunnel> XmuxPool<T> {
    pub fn new(xmux: Option<&XmuxConfig>) -> Self {
        let xmux = xmux.cloned().unwrap_or_default();
        let max_connections_range = Range::from_proto(xmux.max_connections);
        let max_concurrency_range = Range::from_proto(xmux.max_concurrency);
        Self {
            inner: Mutex::new(Inner {
                entries: Vec::new(),
                slots: Vec::new(),
                closed: false,
                // Go samples both manager limits once in NewXmuxManager.
                max_connections: max_connections_range.sample(),
                max_concurrency: max_concurrency_range.sample(),
                limits: Limits {
                    c_max_reuse_times: Range::from_proto(xmux.c_max_reuse_times),
                    h_max_request_times: Range::from_proto(xmux.h_max_request_times),
                    h_max_reusable_secs: Range::from_proto(xmux.h_max_reusable_secs),
                },
            }),
            close_tasks: close_tasks(),
        }
    }

    fn prune(&self, inner: &mut Inner<T>, now: Instant) {
        let mut index = 0;
        while index < inner.entries.len() {
            let entry = &inner.entries[index];
            let expired = entry
                .unusable_at
                .is_some_and(|unusable_at| now > unusable_at);
            if !entry.slot.tunnel.is_alive()
                || entry.left_usage == 0
                || entry.left_requests <= 0
                || expired
            {
                let entry = inner.entries.remove(index);
                entry.slot.evicted.store(true, Ordering::Release);
                if entry.slot.running.load(Ordering::Acquire) == 0 {
                    schedule_close(&entry.slot, &self.close_tasks);
                }
            } else {
                index += 1;
            }
        }
        inner.slots.retain(|slot| slot.strong_count() > 0);
        prune_finished(&self.close_tasks);
    }

    fn select_locked(&self, inner: &mut Inner<T>, create: bool, now: Instant) -> XmuxSelection<T> {
        if inner.closed {
            return XmuxSelection::Closed;
        }
        self.prune(inner, now);
        if inner.entries.is_empty() {
            return if create {
                XmuxSelection::Create
            } else {
                XmuxSelection::Empty
            };
        }
        if create
            && inner.max_connections > 0
            && inner.entries.len() < inner.max_connections as usize
        {
            return XmuxSelection::Create;
        }
        let candidates: Vec<usize> = inner
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                inner.max_concurrency <= 0
                    || entry.slot.running.load(Ordering::Acquire) < inner.max_concurrency as usize
            })
            .map(|(index, _)| index)
            .collect();
        if candidates.is_empty() {
            return if create {
                XmuxSelection::Create
            } else {
                XmuxSelection::Empty
            };
        }
        let selected = candidates[fastrand::usize(..candidates.len())];
        let entry = &mut inner.entries[selected];
        if entry.left_usage > 0 {
            entry.left_usage -= 1;
        }
        entry.slot.running.fetch_add(1, Ordering::AcqRel);
        XmuxSelection::Lease(XmuxLease {
            slot: entry.slot.clone(),
            close_tasks: self.close_tasks.clone(),
        })
    }

    /// Go `XmuxManager.GetExistingXmuxClient`: prune and pick an eligible
    /// tunnel without creating one.
    pub fn select_existing(&self) -> XmuxSelection<T> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let now = Instant::now();
        self.select_locked(&mut inner, false, now)
    }

    /// Go `XmuxManager.GetXmuxClient`: prune, return/select an eligible
    /// tunnel, or request creation when allowed by the sampled limits.
    pub fn select_new_or_existing(&self) -> XmuxSelection<T> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let now = Instant::now();
        self.select_locked(&mut inner, true, now)
    }

    /// Add a freshly established tunnel. The returned lease holds the initial
    /// `Running` count for the flow that caused its creation. Returns `None`
    /// when the pool was closed concurrently; the caller must then close the
    /// tunnel.
    pub fn insert(&self, tunnel: Arc<T>) -> Option<XmuxLease<T>> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if inner.closed {
            return None;
        }
        let now = Instant::now();
        let reuse = inner.limits.c_max_reuse_times.sample();
        let left_usage = if reuse > 0 { reuse - 1 } else { -1 };
        let requests = inner.limits.h_max_request_times.sample();
        let left_requests = if requests > 0 { requests } else { i32::MAX };
        let seconds = inner.limits.h_max_reusable_secs.sample();
        let unusable_at = if seconds > 0 {
            now.checked_add(Duration::from_secs(seconds as u64))
        } else {
            None
        };
        let slot = Arc::new(Slot {
            tunnel,
            running: AtomicUsize::new(1),
            evicted: AtomicBool::new(false),
            closing: AtomicBool::new(false),
        });
        inner.slots.push(Arc::downgrade(&slot));
        inner.entries.push(Entry {
            slot: slot.clone(),
            left_usage,
            left_requests,
            unusable_at,
        });
        Some(XmuxLease {
            slot,
            close_tasks: self.close_tasks.clone(),
        })
    }

    /// Number of currently reusable/active pool entries (test/observability).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Go `Client.Close`: stop producing tunnels and close every tunnel,
    /// including ones with running flows, then wait for close tasks.
    pub async fn close_all(&self) {
        let slots = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            inner.closed = true;
            // Upgrade before dropping entries: idle slots are owned only by
            // their entry until this method closes them.
            let slots: Vec<Arc<Slot<T>>> = inner
                .slots
                .drain(..)
                .filter_map(|slot| slot.upgrade())
                .collect();
            inner.entries.clear();
            slots
        };
        for slot in &slots {
            slot.evicted.store(true, Ordering::Release);
            schedule_close(slot, &self.close_tasks);
        }
        let tasks = {
            let mut tasks = self
                .close_tasks
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            std::mem::take(&mut *tasks)
        };
        for task in tasks {
            let _ = task.await;
        }
    }
}

/// Concrete pool used by the runtime MASQUE outbound.
pub type MasqueXmuxPool = XmuxPool<MasqueClientTunnel>;

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[derive(Default)]
    struct FakeTunnel {
        alive: AtomicBool,
        closes: AtomicUsize,
    }

    impl FakeTunnel {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                alive: AtomicBool::new(true),
                closes: AtomicUsize::new(0),
            })
        }
    }

    impl XmuxTunnel for FakeTunnel {
        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::Acquire)
        }

        fn close_boxed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.alive.store(false, Ordering::Release);
            self.closes.fetch_add(1, Ordering::AcqRel);
            Box::pin(std::future::ready(()))
        }
    }

    fn range(from: i32, to: i32) -> Option<RangeConfig> {
        Some(RangeConfig { from, to })
    }

    fn config(
        max_connections: i32,
        max_concurrency: i32,
        c_max_reuse_times: i32,
        h_max_reusable_secs: i32,
    ) -> XmuxConfig {
        XmuxConfig {
            max_connections: range(max_connections, max_connections),
            max_concurrency: range(max_concurrency, max_concurrency),
            c_max_reuse_times: range(c_max_reuse_times, c_max_reuse_times),
            h_max_request_times: range(0, 0),
            h_max_reusable_secs: range(h_max_reusable_secs, h_max_reusable_secs),
            h_keep_alive_period: 0,
        }
    }

    async fn settle() {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn max_connections_caps_pool_and_reuses_tunnels() {
        let pool: XmuxPool<FakeTunnel> = XmuxPool::new(Some(&config(2, 0, 0, 0)));
        let mut leases = Vec::new();
        let mut created = Vec::new();
        for _ in 0..8 {
            match pool.select_new_or_existing() {
                XmuxSelection::Create => {
                    let tunnel = FakeTunnel::new();
                    created.push(tunnel.clone());
                    leases.push(pool.insert(tunnel).unwrap());
                }
                XmuxSelection::Lease(lease) => leases.push(lease),
                XmuxSelection::Empty | XmuxSelection::Closed => panic!("unexpected selection"),
            }
        }
        assert_eq!(created.len(), 2);
        assert_eq!(pool.len(), 2);
        for lease in &leases {
            assert!(
                created
                    .iter()
                    .any(|tunnel| Arc::ptr_eq(tunnel, &lease.tunnel())),
                "lease used an unknown tunnel"
            );
        }
        drop(leases);
        // Existing selection never creates; all reuse the same two tunnels.
        for _ in 0..8 {
            assert!(matches!(pool.select_existing(), XmuxSelection::Lease(_)));
        }
        assert_eq!(created.len(), 2);
        pool.close_all().await;
        assert_eq!(pool.len(), 0);
        assert!(matches!(pool.select_existing(), XmuxSelection::Closed));
        assert!(matches!(
            pool.select_new_or_existing(),
            XmuxSelection::Closed
        ));
        assert_eq!(created[0].closes.load(Ordering::Acquire), 1);
        assert_eq!(created[1].closes.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn max_concurrency_opens_extra_tunnels_when_saturated() {
        let pool: XmuxPool<FakeTunnel> = XmuxPool::new(Some(&config(0, 2, 0, 0)));
        let mut leases = Vec::new();
        let mut created = Vec::new();
        for _ in 0..5 {
            match pool.select_new_or_existing() {
                XmuxSelection::Create => {
                    let tunnel = FakeTunnel::new();
                    created.push(tunnel.clone());
                    leases.push(pool.insert(tunnel).unwrap());
                }
                XmuxSelection::Lease(lease) => leases.push(lease),
                XmuxSelection::Empty | XmuxSelection::Closed => panic!("unexpected selection"),
            }
        }
        // 1st -> create (1 running); 2nd -> existing (2 running); 3rd -> create;
        // 4th -> existing on second tunnel (2 running); 5th -> create.
        assert_eq!(created.len(), 3);
        assert_eq!(pool.len(), 3);
        drop(leases);
        // With free capacity all existing tunnels are eligible; no new one.
        match pool.select_new_or_existing() {
            XmuxSelection::Lease(lease) => {
                assert!(
                    created
                        .iter()
                        .any(|tunnel| Arc::ptr_eq(tunnel, &lease.tunnel()))
                );
            }
            _ => panic!("expected existing lease"),
        }
        assert_eq!(created.len(), 3);
        pool.close_all().await;
    }

    #[tokio::test]
    async fn reuse_times_rotate_and_close_old_tunnels() {
        let pool: XmuxPool<FakeTunnel> = XmuxPool::new(Some(&config(0, 0, 2, 0)));
        let first = FakeTunnel::new();
        let lease = pool.insert(first.clone()).unwrap();
        drop(lease);
        // First reuse uses the second allowed selection (leftUsage 1 -> 0).
        let lease = match pool.select_new_or_existing() {
            XmuxSelection::Lease(lease) => lease,
            _ => panic!("expected reuse"),
        };
        assert!(Arc::ptr_eq(&first, &lease.tunnel()));
        drop(lease);
        // Next call prunes the exhausted tunnel and requests a replacement.
        assert!(matches!(
            pool.select_new_or_existing(),
            XmuxSelection::Create
        ));
        settle().await;
        assert_eq!(first.closes.load(Ordering::Acquire), 1);
        assert_eq!(pool.len(), 0);
        let second = FakeTunnel::new();
        let lease = pool.insert(second.clone()).unwrap();
        drop(lease);
        assert_eq!(second.closes.load(Ordering::Acquire), 0);
        pool.close_all().await;
        assert_eq!(second.closes.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn reuse_once_creates_new_tunnel_per_flow() {
        let pool: XmuxPool<FakeTunnel> = XmuxPool::new(Some(&config(0, 0, 1, 0)));
        let first = FakeTunnel::new();
        drop(pool.insert(first.clone()).unwrap());
        assert!(matches!(
            pool.select_new_or_existing(),
            XmuxSelection::Create
        ));
        assert!(matches!(pool.select_existing(), XmuxSelection::Empty));
        settle().await;
        assert_eq!(first.closes.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn reusable_seconds_rotate_expired_tunnels() {
        let pool: XmuxPool<FakeTunnel> = XmuxPool::new(Some(&config(0, 0, 0, 1)));
        let first = FakeTunnel::new();
        drop(pool.insert(first.clone()).unwrap());
        assert!(matches!(
            pool.select_new_or_existing(),
            XmuxSelection::Lease(_)
        ));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(matches!(
            pool.select_new_or_existing(),
            XmuxSelection::Create
        ));
        settle().await;
        assert_eq!(first.closes.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn request_times_are_stored_but_do_not_rotate_masque_tunnels() {
        // Go MASQUE never decrements XmuxClient.LeftRequests; the shared
        // manager field exists but only XHTTP consumes it per request.
        let mut cfg = config(0, 0, 0, 0);
        cfg.h_max_request_times = range(1, 1);
        let pool: XmuxPool<FakeTunnel> = XmuxPool::new(Some(&cfg));
        let first = FakeTunnel::new();
        drop(pool.insert(first.clone()).unwrap());
        for _ in 0..8 {
            match pool.select_new_or_existing() {
                XmuxSelection::Lease(lease) => {
                    assert!(Arc::ptr_eq(&first, &lease.tunnel()));
                }
                _ => panic!("tunnel should stay reusable"),
            }
        }
        assert_eq!(pool.len(), 1);
        pool.close_all().await;
    }

    #[tokio::test]
    async fn eviction_waits_for_running_flow_and_dead_tunnels_are_pruned() {
        let pool: XmuxPool<FakeTunnel> = XmuxPool::new(Some(&config(0, 0, 1, 0)));
        let first = FakeTunnel::new();
        let lease = pool.insert(first.clone()).unwrap();
        // New tunnel has leftUsage == 0 and will be evicted on next selection
        // while the first flow is still running.
        assert!(matches!(
            pool.select_new_or_existing(),
            XmuxSelection::Create
        ));
        assert_eq!(first.closes.load(Ordering::Acquire), 0);
        drop(lease);
        settle().await;
        assert_eq!(first.closes.load(Ordering::Acquire), 1);

        // Dead tunnel is pruned immediately if idle, or after its lease ends.
        let second = FakeTunnel::new();
        let lease = pool.insert(second.clone()).unwrap();
        second.alive.store(false, Ordering::Release);
        assert!(matches!(
            pool.select_new_or_existing(),
            XmuxSelection::Create
        ));
        assert_eq!(second.closes.load(Ordering::Acquire), 0);
        drop(lease);
        settle().await;
        assert_eq!(second.closes.load(Ordering::Acquire), 1);
        pool.close_all().await;
    }

    #[tokio::test]
    async fn default_and_empty_xmux_keep_one_tunnel_reusable() {
        let pool: XmuxPool<FakeTunnel> = XmuxPool::new(None);
        let first = FakeTunnel::new();
        drop(pool.insert(first.clone()).unwrap());
        for _ in 0..16 {
            match pool.select_new_or_existing() {
                XmuxSelection::Lease(lease) => {
                    assert!(Arc::ptr_eq(&first, &lease.tunnel()));
                }
                XmuxSelection::Create => panic!("no connection limit configured"),
                _ => panic!("unexpected selection"),
            }
        }
        pool.close_all().await;
        assert_eq!(first.closes.load(Ordering::Acquire), 1);
    }
}
