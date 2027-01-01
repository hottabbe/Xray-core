use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::stream;
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    time::{Instant, timeout_at},
};
use tokio_stream::Stream;
use tokio_util::sync::CancellationToken;
use tonic::Status;

use crate::{ApiResult, routing::RoutingContext};

/// Settings for an explicitly supplied routing statistics channel. The
/// production RoutingService has no channel.
#[derive(Clone, Copy, Debug, Default)]
pub struct RoutingStatsConfig {
    /// Capacity of the publication queue and of each subscriber's queue.
    /// Zero makes sends wait for a corresponding receive (rendezvous).
    pub buffer_size: u32,
    /// Zero allows any number of subscribers.
    pub subscriber_limit: u32,
    /// Wait asynchronously for space. Otherwise defer delivery without
    /// making the publisher wait. Deferred deliveries can reorder.
    pub blocking: bool,
}

/// An asynchronous counterpart to Go's `app/stats.Channel`. Nonblocking
/// delivery retains up to 256 additional pending sends per active channel
/// (shared by publication and fan-out). Further sends to full queues are
/// dropped until there is capacity; a slow subscriber stays connected.
/// With no subscribers, publications are discarded.
pub struct RoutingStatsChannel {
    config: RoutingStatsConfig,
    active: Mutex<Option<Active>>,
}

const DEFERRED_LIMIT: usize = 256;

struct Active {
    stop: CancellationToken,
    ingress: Queue,
    subscribers: Vec<Queue>,
    deferred: Arc<Semaphore>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct Publication {
    route: Arc<RoutingContext>,
    deadline: Instant,
    accepted: Option<oneshot::Sender<()>>,
}

#[derive(Clone)]
struct Queue {
    sender: mpsc::Sender<Publication>,
    rendezvous: bool,
}

impl Queue {
    fn new(capacity: u32) -> (Self, mpsc::Receiver<Publication>) {
        let length = (capacity as usize).clamp(1, Semaphore::MAX_PERMITS);
        let (sender, receiver) = mpsc::channel(length);
        (
            Self {
                sender,
                rendezvous: capacity == 0,
            },
            receiver,
        )
    }

    async fn deliver(&self, mut publication: Publication, stop: &CancellationToken) {
        let deadline = publication.deadline;
        if deadline <= Instant::now() {
            return;
        }
        let send = async {
            if self.rendezvous {
                let (accepted, received) = oneshot::channel();
                publication.accepted = Some(accepted);
                if self.sender.send(publication).await.is_ok() {
                    let _ = received.await;
                }
            } else {
                let _ = self.sender.send(publication).await;
            }
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => {},
            _ = timeout_at(deadline, send) => {},
        }
    }

    fn defer(&self, publication: Publication, stop: &CancellationToken, deferred: &Arc<Semaphore>) {
        let publication = match self.sender.try_send(publication) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
            Err(mpsc::error::TrySendError::Full(publication)) => publication,
        };
        if let Ok(permit) = deferred.clone().try_acquire_owned() {
            let queue = self.clone();
            let stop = stop.clone();
            tokio::spawn(async move {
                let _permit = permit;
                queue.deliver(publication, &stop).await;
            });
        }
    }
}

async fn receive(
    receiver: &mut mpsc::Receiver<Publication>,
    rendezvous: bool,
) -> Option<Publication> {
    while let Some(mut item) = receiver.recv().await {
        if rendezvous && item.deadline <= Instant::now() {
            continue;
        }
        if let Some(accepted) = item.accepted.take()
            && accepted.send(()).is_err()
        {
            // A timed-out rendezvous is never forwarded.
            continue;
        }
        return Some(item);
    }
    None
}

struct Subscription {
    channel: Arc<RoutingStatsChannel>,
    queue: Queue,
    receiver: mpsc::Receiver<Publication>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut active = self
            .channel
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(state) = active.as_mut() {
            state
                .subscribers
                .retain(|queue| !queue.sender.same_channel(&self.queue.sender));
            if state.subscribers.is_empty() {
                *active = None;
            }
        }
    }
}

impl RoutingStatsChannel {
    pub fn new(config: RoutingStatsConfig) -> Self {
        Self {
            config,
            active: Mutex::default(),
        }
    }

    pub fn subscriber_count(&self) -> usize {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(0, |state| state.subscribers.len())
    }

    pub(crate) fn subscribe(
        self: &Arc<Self>,
    ) -> ApiResult<impl Stream<Item = RoutingContext> + use<>> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let state = active.get_or_insert_with(|| {
            let (ingress, input) = Queue::new(self.config.buffer_size);
            let stop = CancellationToken::new();
            let deferred = Arc::new(Semaphore::new(DEFERRED_LIMIT));
            tokio::spawn(Self::fan_out(
                Arc::downgrade(self),
                input,
                stop.clone(),
                deferred.clone(),
                self.config.blocking,
                ingress.rendezvous,
            ));
            Active {
                stop,
                ingress,
                subscribers: Vec::new(),
                deferred,
            }
        });
        let limit = self.config.subscriber_limit as usize;
        if limit != 0 && state.subscribers.len() >= limit {
            return Err(Status::unknown(
                "app/stats: Number of subscribers has reached limit",
            ));
        }
        let (queue, receiver) = Queue::new(self.config.buffer_size);
        state.subscribers.push(queue.clone());
        let subscription = Subscription {
            channel: self.clone(),
            queue,
            receiver,
        };
        Ok(stream::unfold(subscription, |mut sub| async {
            let publication = receive(&mut sub.receiver, sub.queue.rendezvous).await?;
            Some((Arc::unwrap_or_clone(publication.route), sub))
        }))
    }

    async fn fan_out(
        channel: std::sync::Weak<Self>,
        mut input: mpsc::Receiver<Publication>,
        stop: CancellationToken,
        deferred: Arc<Semaphore>,
        blocking: bool,
        rendezvous: bool,
    ) {
        loop {
            let publication = tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                item = receive(&mut input, rendezvous) => match item {
                    Some(item) => item,
                    None => return,
                },
            };
            let Some(channel) = channel.upgrade() else {
                return;
            };
            let subscribers = {
                let active = channel.active.lock().unwrap_or_else(|e| e.into_inner());
                if stop.is_cancelled() {
                    return;
                }
                active.as_ref().map(|state| state.subscribers.clone())
            };
            for queue in subscribers.into_iter().flatten() {
                let item = Publication {
                    route: publication.route.clone(),
                    deadline: publication.deadline,
                    accepted: None,
                };
                if blocking {
                    queue.deliver(item, &stop).await;
                } else {
                    queue.defer(item, &stop, &deferred);
                }
            }
        }
    }

    /// Publish an event with an overall delivery budget. This waits for the
    /// ingress queue only in blocking mode.
    pub async fn publish(&self, route: RoutingContext, budget: Duration) {
        let Some((ingress, stop, deferred)) = self
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|state| {
                (
                    state.ingress.clone(),
                    state.stop.clone(),
                    state.deferred.clone(),
                )
            })
        else {
            return;
        };
        let item = Publication {
            route: Arc::new(route),
            deadline: Instant::now() + budget.min(Duration::from_nanos(i64::MAX as u64)),
            accepted: None,
        };
        if self.config.blocking {
            ingress.deliver(item, &stop).await;
        } else {
            ingress.defer(item, &stop, &deferred);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::{StreamExt, poll};
    use tokio::time::{advance, sleep};

    use super::*;

    fn route(tag: &str) -> RoutingContext {
        RoutingContext {
            outbound_tag: tag.into(),
            ..Default::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn blocking_rendezvous_waits_for_receivers_and_respects_the_deadline() {
        let channel = Arc::new(RoutingStatsChannel::new(RoutingStatsConfig {
            blocking: true,
            ..Default::default()
        }));
        let mut first = Box::pin(channel.subscribe().unwrap());
        let mut second = Box::pin(channel.subscribe().unwrap());
        let budget = Duration::from_secs(30);
        // The first publish returns when the distributor accepts it, even
        // though it still needs to rendezvous with both subscribers.
        channel.publish(route("one"), budget).await;
        let mut pending = Box::pin(channel.publish(route("two"), budget));
        assert!(poll!(&mut pending).is_pending());
        assert_eq!(first.next().await, Some(route("one")));
        assert!(poll!(&mut pending).is_pending());
        assert_eq!(second.next().await, Some(route("one")));
        pending.await;

        let short = Duration::from_secs(1);
        let mut expires = Box::pin(channel.publish(route("expired"), short));
        assert!(poll!(&mut expires).is_pending());
        advance(short).await;
        expires.await;
        // Dropping a subscription frees blocked fan-out without waiting for
        // the publication timeout and releases the subscription slot.
        drop(first);
        assert_eq!(second.next().await, Some(route("two")));
        assert!(poll!(second.next()).is_pending());
        drop(second);
        assert_eq!(channel.subscriber_count(), 0);
        let mut reopened = Box::pin(channel.subscribe().unwrap());
        channel.publish(route("new generation"), budget).await;
        assert_eq!(reopened.next().await, Some(route("new generation")));
    }

    #[tokio::test(start_paused = true)]
    async fn nonblocking_rendezvous_defers_delivery_without_lag_errors() {
        let channel = Arc::new(RoutingStatsChannel::new(RoutingStatsConfig::default()));
        let mut subscriber = Box::pin(channel.subscribe().unwrap());
        let budget = Duration::from_secs(1);
        channel.publish(route("one"), budget).await;
        channel.publish(route("two"), budget).await;
        let mut tags = vec![
            subscriber.next().await.unwrap().outbound_tag,
            subscriber.next().await.unwrap().outbound_tag,
        ];
        tags.sort();
        assert_eq!(tags, ["one", "two"]);

        channel.publish(route("expired"), budget).await;
        sleep(budget + Duration::from_millis(1)).await;
        assert!(poll!(subscriber.next()).is_pending());
        channel.publish(route("still subscribed"), budget).await;
        assert_eq!(subscriber.next().await, Some(route("still subscribed")));
    }

    #[tokio::test(start_paused = true)]
    async fn blocking_queues_use_the_configured_buffer_at_both_stages() {
        let channel = Arc::new(RoutingStatsChannel::new(RoutingStatsConfig {
            buffer_size: 1,
            blocking: true,
            ..Default::default()
        }));
        let mut subscriber = Box::pin(channel.subscribe().unwrap());
        let budget = Duration::from_secs(30);
        for tag in ["buffered at subscriber", "in flight", "buffered at ingress"] {
            channel.publish(route(tag), budget).await;
        }
        let mut last = Box::pin(channel.publish(route("waiting for ingress"), budget));
        assert!(poll!(&mut last).is_pending());
        assert_eq!(
            subscriber.next().await,
            Some(route("buffered at subscriber"))
        );
        last.await;
        for tag in ["in flight", "buffered at ingress", "waiting for ingress"] {
            assert_eq!(subscriber.next().await, Some(route(tag)));
        }
    }
}
