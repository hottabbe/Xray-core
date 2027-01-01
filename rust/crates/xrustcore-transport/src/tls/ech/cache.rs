use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use prost::Message as _;
use tokio::{sync::OwnedMutexGuard, time::Instant};
use xrustcore_proto::xray::transport::internet::SocketConfig;
use xrustcore_session::CancellationToken;

use crate::TransportError;

const STALE_WINDOW: Duration = Duration::from_secs(4 * 60 * 60);
type Config = Arc<[u8]>;
type Lookup = Pin<Box<dyn Future<Output = Result<(Vec<u8>, Duration), TransportError>> + Send>>;

#[derive(Default)]
pub(in crate::tls) struct Cache {
    entries: Mutex<HashMap<Key, Arc<Entry>>>,
}

#[derive(PartialEq, Eq, Hash)]
struct Key {
    server: String,
    domain: String,
    sockopt: Option<Vec<u8>>,
}

impl Cache {
    pub(super) fn entry(
        &self,
        server: &str,
        domain: &str,
        sockopt: Option<&SocketConfig>,
    ) -> Arc<Entry> {
        static DEFAULT_SOCKOPT: OnceLock<Cache> = OnceLock::new();
        // Go keys by the socket config pointer, with nil shared globally.
        // Rust decodes protobuf settings on demand, so a present sockopt
        // instead belongs to the owning TLS profile and its encoded settings.
        let cache = if sockopt.is_none() {
            DEFAULT_SOCKOPT.get_or_init(Self::default)
        } else {
            self
        };
        cache
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(Key {
                server: server.to_owned(),
                domain: domain.to_owned(),
                sockopt: sockopt.map(SocketConfig::encode_to_vec),
            })
            .or_default()
            .clone()
    }
}

#[derive(Default)]
pub(super) struct Entry {
    record: Mutex<Option<Record>>,
    update: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Clone)]
struct Record {
    bytes: Config,
    expires: Instant,
}

impl Entry {
    fn record(&self) -> Option<Record> {
        self.record
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) async fn query(
        self: Arc<Self>,
        cancel: &CancellationToken,
        lookup: impl FnOnce() -> Lookup + Send + 'static,
    ) -> Result<Config, TransportError> {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        if let Some(record) = self.record() {
            let now = Instant::now();
            if record.expires > now {
                return Ok(record.bytes);
            }
            if now - record.expires <= STALE_WINDOW {
                if let Ok(guard) = self.update.clone().try_lock_owned() {
                    tokio::spawn(async move {
                        let _ = self.refresh(guard, lookup).await;
                    });
                }
                return Ok(record.bytes);
            }
        }
        let guard = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(TransportError::Cancelled),
            guard = self.update.clone().lock_owned() => guard,
        };
        // Once started, bounded discovery belongs to the cache. Dropping
        // the initiating dial does not abort a refresh or unlock it early.
        let refresh = tokio::spawn(self.refresh(guard, lookup));
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(TransportError::Cancelled),
            result = refresh => result?,
        }
    }

    async fn refresh(
        self: Arc<Self>,
        _guard: OwnedMutexGuard<()>,
        lookup: impl FnOnce() -> Lookup,
    ) -> Result<Config, TransportError> {
        if let Some(record) = self.record()
            && record.expires > Instant::now()
        {
            return Ok(record.bytes);
        }
        // Failures do not replace the record or extend its stale window.
        let (bytes, ttl) = lookup().await?;
        let bytes: Config = bytes.into();
        *self.record.lock().unwrap_or_else(|e| e.into_inner()) = Some(Record {
            bytes: bytes.clone(),
            expires: Instant::now() + ttl,
        });
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        sync::{mpsc, oneshot},
        time::advance,
    };

    type Response = Result<(Vec<u8>, Duration), TransportError>;
    type Mock = mpsc::UnboundedSender<oneshot::Sender<Response>>;
    const TTL: Duration = Duration::from_secs(30);
    const FAILURE: TransportError = TransportError::InvalidConfig("mock ECH lookup failed");

    fn lookup(mock: Mock) -> impl FnOnce() -> Lookup {
        move || {
            Box::pin(async move {
                let (reply, result) = oneshot::channel();
                mock.send(reply).unwrap();
                result.await.unwrap()
            })
        }
    }

    fn query(
        entry: Arc<Entry>,
        cancel: CancellationToken,
        mock: Mock,
    ) -> tokio::task::JoinHandle<Result<Config, TransportError>> {
        tokio::spawn(async move { entry.query(&cancel, lookup(mock)).await })
    }

    #[test]
    fn cache_keys_separate_resolvers_domains_and_present_socket_configs() {
        let a = Cache::default();
        let b = Cache::default();
        let server = "udp://127.0.0.1:53";
        let domain = "example.test";
        let defaults = SocketConfig::default();
        let configured = SocketConfig {
            mark: 42,
            ..Default::default()
        };
        let unset = a.entry(server, domain, None);
        assert!(Arc::ptr_eq(&unset, &b.entry(server, domain, None)));
        assert!(!Arc::ptr_eq(&unset, &a.entry(server, "Example.test", None)));
        assert!(!Arc::ptr_eq(
            &unset,
            &a.entry("udp://127.0.0.1", domain, None)
        ));
        let set = a.entry(server, domain, Some(&defaults));
        assert!(Arc::ptr_eq(
            &set,
            &a.entry(server, domain, Some(&defaults.clone()))
        ));
        assert!(!Arc::ptr_eq(&set, &unset));
        assert!(!Arc::ptr_eq(
            &set,
            &b.entry(server, domain, Some(&defaults))
        ));
        assert!(!Arc::ptr_eq(
            &set,
            &a.entry(server, domain, Some(&configured))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn cold_lookup_survives_cancellation_and_deduplicates_waiters() {
        let entry = Arc::new(Entry::default());
        let cancel = CancellationToken::new();
        let (mock, mut queries) = mpsc::unbounded_channel();
        let first = query(entry.clone(), cancel.clone(), mock.clone());
        let reply = queries.recv().await.unwrap();
        cancel.cancel();
        assert!(matches!(
            first.await.unwrap(),
            Err(TransportError::Cancelled)
        ));

        let second = query(entry.clone(), CancellationToken::new(), mock.clone());
        tokio::task::yield_now().await;
        assert!(!second.is_finished());
        assert!(queries.try_recv().is_err());
        reply.send(Ok((vec![1], TTL))).unwrap();
        let result = second.await.unwrap().unwrap();
        let cached = entry
            .query(&CancellationToken::new(), lookup(mock))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&result, &cached));
        assert!(queries.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_refresh_is_single_flight_and_hard_expiry_waits() {
        let entry = Arc::new(Entry::default());
        let cancel = CancellationToken::new();
        let (mock, mut queries) = mpsc::unbounded_channel();
        let first = query(entry.clone(), cancel.clone(), mock.clone());
        queries
            .recv()
            .await
            .unwrap()
            .send(Ok((vec![1], TTL)))
            .unwrap();
        assert_eq!(&*first.await.unwrap().unwrap(), &[1]);

        advance(TTL).await;
        let stale = entry
            .clone()
            .query(&cancel, lookup(mock.clone()))
            .await
            .unwrap();
        assert_eq!(&*stale, &[1]);
        let refresh = queries.recv().await.unwrap();
        let also_stale = entry
            .clone()
            .query(&cancel, lookup(mock.clone()))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&stale, &also_stale));
        assert!(queries.try_recv().is_err());
        refresh.send(Err(FAILURE)).unwrap();
        drop(entry.update.lock().await);

        advance(STALE_WINDOW).await;
        let boundary = entry
            .clone()
            .query(&cancel, lookup(mock.clone()))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&stale, &boundary));
        let refresh = queries.recv().await.unwrap();

        advance(Duration::from_nanos(1)).await;
        let expired = query(entry.clone(), cancel.clone(), mock.clone());
        tokio::task::yield_now().await;
        assert!(!expired.is_finished());
        refresh.send(Err(FAILURE)).unwrap();
        queries.recv().await.unwrap().send(Err(FAILURE)).unwrap();
        assert!(matches!(
            expired.await.unwrap(),
            Err(TransportError::InvalidConfig(_))
        ));

        let retry = query(entry.clone(), cancel, mock);
        queries
            .recv()
            .await
            .unwrap()
            .send(Ok((vec![2], TTL)))
            .unwrap();
        assert_eq!(&*retry.await.unwrap().unwrap(), &[2]);
    }
}
