//! Owned per-session metadata, policy, cancellation and inactivity tracking.

mod timer;

use std::{
    any::Any,
    collections::HashMap,
    fmt,
    num::NonZeroU32,
    sync::{
        Arc, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

pub use timer::{Activity, ActivityTimer};
pub use tokio_util::sync::CancellationToken;
use xrustcore_net::{Address, Destination, Port};

/// A session identifier for correlating events, not an authentication token.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SessionId(NonZeroU32);

impl SessionId {
    /// Rejects zero, which `common/session.NewID` never issues.
    pub fn new(value: u32) -> Option<Self> {
        NonZeroU32::new(value).map(Self)
    }

    /// Generates a process-local nonzero ID. The sequence can wrap after
    /// `u32::MAX` allocations; these IDs are for diagnostics only.
    pub fn generate() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        loop {
            if let Some(id) = Self::new(NEXT.fetch_add(1, Ordering::Relaxed)) {
                return id;
            }
        }
    }

    /// Returns the numeric identifier for diagnostics.
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// TLS context forwarded by a redirecting dokodemo inbound or routed h2c.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mitm {
    /// Original TLS name, independent of routing and address rewrites.
    pub server_name: String,
    /// The inbound connection did not negotiate h2.
    pub http11: bool,
}

/// Metadata about the incoming connection.
#[derive(Clone, Debug, Default)]
pub struct Inbound {
    /// Remote endpoint.
    pub source: Option<Destination>,
    /// Local endpoint.
    pub local: Option<Destination>,
    /// Gateway endpoint, when supplied by the inbound.
    pub gateway: Option<Destination>,
    /// Configured inbound tag.
    pub tag: String,
    /// Inbound proxy name.
    pub name: String,
    /// VLESS routing value, when conveyed by the inbound.
    pub vless_route: Option<Port>,
    /// Forwarded TLS settings for RAW `fromMitm` dials.
    pub mitm: Mitm,
}

/// Metadata about one outbound hop.
#[derive(Clone, Debug, Default)]
pub struct Outbound {
    /// Destination requested by the client.
    pub original_target: Option<Destination>,
    /// Destination selected for dialing.
    pub target: Option<Destination>,
    /// Destination used only for routing decisions.
    pub route_target: Option<Destination>,
    /// Optional local gateway or source bind address.
    pub gateway: Option<Address>,
    /// Configured outbound tag.
    pub tag: String,
    /// Outbound proxy name.
    pub name: String,
}

/// Read-only sniffing settings supplied by the inbound.
#[derive(Clone, Debug, Default)]
pub struct SniffingRequest {
    /// Whether sniffing is enabled.
    pub enabled: bool,
    /// Use connection metadata without inspecting payload bytes.
    pub metadata_only: bool,
    /// Use the sniffed destination for routing only.
    pub route_only: bool,
    /// Protocols whose sniffed destination may override the requested target.
    pub override_destination_for_protocol: Vec<String>,
}

/// Named typed values; copies of the map share the values by reference.
#[derive(Clone, Default)]
pub struct Attributes(HashMap<String, Arc<dyn Any + Send + Sync>>);

impl Attributes {
    /// Inserts or replaces a named value.
    pub fn insert<T: Any + Send + Sync>(&mut self, name: impl Into<String>, value: T) {
        self.0.insert(name.into(), Arc::new(value));
    }

    /// Borrows a value if both its name and type match.
    pub fn get<T: Any>(&self, name: &str) -> Option<&T> {
        self.0.get(name)?.downcast_ref()
    }

    /// Iterates over attributes whose stored value has type `T`.
    pub fn iter<T: Any>(&self) -> impl Iterator<Item = (&str, &T)> {
        self.0
            .iter()
            .filter_map(|(name, value)| Some((name.as_str(), value.downcast_ref()?)))
    }

    /// Removes an attribute and reports whether it existed.
    pub fn remove(&mut self, name: &str) -> bool {
        self.0.remove(name).is_some()
    }
}

impl fmt::Debug for Attributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attributes")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Payload and routing metadata derived during the lifetime of a connection.
#[derive(Clone, Debug, Default)]
pub struct Content {
    /// Protocol reported by the handler.
    pub protocol: String,
    /// Protocol found by sniffing, if any.
    pub sniffed_protocol: Option<String>,
    /// Inbound sniffing configuration.
    pub sniffing_request: SniffingRequest,
    /// Named payload attributes, such as sniffed HTTP headers.
    pub attributes: Attributes,
    /// Skip DNS resolution to avoid recursively resolving a DNS upstream.
    pub skip_dns_resolve: bool,
}

/// Phase-specific connection timeout limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timeouts {
    /// Time allowed for the initial handshake.
    pub handshake: Duration,
    /// Maximum inactivity with both directions open.
    pub connection_idle: Duration,
    /// Maximum inactivity after the downlink closes.
    pub uplink_only: Duration,
    /// Maximum inactivity after the uplink closes.
    pub downlink_only: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(60),
            connection_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
        }
    }
}

/// Session policy copied at session creation and kept constant thereafter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicySnapshot {
    /// Timeout settings for each phase of a connection.
    pub timeouts: Timeouts,
    /// Per-connection buffering budget in bytes; zero means no buffering.
    /// `None` represents an explicitly unlimited policy.
    pub buffer_size: Option<usize>,
}

impl Default for PolicySnapshot {
    fn default() -> Self {
        Self {
            timeouts: Timeouts::default(),
            buffer_size: Some(512 * 1024),
        }
    }
}

/// Mutable metadata owned by a session.
#[derive(Clone, Debug, Default)]
pub struct SessionMetadata {
    /// Incoming connection metadata.
    pub inbound: Option<Inbound>,
    /// Outbound stack in traversal order.
    pub outbounds: Vec<Outbound>,
    /// Payload and sniffing metadata.
    pub content: Content,
}

/// Shared handle to session metadata, policy and the root cancellation token.
/// Dropping the last handle also cancels the session.
#[derive(Clone)]
pub struct SessionCtx(Arc<SessionInner>);

struct SessionInner {
    id: SessionId,
    metadata: RwLock<SessionMetadata>,
    policy: PolicySnapshot,
    token: CancellationToken,
}

impl Drop for SessionInner {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

impl SessionCtx {
    /// Creates a session with default metadata and a new process-local ID.
    pub fn new(policy: PolicySnapshot) -> Self {
        Self::with_metadata(policy, SessionMetadata::default())
    }

    /// Creates a session with supplied metadata and policy.
    pub fn with_metadata(policy: PolicySnapshot, metadata: SessionMetadata) -> Self {
        Self(Arc::new(SessionInner {
            id: SessionId::generate(),
            metadata: RwLock::new(metadata),
            policy,
            token: CancellationToken::new(),
        }))
    }

    /// Returns the ID shared by all handles to this session.
    pub fn id(&self) -> SessionId {
        self.0.id
    }

    /// Returns the session's immutable policy snapshot.
    pub fn policy(&self) -> &PolicySnapshot {
        &self.0.policy
    }

    /// Borrows the metadata for synchronous reads. Release before awaiting.
    pub fn metadata(&self) -> RwLockReadGuard<'_, SessionMetadata> {
        self.0.metadata.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Borrows the metadata for synchronous updates. Release before awaiting.
    pub fn metadata_mut(&self) -> RwLockWriteGuard<'_, SessionMetadata> {
        self.0.metadata.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns a token whose cancellation does not propagate back to the session.
    pub fn child_token(&self) -> CancellationToken {
        self.0.token.child_token()
    }

    /// Cancels the session and all its descendants. Safe to call repeatedly.
    pub fn cancel(&self) {
        self.0.token.cancel();
    }

    /// Closes the session by cancelling its work.
    pub fn close(&self) {
        self.cancel();
    }

    /// Waits until the session is cancelled.
    pub async fn cancelled(&self) {
        self.0.token.cancelled().await;
    }

    /// Whether the session has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.0.token.is_cancelled()
    }

    /// Creates the session's idle timer using the policy snapshot.
    /// Both expiration and dropping this timer cancel the session.
    pub fn activity_timer(&self) -> ActivityTimer {
        ActivityTimer::with_token(self.0.policy.timeouts.connection_idle, self.0.token.clone())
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
