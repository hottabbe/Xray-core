use std::time::Duration;

use tokio::time::{advance, timeout};
use xrustcore_session::{
    ActivityTimer, Attributes, CancellationToken, Outbound, PolicySnapshot, SessionCtx, SessionId,
};

#[test]
fn generated_ids_are_nonzero_and_display_in_decimal() {
    let first = SessionId::generate();
    let second = SessionId::generate();
    assert_ne!(first, second);
    assert_ne!(first.get(), 0);
    assert_eq!(first.to_string(), first.get().to_string());
}

#[tokio::test]
async fn context_shares_metadata_and_cancels_descendants() {
    let policy = PolicySnapshot {
        buffer_size: Some(64),
        ..PolicySnapshot::default()
    };
    let session = SessionCtx::new(policy);
    let clone = session.clone();
    assert_eq!(session.id(), clone.id());
    assert_eq!(clone.policy(), &policy);
    session.metadata_mut().outbounds.push(Outbound {
        tag: "direct".into(),
        ..Outbound::default()
    });
    assert_eq!(clone.metadata().outbounds[0].tag, "direct");

    let child = session.child_token();
    let grandchild = child.child_token();
    let sibling = session.child_token();
    child.cancel();
    grandchild.cancelled().await;
    assert!(!sibling.is_cancelled());
    assert!(!clone.is_cancelled());
    clone.close();
    clone.close();
    sibling.cancelled().await;
    session.cancelled().await;
    assert!(session.child_token().is_cancelled());
}

#[tokio::test]
async fn dropping_last_context_cancels_children() {
    let session = SessionCtx::new(PolicySnapshot::default());
    let other = session.clone();
    let token = session.child_token();
    drop(session);
    assert!(!token.is_cancelled());
    drop(other);
    token.cancelled().await;
}

#[test]
fn attributes_are_typed_and_replaceable() {
    let mut attrs = Attributes::default();
    attrs.insert("method", String::from("GET"));
    let copy = attrs.clone();
    assert_eq!(
        attrs.get::<String>("method").map(String::as_str),
        Some("GET")
    );
    assert_eq!(attrs.get::<u32>("method"), None);
    attrs.insert("method", 7u32);
    assert_eq!(attrs.get::<u32>("method"), Some(&7));
    assert!(attrs.remove("method"));
    assert!(!attrs.remove("method"));
    assert!(copy.get::<String>("method").is_some());
}

#[tokio::test(start_paused = true)]
async fn timer_expires_without_activity_and_cancels_session() {
    let session = SessionCtx::new(PolicySnapshot::default());
    let child = session.child_token();
    let mut timer = session.activity_timer();
    let activity = timer.activity();
    assert!(activity.reset(Duration::from_secs(2)));
    assert!(timer.expired().await);
    assert!(timer.expired().await);
    assert!(child.is_cancelled());
    assert!(session.is_cancelled());
    assert!(!activity.touch());
}

#[tokio::test(start_paused = true)]
async fn touch_and_reset_reschedule_an_active_wait() {
    let mut timer = ActivityTimer::new(Duration::from_secs(5));
    let activity = timer.activity();
    let driver = tokio::spawn(async move { timer.expired().await });
    advance(Duration::from_secs(4)).await;
    assert!(activity.touch());
    advance(Duration::from_secs(4)).await;
    assert!(!driver.is_finished());
    assert!(activity.reset(Duration::from_secs(10)));
    advance(Duration::from_secs(9)).await;
    assert!(!driver.is_finished());
    advance(Duration::from_secs(1)).await;
    assert!(driver.await.unwrap());
    assert!(!activity.reset(Duration::from_secs(10)));
}

#[tokio::test(start_paused = true)]
async fn dropping_wait_does_not_change_deadline_but_dropping_timer_cancels() {
    let mut timer = ActivityTimer::new(Duration::from_secs(3));
    let activity = timer.activity();
    assert!(
        timeout(Duration::from_secs(2), timer.expired())
            .await
            .is_err()
    );
    advance(Duration::from_secs(1)).await;
    assert!(!timer.touch());
    assert!(timer.expired().await);

    let timer = ActivityTimer::new(Duration::MAX);
    let activity_unbounded = timer.activity();
    let child = activity_unbounded.child_token();
    assert!(!child.is_cancelled());
    drop(timer);
    activity_unbounded.cancelled().await;
    assert!(child.is_cancelled());
    assert!(!activity_unbounded.touch());
    activity.cancelled().await;
}

#[tokio::test(start_paused = true)]
async fn timer_distinguishes_external_cancellation_from_expiration() {
    let token = CancellationToken::new();
    let mut timer = ActivityTimer::with_token(Duration::MAX, token.clone());
    let (expired, ()) = tokio::join!(timer.expired(), async {
        advance(Duration::from_secs(100)).await;
        token.cancel();
    });
    assert!(!expired);
}
