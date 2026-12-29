use std::{future, io};

use tokio::sync::Notify;

use super::*;

type Events = Arc<Mutex<Vec<(&'static str, &'static str)>>>;

struct TestComponent {
    name: &'static str,
    events: Events,
    fail: &'static str,
    wait: &'static str,
    release: Notify,
}

impl TestComponent {
    async fn hook(&self, operation: &'static str) -> ComponentResult {
        self.events.lock().unwrap().push((operation, self.name));
        if self.wait == operation {
            self.release.notified().await;
        }
        if self.fail == operation {
            return Err(io::Error::other("test error").into());
        }
        Ok(())
    }
}

#[async_trait]
impl Component for TestComponent {
    async fn start(&self) -> ComponentResult {
        self.hook("start").await
    }

    async fn shutdown(&self) -> ComponentResult {
        self.hook("shutdown").await
    }

    async fn close(&self) -> ComponentResult {
        self.hook("close").await
    }
}

fn register(
    instance: &Instance,
    events: &Events,
    name: &'static str,
    fail: &'static str,
    wait: &'static str,
) -> Arc<TestComponent> {
    let component = Arc::new(TestComponent {
        name,
        events: events.clone(),
        fail,
        wait,
        release: Notify::new(),
    });
    instance
        .register_component(name, component.clone())
        .unwrap();
    component
}

#[tokio::test]
async fn lifecycle_order_registration_and_terminal_state() {
    let instance = Instance::new();
    let events = Events::default();
    let first = register(&instance, &events, "first", "", "");
    register(&instance, &events, "second", "", "");
    assert!(matches!(
        instance.register_component("first", first.clone()),
        Err(CoreError::DuplicateName(_))
    ));
    assert_eq!(
        instance.components(),
        [Arc::from("first"), Arc::from("second")]
    );
    assert_eq!(instance.state(), InstanceState::New);
    instance.start().await.unwrap();
    assert!(instance.is_running());
    assert!(matches!(
        instance.register_component("late", first),
        Err(CoreError::InvalidState {
            state: InstanceState::Running,
            ..
        })
    ));
    assert!(matches!(
        instance.start().await,
        Err(CoreError::InvalidState {
            state: InstanceState::Running,
            ..
        })
    ));
    assert!(instance.is_running());
    instance.shutdown().await.unwrap();
    instance.close().await.unwrap();
    assert!(!instance.is_running());
    assert!(matches!(
        instance.start().await,
        Err(CoreError::InvalidState {
            state: InstanceState::Stopped,
            ..
        })
    ));
    assert_eq!(
        *events.lock().unwrap(),
        [
            ("start", "first"),
            ("start", "second"),
            ("shutdown", "second"),
            ("close", "second"),
            ("shutdown", "first"),
            ("close", "first"),
        ]
    );
}

#[tokio::test]
async fn rolls_back_only_successful_starts_and_preserves_teardown_errors() {
    let instance = Instance::new();
    let child = instance.child_token();
    let events = Events::default();
    register(&instance, &events, "first", "", "");
    register(&instance, &events, "second", "close", "");
    register(&instance, &events, "fails", "start", "");
    register(&instance, &events, "unreached", "", "");
    let Err(CoreError::Start { source, rollback }) = instance.start().await else {
        panic!("expected startup error");
    };
    assert_eq!(source.name.as_ref(), "fails");
    assert_eq!(rollback.failures().len(), 1);
    assert_eq!(rollback.failures()[0].name.as_ref(), "second");
    assert!(child.is_cancelled());
    assert_eq!(instance.state(), InstanceState::Stopped);
    assert_eq!(
        *events.lock().unwrap(),
        [
            ("start", "first"),
            ("start", "second"),
            ("start", "fails"),
            ("shutdown", "second"),
            ("close", "second"),
            ("shutdown", "first"),
            ("close", "first"),
        ]
    );
}

#[tokio::test]
async fn shutdown_continues_after_errors_and_repeated_calls_return_failures() {
    let instance = Instance::new();
    let events = Events::default();
    register(&instance, &events, "first", "close", "");
    register(&instance, &events, "second", "shutdown", "");
    instance.start().await.unwrap();
    let (left, right) = tokio::join!(instance.shutdown(), instance.close());
    for result in [left, right] {
        let Err(CoreError::Shutdown(errors)) = result else {
            panic!("expected shutdown errors");
        };
        let failures: Vec<_> = errors
            .failures()
            .iter()
            .map(|error| (error.operation, error.name.as_ref()))
            .collect();
        assert_eq!(failures, [("shutdown", "second"), ("close", "first")]);
    }
    assert_eq!(
        &events.lock().unwrap()[2..],
        [
            ("shutdown", "second"),
            ("close", "second"),
            ("shutdown", "first"),
            ("close", "first"),
        ]
    );
}

#[tokio::test]
async fn cancelled_parent_interrupts_start_and_rolls_back() {
    let parent = CancellationToken::new();
    let instance = Instance::with_cancel(&parent);
    let events = Events::default();
    register(&instance, &events, "first", "", "");
    register(&instance, &events, "blocked", "", "start");
    let (start, ()) = tokio::join!(biased; instance.start(), async {
        assert_eq!(instance.state(), InstanceState::Starting);
        parent.cancel();
    });
    assert!(matches!(start, Err(CoreError::Cancelled { .. })));
    assert_eq!(instance.state(), InstanceState::Stopped);
    assert_eq!(
        *events.lock().unwrap(),
        [
            ("start", "first"),
            ("start", "blocked"),
            ("shutdown", "first"),
            ("close", "first"),
        ]
    );
}

#[tokio::test]
async fn close_cancels_pending_start_before_waiting_for_it() {
    let instance = Instance::new();
    let token = instance.child_token();
    let events = Events::default();
    register(&instance, &events, "blocked", "", "start");
    let (start, close) = tokio::join!(biased; instance.start(), instance.close());
    assert!(matches!(start, Err(CoreError::Cancelled { .. })));
    close.unwrap();
    assert!(token.is_cancelled());
    assert_eq!(instance.state(), InstanceState::Stopped);
    assert_eq!(*events.lock().unwrap(), [("start", "blocked")]);
}

#[tokio::test]
async fn cancelled_waiters_can_resume_cleanup_without_repeating_hooks() {
    let instance = Instance::new();
    let token = instance.child_token();
    let events = Events::default();
    let first = register(&instance, &events, "first", "", "close");
    register(&instance, &events, "blocked", "", "start");

    async fn poll_once(future: impl Future) {
        let mut future = std::pin::pin!(future);
        future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    poll_once(instance.start()).await;
    assert!(token.is_cancelled());
    poll_once(instance.close()).await;
    assert_eq!(instance.state(), InstanceState::Stopping);
    first.release.notify_one();
    instance.close().await.unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        [
            ("start", "first"),
            ("start", "blocked"),
            ("shutdown", "first"),
            ("close", "first"),
        ]
    );
}

#[tokio::test]
async fn closing_a_new_instance_cancels_descendants_and_prevents_start() {
    let parent = CancellationToken::new();
    let instance = Instance::with_cancel(&parent);
    let events = Events::default();
    register(&instance, &events, "never_started", "", "");
    let child = instance.child_token();
    instance.close().await.unwrap();
    assert!(child.is_cancelled());
    assert!(!parent.is_cancelled());
    assert!(matches!(
        instance.start().await,
        Err(CoreError::InvalidState { .. })
    ));
    assert!(events.lock().unwrap().is_empty());
}

#[test]
fn drop_cancels_without_a_runtime_and_types_are_send_sync() {
    fn assert_send_sync<T: Send + Sync + ?Sized>() {}
    assert_send_sync::<Instance>();
    assert_send_sync::<dyn Component>();
    assert_send_sync::<CoreError>();
    let parent = CancellationToken::new();
    let instance = Instance::with_cancel(&parent);
    let child = instance.child_token();
    drop(instance);
    assert!(child.is_cancelled());
    assert!(!parent.is_cancelled());
}
