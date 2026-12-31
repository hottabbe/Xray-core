//! Tokio TCP listener and accept loop with bounded concurrency and graceful
//! shutdown. Matches Go `main.go` listener/signal behavior.

use std::{sync::Arc, time::Duration};

use tokio::{net::TcpListener, sync::watch, task::JoinSet};

use crate::dispatcher::Dispatcher;

pub async fn bind(addr: &str) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

fn temporary_accept_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionAborted
    ) || matches!(e.raw_os_error(), Some(12 | 23 | 24 | 105))
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        if *rx.borrow() {
            return;
        }
    }
}

/// Accept connections until `shutdown` becomes true, a signal closes the
/// listener (in the CLI), or a fatal accept error occurs. Active handlers are
/// cancelled (client and upstream sockets closed) and joined before return.
pub async fn serve(
    listener: TcpListener,
    dispatcher: Arc<Dispatcher>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut joins: JoinSet<()> = JoinSet::new();
    let mut delay = Duration::ZERO;
    loop {
        while joins.try_join_next().is_some() {}
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => break,
            res = listener.accept() => match res {
                Ok((stream, _peer)) => {
                    delay = Duration::ZERO;
                    let dispatcher = dispatcher.clone();
                    let cancel = cancel_rx.clone();
                    joins.spawn(async move {
                        dispatcher.handle_conn(stream, cancel).await;
                    });
                }
                Err(e) => {
                    if *shutdown.borrow() {
                        break;
                    }
                    if temporary_accept_error(&e) {
                        delay = if delay.is_zero() {
                            Duration::from_millis(5)
                        } else {
                            (delay * 2).min(Duration::from_secs(1))
                        };
                        tokio::select! {
                            biased;
                            _ = wait_shutdown(&mut shutdown) => break,
                            _ = tokio::time::sleep(delay) => {}
                        }
                        continue;
                    }
                    eprintln!("route12d accept: {e}");
                    break;
                }
            },
        }
    }
    drop(listener);
    let _ = cancel_tx.send(true);
    while joins.join_next().await.is_some() {}
    Ok(())
}
