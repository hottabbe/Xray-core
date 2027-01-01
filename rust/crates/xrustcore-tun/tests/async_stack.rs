mod common;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use common::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use xrustcore_tun::{Config, DeviceError, Error, IncomingDatagram, MemoryTun, Stack, TcpStream};

const IO_TIMEOUT: Duration = Duration::from_secs(15);

#[tokio::test(start_paused = true)]
async fn reject443_event_follows_the_device_write_attempt() {
    use tokio::sync::{Notify, mpsc};
    use xrustcore_tun::{IpDevice, Reject443Event};

    struct GatedDevice {
        packets: MemoryTun,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl IpDevice for GatedDevice {
        async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
            self.packets.read_packet().await
        }

        async fn write_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
            self.entered.notify_one();
            self.release.notified().await;
            self.packets.write_packet(packet).await
        }

        async fn close(&self) {
            self.packets.close();
        }
    }

    let packets = MemoryTun::new(4);
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (events, mut observed) = mpsc::unbounded_channel();
    let stack = Stack::start(
        Config::local()
            .reject_udp_443(true)
            .reject_udp_443_event(Reject443Event::new(move || events.send(()).unwrap())),
        GatedDevice {
            packets: packets.clone(),
            entered: entered.clone(),
            release: release.clone(),
        },
    )
    .unwrap();
    packets
        .inject(udp_packet(
            addr("10.0.0.2:12345"),
            addr("192.0.2.1:443"),
            b"rejected",
        ))
        .await
        .unwrap();
    timeout(IO_TIMEOUT, entered.notified()).await.unwrap();
    assert!(matches!(
        observed.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    release.notify_one();
    timeout(IO_TIMEOUT, observed.recv()).await.unwrap().unwrap();
    assert!(packets.try_recv_outbound().is_ok());
    assert!(observed.try_recv().is_err());
    stack.close().await;
}

fn pair(config_a: Config, config_b: Config) -> (Stack, Stack, MemoryTun, MemoryTun) {
    let tun_a = MemoryTun::new(4096);
    let tun_b = MemoryTun::new(4096);
    let a = Stack::start(config_a, tun_a.clone()).unwrap();
    let b = Stack::start(config_b, tun_b.clone()).unwrap();
    (a, b, tun_a, tun_b)
}

async fn pump(from: MemoryTun, to: MemoryTun) {
    while let Ok(packet) = from.recv_outbound().await {
        if to.inject(packet).await.is_err() {
            break;
        }
        tokio::task::yield_now().await;
    }
}

struct LossyState {
    counter: usize,
    state: u64,
    drop_every: usize,
    dup_every: usize,
}

impl LossyState {
    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }
}

async fn pump_lossy(from: MemoryTun, to: MemoryTun, mut state: LossyState) {
    while let Ok(packet) = from.recv_outbound().await {
        state.counter += 1;
        let n = state.counter;
        if n.is_multiple_of(state.drop_every) {
            continue;
        }
        if n.is_multiple_of(state.dup_every) {
            let _ = to.inject(packet.clone()).await;
        }
        let _ = state.next();
        if to.inject(packet).await.is_err() {
            break;
        }
        if n % 37 == 0 {
            tokio::task::yield_now().await;
        }
    }
}

async fn echo_task(mut stream: TcpStream) {
    let mut buf = vec![0u8; 8192];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let _ = stream.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_parallel_echo_large_lossy_duplicated_with_timestamps() {
    let tun_a = MemoryTun::new(4096);
    let tun_b = MemoryTun::new(4096);
    let a = Stack::start(
        Config::remote()
            .address("10.0.0.1".parse().unwrap())
            .seed(1)
            .mtu(1400)
            .receive_window(128 * 1024)
            .max_send_buffer(256 * 1024)
            .idle_timeout(Some(Duration::from_secs(30))),
        tun_a.clone(),
    )
    .unwrap();
    let b = Stack::start(
        Config::local()
            .address("10.0.0.2".parse().unwrap())
            .seed(2)
            .mtu(1400)
            .timestamps(true)
            .receive_window(128 * 1024)
            .max_send_buffer(256 * 1024)
            .idle_timeout(Some(Duration::from_secs(30))),
        tun_b.clone(),
    )
    .unwrap();
    let p1 = tokio::spawn(pump_lossy(
        tun_a.clone(),
        tun_b.clone(),
        LossyState {
            counter: 0,
            state: 0x1234_5678,
            drop_every: 101,
            dup_every: 157,
        },
    ));
    let p2 = tokio::spawn(pump_lossy(
        tun_b.clone(),
        tun_a.clone(),
        LossyState {
            counter: 0,
            state: 0x9abc_def1,
            drop_every: 113,
            dup_every: 149,
        },
    ));

    let sizes = [384 * 1024usize, 64 * 1024, 48 * 1024, 32 * 1024];
    let server = {
        let b = b.clone();
        tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..sizes.len() {
                let incoming = b.accept_tcp().await.unwrap();
                tasks.push(tokio::spawn(echo_task(incoming.stream)));
            }
            for task in tasks {
                task.await.unwrap();
            }
        })
    };

    let mut clients = Vec::new();
    for (index, &size) in sizes.iter().enumerate() {
        let a = a.clone();
        clients.push(tokio::spawn(async move {
            let data: Vec<u8> = (0..size).map(|i| ((i + index * 17) % 251) as u8).collect();
            let stream = a.dial_tcp(addr("10.0.0.2:80")).await.unwrap();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let write_data = data.clone();
            let writer_task = tokio::spawn(async move {
                writer.write_all(&write_data).await.unwrap();
                writer.shutdown().await.unwrap();
            });
            let mut echoed = Vec::with_capacity(size);
            reader.read_to_end(&mut echoed).await.unwrap();
            writer_task.await.unwrap();
            assert_eq!(echoed.len(), size);
            assert!(echoed == data, "client {index} data mismatch");
        }));
    }
    timeout(IO_TIMEOUT, async {
        for client in clients {
            client.await.unwrap();
        }
        server.await.unwrap();
    })
    .await
    .expect("parallel lossy echo timed out");

    timeout(IO_TIMEOUT, a.close()).await.unwrap();
    timeout(IO_TIMEOUT, b.close()).await.unwrap();
    tun_a.close();
    tun_b.close();
    p1.abort();
    p2.abort();
}

#[tokio::test]
async fn tcp_half_close_abort_refused_and_timeout() {
    // Half-close in both directions.
    let (a, b, tun_a, tun_b) = pair(
        Config::local().address("10.0.0.1".parse().unwrap()).seed(3),
        Config::local().address("10.0.0.2".parse().unwrap()).seed(4),
    );
    let p1 = tokio::spawn(pump(tun_a.clone(), tun_b.clone()));
    let p2 = tokio::spawn(pump(tun_b.clone(), tun_a.clone()));
    let server = {
        let b = b.clone();
        tokio::spawn(async move {
            let incoming = b.accept_tcp().await.unwrap();
            assert_eq!(incoming.destination, addr("10.0.0.2:80"));
            let mut stream = incoming.stream;
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            stream.write_all(b"response").await.unwrap();
            stream.shutdown().await.unwrap();
        })
    };
    let mut client = a.dial_tcp(addr("10.0.0.2:80")).await.unwrap();
    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"response");
    server.await.unwrap();

    // Abort sends RST; peer read fails with ConnectionReset.
    let server = {
        let b = b.clone();
        tokio::spawn(async move {
            let incoming = b.accept_tcp().await.unwrap();
            let mut stream = incoming.stream;
            let mut buf = [0u8; 4];
            let error = stream.read(&mut buf).await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        })
    };
    let client = a.dial_tcp(addr("10.0.0.2:80")).await.unwrap();
    client.abort();
    server.await.unwrap();
    assert_eq!(
        client.try_read(&mut [0u8; 1]).unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
    drop(client);
    timeout(IO_TIMEOUT, a.close()).await.unwrap();
    timeout(IO_TIMEOUT, b.close()).await.unwrap();
    tun_a.close();
    tun_b.close();
    p1.abort();
    p2.abort();

    // Connection refused when the peer stack does not accept connections.
    let (client_stack, server_stack, ta, tb) = pair(
        Config::local().address("10.0.0.1".parse().unwrap()).seed(5),
        Config::local()
            .accept_incoming(false)
            .address("10.0.0.2".parse().unwrap())
            .seed(6),
    );
    let p1 = tokio::spawn(pump(ta.clone(), tb.clone()));
    let p2 = tokio::spawn(pump(tb.clone(), ta.clone()));
    let error = timeout(IO_TIMEOUT, client_stack.dial_tcp(addr("10.0.0.2:80")))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::Refused);
    timeout(IO_TIMEOUT, client_stack.close()).await.unwrap();
    timeout(IO_TIMEOUT, server_stack.close()).await.unwrap();
    ta.close();
    tb.close();
    p1.abort();
    p2.abort();

    // Unanswered SYN times out and cleans up the connection.
    let tun = MemoryTun::new(64);
    let stack = Stack::start(
        Config::local()
            .address("10.0.0.1".parse().unwrap())
            .seed(7)
            .rto_initial(Duration::from_millis(5))
            .rto_min(Duration::from_millis(5))
            .syn_retries(2),
        tun.clone(),
    )
    .unwrap();
    let error = timeout(IO_TIMEOUT, stack.dial_tcp(addr("10.0.0.2:80")))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::Timeout);
    // Cancelling an in-flight dial does not hang or leak the driver.
    let tun = MemoryTun::new(64);
    let stack2 = Stack::start(
        Config::local()
            .address("10.0.0.1".parse().unwrap())
            .seed(8)
            .rto_initial(Duration::from_secs(5)),
        tun.clone(),
    )
    .unwrap();
    let cancelled = timeout(
        Duration::from_millis(30),
        stack2.dial_tcp(addr("10.0.0.2:80")),
    )
    .await;
    assert!(cancelled.is_err());
    timeout(IO_TIMEOUT, stack.close()).await.unwrap();
    timeout(IO_TIMEOUT, stack2.close()).await.unwrap();
}

#[tokio::test]
async fn stack_close_writes_resets_before_stopping_the_device_writer() {
    let (a, b, ta, tb) = pair(
        Config::local().address("10.0.0.1".parse().unwrap()),
        Config::local().address("10.0.0.2".parse().unwrap()),
    );
    let p1 = tokio::spawn(pump(ta.clone(), tb.clone()));
    let p2 = tokio::spawn(pump(tb.clone(), ta.clone()));
    let _client = a.dial_tcp(addr("10.0.0.2:80")).await.unwrap();
    let mut server = b.accept_tcp().await.unwrap().stream;
    timeout(IO_TIMEOUT, a.close()).await.unwrap();
    let error = timeout(IO_TIMEOUT, server.read(&mut [0u8; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    b.close().await;
    ta.close();
    tb.close();
    p1.abort();
    p2.abort();
}

#[tokio::test]
async fn udp_async_full_cone_connect_and_idle_expiry() {
    let (client, server, ta, tb) = pair(
        Config::remote()
            .address("10.0.0.1".parse().unwrap())
            .seed(11),
        Config::local()
            .address("10.0.0.2".parse().unwrap())
            .seed(12)
            .udp_idle_timeout(Duration::from_millis(120)),
    );
    let p1 = tokio::spawn(pump(ta.clone(), tb.clone()));
    let p2 = tokio::spawn(pump(tb.clone(), ta.clone()));
    let server_addr = addr("10.0.0.2:53");

    let socket = client.dial_udp().await.unwrap();
    assert_eq!(socket.local_addr().ip().to_string(), "10.0.0.1");
    assert!(socket.local_addr().port() >= 32768);
    assert_eq!(socket.send_to(b"ping", server_addr).await.unwrap(), 4);
    let incoming = timeout(IO_TIMEOUT, server.accept_udp())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(incoming.source, socket.local_addr());
    assert_eq!(incoming.destination, server_addr);
    let datagram: IncomingDatagram = timeout(IO_TIMEOUT, incoming.flow.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(datagram.data, b"ping");
    assert_eq!(datagram.destination, server_addr);

    incoming.flow.send(b"pong").await.unwrap();
    let (data, from) = timeout(IO_TIMEOUT, socket.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"pong");
    assert_eq!(from, server_addr);

    // connect() sets a default peer and recv() filters other senders.
    socket.connect(server_addr).unwrap();
    assert_eq!(socket.peer(), Some(server_addr));
    socket.send(b"connected").await.unwrap();
    let datagram = timeout(IO_TIMEOUT, incoming.flow.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(datagram.data, b"connected");
    let alt: SocketAddr = "10.0.0.3:5353".parse().unwrap();
    incoming.flow.send_from(b"wrong-source", alt).await.unwrap();
    // Wait for the alt datagram to be queued on the client, then send the
    // matching one from the connected peer.
    tokio::time::sleep(Duration::from_millis(20)).await;
    incoming.flow.send(b"right-source").await.unwrap();
    let received = timeout(IO_TIMEOUT, socket.recv()).await.unwrap().unwrap();
    assert_eq!(received, b"right-source");
    // Large datagram over the async device API.
    let big: Vec<u8> = (0..3000).map(|i| (i % 239) as u8).collect();
    incoming.flow.send(&big).await.unwrap();
    let (data, from) = timeout(IO_TIMEOUT, socket.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, big);
    assert_eq!(from, server_addr);

    // Server flow idle expiry closes the reader.
    let expired = timeout(Duration::from_secs(2), incoming.flow.recv())
        .await
        .unwrap();
    assert_eq!(expired, Err(Error::Closed));

    // A new datagram opens a fresh flow after expiry.
    socket.send_to(b"fresh", server_addr).await.unwrap();
    let fresh = timeout(IO_TIMEOUT, server.accept_udp())
        .await
        .unwrap()
        .unwrap();
    let datagram = timeout(IO_TIMEOUT, fresh.flow.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(datagram.data, b"fresh");
    fresh.flow.close();
    socket.close();
    timeout(IO_TIMEOUT, client.close()).await.unwrap();
    timeout(IO_TIMEOUT, server.close()).await.unwrap();
    ta.close();
    tb.close();
    p1.abort();
    p2.abort();
}

#[tokio::test]
async fn opaque_packet_device_icmp_and_idempotent_close() {
    let tun = MemoryTun::new(128);
    let handle = tun.handle();
    let stack = Stack::start(
        Config::local()
            .address("10.0.0.2".parse().unwrap())
            .seed(21),
        tun,
    )
    .unwrap();
    let request = icmp_echo_packet(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        0x4455,
        3,
        b"opaque-icmp",
    );
    handle.inject(request).await.unwrap();
    let reply = timeout(IO_TIMEOUT, handle.recv_outbound())
        .await
        .unwrap()
        .unwrap();
    let (src, dst, id, seq, payload) = parse_echo_reply(&reply, false);
    assert_eq!(src.to_string(), "10.0.0.2");
    assert_eq!(dst.to_string(), "10.0.0.1");
    assert_eq!(id, 0x4455);
    assert_eq!(seq, 3);
    assert_eq!(payload, b"opaque-icmp");

    // MemoryTun can also be used after clones; try_inject/try_recv work too.
    let request = icmp_echo_packet(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        7,
        8,
        b"try",
    );
    handle.try_inject(request).unwrap();
    let reply = timeout(IO_TIMEOUT, async {
        loop {
            if let Ok(packet) = handle.try_recv_outbound() {
                return packet;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(parse_echo_reply(&reply, false).4, b"try");

    // close() is idempotent and awaits tasks; subsequent commands fail Closed.
    timeout(IO_TIMEOUT, async {
        let first = stack.close();
        let second = stack.close();
        tokio::join!(first, second);
    })
    .await
    .unwrap();
    assert!(stack.is_closed());
    assert_eq!(
        stack.dial_tcp(addr("10.0.0.2:80")).await.unwrap_err(),
        Error::Closed
    );
    assert_eq!(stack.accept_tcp().await.unwrap_err(), Error::Closed);
    assert_eq!(stack.dial_udp().await.unwrap_err(), Error::Closed);
    assert_eq!(stack.accept_udp().await.unwrap_err(), Error::Closed);
    handle.close();
    let error = handle.recv_outbound().await.unwrap_err();
    assert_eq!(error, DeviceError);
    assert!(handle.try_inject(vec![0u8; 1]).is_err());
    let _ = Arc::new(0);
}

#[tokio::test]
async fn backpressure_bounds_writer_until_reader_drains() {
    let (client, server, ta, tb) = pair(
        Config::local()
            .address("10.0.0.1".parse().unwrap())
            .seed(31)
            .receive_window(16 * 1024)
            .max_send_buffer(16 * 1024)
            .idle_timeout(Some(Duration::from_secs(30))),
        Config::local()
            .address("10.0.0.2".parse().unwrap())
            .seed(32)
            .receive_window(16 * 1024)
            .max_send_buffer(16 * 1024)
            .idle_timeout(Some(Duration::from_secs(30))),
    );
    let p1 = tokio::spawn(pump(ta.clone(), tb.clone()));
    let p2 = tokio::spawn(pump(tb.clone(), ta.clone()));
    let data: Vec<u8> = (0..512 * 1024).map(|i| (i % 253) as u8).collect();
    let expected = data.clone();
    let server_task = {
        let server = server.clone();
        tokio::spawn(async move {
            let incoming = server.accept_tcp().await.unwrap();
            // Do not read immediately: the writer must block on the bounded
            // send buffer and peer receive window.
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut stream = incoming.stream;
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), expected.len());
            assert!(got == expected);
        })
    };
    let stream = client.dial_tcp(addr("10.0.0.2:80")).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
    let write_data = data.clone();
    let writer_task = tokio::spawn(async move {
        writer.write_all(&write_data).await.unwrap();
        writer.shutdown().await.unwrap();
        let _ = done_tx.send(());
    });
    // The writer cannot finish while the server is not reading.
    assert!(
        timeout(Duration::from_millis(25), done_rx.recv())
            .await
            .is_err(),
        "writer must wait for receive window / send buffer backpressure"
    );
    timeout(IO_TIMEOUT, async {
        done_rx.recv().await.unwrap();
        writer_task.await.unwrap();
        server_task.await.unwrap();
    })
    .await
    .unwrap();
    let mut eof = Vec::new();
    server_shutdown_drain(&mut reader, &mut eof).await;
    timeout(IO_TIMEOUT, client.close()).await.unwrap();
    timeout(IO_TIMEOUT, server.close()).await.unwrap();
    ta.close();
    tb.close();
    p1.abort();
    p2.abort();
    // The server never wrote anything; the client reader just ensures the
    // read half stays alive until stack shutdown.
    let _ = eof;
}

async fn server_shutdown_drain(reader: &mut tokio::io::ReadHalf<TcpStream>, out: &mut Vec<u8>) {
    let _ = timeout(Duration::from_millis(100), reader.read_to_end(out)).await;
}

#[tokio::test]
async fn close_fails_pending_accept_and_udp_route_validation() {
    let tun = MemoryTun::new(32);
    let stack = Stack::start(
        Config::local()
            .address("10.0.0.1".parse().unwrap())
            .route(xrustcore_tun::Route::new("10.0.0.0/8".parse().unwrap()))
            .seed(41),
        tun,
    )
    .unwrap();
    let socket = stack.dial_udp().await.unwrap();
    assert_eq!(
        socket
            .send_to(b"x", addr("192.168.1.1:53"))
            .await
            .unwrap_err(),
        Error::NoRoute
    );
    assert_eq!(
        socket.send_to(b"x", addr("10.0.0.1:53")).await.unwrap_err(),
        Error::Loop
    );
    let accepting = {
        let stack = stack.clone();
        tokio::spawn(async move { stack.accept_tcp().await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    timeout(IO_TIMEOUT, stack.close()).await.unwrap();
    let result = timeout(IO_TIMEOUT, accepting).await.unwrap().unwrap();
    assert_eq!(result.unwrap_err(), Error::Closed);
}
