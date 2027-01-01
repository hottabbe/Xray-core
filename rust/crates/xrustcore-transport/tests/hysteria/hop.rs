use super::*;
use xrustcore_proto::xray::transport::internet::finalmask::{
    header::custom::{UdpItem, UdpStandaloneConfig},
    noise, udphop,
};

#[tokio::test]
async fn standalone_scripted_noise_and_delayed_packets_survive_idle_hop() {
    timeout(LIMIT, async {
        let script = tempfile::Builder::new().suffix(".lua").tempfile().unwrap();
        std::fs::write(
            script.path(),
            "function HandleNoise(plan) plan:Add('script', 40) end",
        )
        .unwrap();
        let (mut server, mut client) = pair(settings("secret"));
        let masks = vec![
            TypedMessage::pack(&UdpStandaloneConfig {
                client: vec![UdpItem {
                    packet: b"hello".to_vec(),
                    ..Default::default()
                }],
                server: vec![UdpItem {
                    packet: b"reply".to_vec(),
                    ..Default::default()
                }],
            }),
            TypedMessage::pack(&noise::Config {
                script: script.path().to_str().unwrap().into(),
                ..Default::default()
            }),
            TypedMessage::pack(&noise::Config {
                items: vec![noise::Item {
                    packet: b"noise".to_vec(),
                    delay_min: 40,
                    delay_max: 40,
                    ..Default::default()
                }],
                ..Default::default()
            }),
        ];
        server.finalmask.udp = masks.clone();
        client.finalmask.udp = masks;
        client
            .finalmask
            .udp
            .push(TypedMessage::pack(&udphop::Config {
                local: true,
                interval_min: 5,
                interval_max: 5,
                ..Default::default()
            }));
        for memory in [&mut client, &mut server] {
            memory.quic_params = Some(QuicParams {
                congestion: "brutal".into(),
                brutal_up: 2_000_000,
                brutal_down: 1_000_000,
                keep_alive_period: 2,
                max_idle_timeout: 4,
                disable_chrome_parrot: true,
                ..Default::default()
            });
        }
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let start = Instant::now();
        let stream = registry.dial(dial(addr, client)).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(80));
        let mut peer = listener.accept().await.unwrap();
        let original = ip(&peer.peer_addr().unwrap().unwrap());
        sleep(Duration::from_millis(5200)).await;
        let mut stream = stream;
        stream.write_u8(42).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 42);
        assert_ne!(
            original.port(),
            ip(&peer.peer_addr().unwrap().unwrap()).port()
        );
        echo(stream, peer, 32_768).await;
        listener.close().await;
        UdpSocket::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
mod multi_ip {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};
    use xrustcore_core::async_trait;
    use xrustcore_net::Destination;
    use xrustcore_transport::{DialerProxy, ProxyDatagram};

    #[tokio::test]
    async fn remote_only_prefix_hop_preserves_client_port_and_logical_endpoint() {
        timeout(LIMIT, async {
            let (server, mut client) = pair(settings("secret"));
            let mut listen = bind(server);
            listen.bind = "0.0.0.0:0".parse().unwrap();
            let registry = TransportRegistry::new();
            let mut listener = registry.listen(listen).await.unwrap();
            client
                .finalmask
                .udp
                .push(TypedMessage::pack(&udphop::Config {
                    remote: true,
                    remote_i_ps: vec!["127.23.0.0/16".into()],
                    remote_ports: vec![ip(listener.local_addr()).port().into()],
                    interval_min: 5,
                    interval_max: 5,
                    ..Default::default()
                }));
            let mut stream = registry
                .dial(dial("192.0.2.1:1".parse().unwrap(), client))
                .await
                .unwrap();
            let mut peer = listener.accept().await.unwrap();
            let initial = ip(&peer.local_addr().unwrap().unwrap());
            assert!(initial.ip().to_string().starts_with("127.23."));
            assert_eq!(ip(&stream.peer_addr().unwrap().unwrap()), initial);
            let source = ip(&peer.peer_addr().unwrap().unwrap());
            // Prefix sampling is with replacement; the deterministic proxy
            // test below checks a guaranteed address change.
            sleep(Duration::from_millis(5200)).await;
            stream.write_u8(1).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 1);
            assert_eq!(ip(&peer.peer_addr().unwrap().unwrap()), source);
            assert_eq!(ip(&peer.local_addr().unwrap().unwrap()), initial);
            echo(stream, peer, 8192).await;
        })
        .await
        .unwrap();
    }

    struct Link(UdpSocket);

    #[async_trait]
    impl ProxyDatagram for Link {
        async fn send(&self, packet: &[u8]) -> io::Result<()> {
            self.0.send(packet).await.map(drop)
        }

        async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.recv(buffer).await
        }
    }

    struct Proxy(AtomicU8);

    #[async_trait]
    impl DialerProxy for Proxy {
        async fn dial_proxy(
            &self,
            _: &str,
            _: Destination,
            _: CancellationToken,
        ) -> Result<BoxStream, TransportError> {
            panic!("unexpected TCP dial")
        }

        async fn dial_proxy_udp(
            &self,
            tag: &str,
            dest: Destination,
            cancel: CancellationToken,
        ) -> Result<Box<dyn ProxyDatagram>, TransportError> {
            assert_eq!(tag, "gateway");
            assert!(!cancel.is_cancelled());
            assert_eq!(dest.address.to_string(), "loop.test");
            // A tagged resolver picks a different server address on redial.
            // Connected UDP discards responses from the previous address.
            let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 1, n], 0))).await?;
            socket
                .connect(SocketAddr::from(([127, 0, 0, n], dest.port.get())))
                .await?;
            Ok(Box::new(Link(socket)))
        }
    }

    #[tokio::test]
    async fn pooled_proxy_hop_changes_both_addresses_after_first_caller_cancels() {
        timeout(LIMIT, async {
            let (server, mut client) = pair(settings("secret"));
            let mut listen = bind(server);
            listen.bind = "0.0.0.0:0".parse().unwrap();
            let registry = TransportRegistry::new();
            let mut listener = registry.listen(listen).await.unwrap();
            let addr = ip(listener.local_addr());
            client
                .finalmask
                .udp
                .push(TypedMessage::pack(&udphop::Config {
                    local: true,
                    interval_min: 5,
                    interval_max: 5,
                    ..Default::default()
                }));
            let mut ctx = dial(addr, client);
            ctx.destination = format!("loop.test:{}", addr.port()).parse().unwrap();
            ctx.dialer_proxy = Some("gateway".into());
            let proxy = Arc::new(Proxy(AtomicU8::new(0)));
            ctx.proxy_dialer = Some(proxy.clone());
            let first = registry.dial(ctx.clone()).await.unwrap();
            let _old = listener.accept().await.unwrap();
            ctx.cancel.cancel();
            drop(first);
            ctx.cancel = CancellationToken::new();
            let mut stream = registry.dial(ctx).await.unwrap();
            let mut peer = listener.accept().await.unwrap();
            assert_eq!(
                ip(&peer.local_addr().unwrap().unwrap()).ip().to_string(),
                "127.0.0.1"
            );
            assert_eq!(
                ip(&peer.peer_addr().unwrap().unwrap()).ip().to_string(),
                "127.0.1.1"
            );
            assert_eq!(proxy.0.load(Ordering::SeqCst), 1);
            sleep(Duration::from_millis(5200)).await;
            stream.write_u8(1).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 1);
            assert_eq!(
                ip(&peer.peer_addr().unwrap().unwrap()).ip().to_string(),
                "127.0.1.2"
            );
            echo(stream, peer, 32_768).await;
        })
        .await
        .unwrap();
    }
}
