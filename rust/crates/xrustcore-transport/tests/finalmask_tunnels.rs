use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
    time::Duration,
};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        app::proxyman::SenderConfig,
        transport::internet::{
            finalmask::{proxyprotocol, salamander, xmc},
            tls,
        },
    },
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    DialContext, FinalMask, ListenContext, MemoryStreamConfig, SecurityType, StreamAddr,
    TransportRegistry,
    finalmask::{XdnsConfig, XdnsDomain, XdnsResolver, XicmpConfig, XmcConfig, XmcPadding},
    raw,
};

const LIMIT: Duration = Duration::from_secs(10);

fn xdns(qtype: i32, resolver: Option<SocketAddr>) -> XdnsConfig {
    XdnsConfig {
        domains: vec![XdnsDomain {
            name: "demo.test".into(),
            len_limit: 255,
            label_limit: 7,
            types: vec![qtype],
            edns0: 4096,
            alphabet: String::new(),
        }],
        resolvers: resolver
            .into_iter()
            .map(|addr| XdnsResolver {
                r#type: "udp".into(),
                addr: addr.to_string(),
                worker: 16,
                ..Default::default()
            })
            .collect(),
        extra_poll: 1,
    }
}

fn memory(tcp: bool, messages: Vec<TypedMessage>) -> Arc<MemoryStreamConfig> {
    let mut m = MemoryStreamConfig::default();
    if tcp {
        m.finalmask.tcp = messages;
    } else {
        m.finalmask.udp = messages;
    }
    Arc::new(m)
}

fn listen(tcp: bool, masks: Vec<TypedMessage>) -> ListenContext {
    ListenContext::new(
        if tcp {
            "127.0.0.1:0"
        } else {
            "udp:127.0.0.1:0"
        }
        .parse()
        .unwrap(),
        memory(tcp, masks),
        CancellationToken::new(),
    )
}

fn dial(tcp: bool, addr: SocketAddr, masks: Vec<TypedMessage>) -> DialContext {
    DialContext::new(
        if tcp {
            addr.to_string()
        } else {
            format!("udp:{addr}")
        }
        .parse()
        .unwrap(),
        memory(tcp, masks),
        CancellationToken::new(),
    )
}

fn ip(addr: &StreamAddr) -> SocketAddr {
    match addr {
        StreamAddr::Ip(a) => *a,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected IP socket"),
    }
}

#[test]
fn tunnel_order_invalid_proto_and_auth_mode() {
    let dns = TypedMessage::pack(&xdns(16, None));
    let icmp = TypedMessage::pack(&XicmpConfig::default());
    for msg in [dns, icmp] {
        let mut f = FinalMask::default();
        f.tcp.push(msg.clone());
        assert!(f.tcp_chain().is_err());
        f.udp = vec![msg.clone(), msg];
        assert!(f.udp_chain().is_err());
    }
    let bad = XicmpConfig {
        i_ps: vec!["bad".into()],
        dgram: false,
    };
    assert!(
        memory(false, vec![TypedMessage::pack(&bad)])
            .finalmask
            .udp_chain()
            .is_err()
    );
    let auth = XmcConfig {
        yggdrasil: Some(xmc::Yggdrasil::default()),
        ..Default::default()
    };
    assert!(matches!(
        memory(true, vec![TypedMessage::pack(&auth)])
            .finalmask
            .tcp_chain(),
        Err(xrustcore_transport::TransportError::InvalidMask(_))
    ));
}

#[tokio::test]
#[cfg(target_os = "linux")]
#[ignore = "requires CAP_NET_RAW and permission to use ping sockets"]
async fn xicmp_raw_and_dgram_pktinfo() {
    let mask = |dgram| {
        vec![TypedMessage::pack(&XicmpConfig {
            dgram,
            i_ps: vec!["127.0.0.1".into(), "::1".into()],
        })]
    };
    timeout(LIMIT, async {
        let server = raw::listen_udp(listen(false, mask(false))).await.unwrap();
        for dgram in [true, false] {
            // A plain sendto on loopback would source the reply from
            // 127.0.0.1; the client only accepts its target, 127.0.0.2.
            for addr in ["127.0.0.2:4000", "[::1]:4000"] {
                let addr = addr.parse().unwrap();
                let ctx = dial(
                    false,
                    addr,
                    vec![TypedMessage::pack(&XicmpConfig {
                        dgram,
                        ..Default::default()
                    })],
                );
                let client = raw::dial_udp(ctx.clone()).await.unwrap();
                client.send(b"ping").await.unwrap();
                let mut b = [0; 64];
                let (n, peer) = server.recv_from(&mut b).await.unwrap();
                assert_eq!(&b[..n], b"ping");
                server.send_to(b"pong", peer).await.unwrap();
                let (n, src) = client.recv_from(&mut b).await.unwrap();
                assert_eq!(src, addr);
                assert_eq!(&b[..n], b"pong");
                assert!(client.send(&[0; 4081]).await.is_err());
                drop(client);
                let chain = ctx.stream_config.finalmask.udp_chain().unwrap();
                let packet = chain.dial_packet(&ctx, &[addr]).await.unwrap();
                packet.send_to(b"ping", addr).await.unwrap();
                let (_, peer) = server.recv_from(&mut b).await.unwrap();
                server.send_to(b"reply", peer).await.unwrap();
                let (n, src) = packet.recv_from(&mut b).await.unwrap();
                assert_eq!(src, SocketAddr::new(addr.ip(), 0));
                assert_eq!(&b[..n], b"reply");
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xdns_packet_client_reports_resolver_and_ignores_logical_write_target() {
    timeout(LIMIT, async {
        let server = raw::listen_udp(listen(false, vec![TypedMessage::pack(&xdns(16, None))]))
            .await
            .unwrap();
        let resolver = server.local_addr().unwrap();
        let logical = "192.0.2.3:1234".parse().unwrap();
        let ctx = dial(
            false,
            logical,
            vec![TypedMessage::pack(&xdns(16, Some(resolver)))],
        );
        let chain = ctx.stream_config.finalmask.udp_chain().unwrap();
        assert!(!chain.routes_packets(&ctx));
        let client = chain.dial_packet(&ctx, &[logical]).await.unwrap();
        let mut buf = [0; 128];
        client.send_to(b"ping", logical).await.unwrap();
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        server.send_to(b"pong", peer).await.unwrap();
        assert_eq!(client.recv_from(&mut buf).await.unwrap(), (4, resolver));
        assert_eq!(&buf[..4], b"pong");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xdns_udp_fragment_poll_and_chain() {
    timeout(LIMIT, async {
        for t in [1, 5, 16, 28] {
            let chain = |resolver| {
                vec![
                    TypedMessage::pack(&salamander::Config {
                        password: "loop-test".into(),
                    }),
                    TypedMessage::pack(&xdns(t, resolver)),
                ]
            };
            let server = raw::listen_udp(listen(false, chain(None))).await.unwrap();
            let addr = server.local_addr().unwrap();
            let client = raw::dial_udp(dial(false, addr, chain(Some(addr))))
                .await
                .unwrap();
            let data = vec![42; 4088];
            client.send(&data).await.unwrap();
            let mut buf = vec![0; 4096];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer.port(), 0);
            assert!(peer.ip().is_ipv6());
            assert_eq!(&buf[..n], data.as_slice());
            for b in [3, 4] {
                let reply = vec![b; if t == 1 { 400 } else { 1452 }];
                server.send_to(&reply, peer).await.unwrap();
                let (n, from) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, addr);
                assert_eq!(&buf[..n], reply.as_slice());
            }
            assert_eq!(client.send(&[0; 4089]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xdns_tcp_resolver_reuses_worker_and_cancels_pending_read() {
    timeout(LIMIT, async {
        let server = raw::listen_udp(listen(false, vec![TypedMessage::pack(&xdns(16, None))]))
            .await
            .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(server.local_addr().unwrap()).await.unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy.local_addr().unwrap();
        let mut cfg = xdns(16, Some(addr));
        cfg.resolvers[0].r#type = "tcp".into();
        cfg.resolvers[0].worker = 1;
        cfg.extra_poll = 0;
        let client = raw::dial_udp(dial(false, addr, vec![TypedMessage::pack(&cfg)]))
            .await
            .unwrap();
        let resolver = async {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut b = [0; 4096];
            for _ in 0..2 {
                let n = stream.read_u16().await.unwrap() as usize;
                stream.read_exact(&mut b[..n]).await.unwrap();
                socket.send(&b[..n]).await.unwrap();
                let n = socket.recv(&mut b).await.unwrap();
                stream.write_u16(n as u16).await.unwrap();
                stream.write_all(&b[..n]).await.unwrap();
            }
            // The follow-up poll is left outstanding until drop.
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.unwrap();
        };
        let exchange = async {
            for data in [b"one", b"two"] {
                client.send(data).await.unwrap();
                let mut b = [0; 20];
                let (n, peer) = server.recv_from(&mut b).await.unwrap();
                assert_eq!(&b[..n], data);
                server.send_to(&b[..n], peer).await.unwrap();
                let (n, _) = client.recv_from(&mut b).await.unwrap();
                assert_eq!(&b[..n], data);
            }
            drop(client);
        };
        tokio::join!(resolver, exchange);
    })
    .await
    .unwrap();
}

static XMC: LazyLock<XmcConfig> = LazyLock::new(|| {
    let config = build_config(&ConfigValue::Json(json!({"outbounds":[{
        "protocol":"freedom","streamSettings":{"finalmask":{"tcp":[{"type":"xmc","settings":{
            "protocolVersion":777,"password":"interop-short","paddings":[],
            "profiles":[{"username":"Tester","uuid":"0123456789abcdef0123456789abcdef","texturesValue":"abc","texturesSignature":"xyz"}]
        }}]}}
    }]}))).unwrap();
    let sender: SenderConfig = config.outbound[0]
        .sender_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    sender.stream_settings.unwrap().tcpmasks[0]
        .unpack()
        .unwrap()
});

#[tokio::test]
async fn tls_over_xmc_and_proxy_protocol() {
    let masks = vec![
        TypedMessage::pack(&*XMC),
        TypedMessage::pack(&proxyprotocol::Config { version: 2 }),
    ];
    let pair = rcgen::generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
    let tls = |m: &mut Arc<MemoryStreamConfig>, server: bool| {
        let m = Arc::make_mut(m);
        m.security_type = SecurityType::Tls;
        m.security_settings = Some(TypedMessage::pack(&tls::Config {
            server_name: "loop.test".into(),
            disable_system_root: true,
            next_protocol: vec!["test".into()],
            certificate: vec![tls::Certificate {
                certificate: pair.cert.der().to_vec(),
                key: if server {
                    pair.signing_key.serialize_der()
                } else {
                    Vec::new()
                },
                usage: if server {
                    0
                } else {
                    tls::certificate::Usage::AuthorityVerify.into()
                },
                ..Default::default()
            }],
            ..Default::default()
        }));
    };
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let mut bind = listen(true, masks.clone());
        tls(&mut bind.stream_config, true);
        let mut listener = registry.listen(bind).await.unwrap();
        let mut client = dial(true, ip(listener.local_addr()), masks);
        tls(&mut client.stream_config, false);
        let src = "192.0.2.1:1111".parse().unwrap();
        client.proxy_source = Some(src);
        let (mut a, mut b) = tokio::try_join!(registry.dial(client), listener.accept()).unwrap();
        assert_eq!(ip(&b.peer_addr().unwrap().unwrap()), src);
        assert_eq!(a.tls_info().unwrap().alpn, Some(&b"test"[..]));
        a.write_all(b"tls").await.unwrap();
        a.flush().await.unwrap();
        let mut data = [0; 3];
        b.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"tls");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xmc_login_status_probe_padding_and_ticks() {
    let mut cfg = XMC.clone();
    timeout(LIMIT, async {
        for version in [767, 776, 777] {
            cfg.protocol_version = version;
            cfg.no_padding = version == 767;
            cfg.data_channel = "demo:app".into();
            cfg.padding_channel = "demo:pad".into();
            if version == 777 {
                cfg.paddings = [1, 2]
                    .into_iter()
                    .map(|direction| XmcPadding {
                        length_min: 65536,
                        length_max: 65536,
                        direction,
                        delay_min: 1,
                        delay_max: 2,
                    })
                    .collect();
            }
            let registry = TransportRegistry::new();
            let mut listener = registry
                .listen(listen(true, vec![TypedMessage::pack(&cfg)]))
                .await
                .unwrap();
            let addr = ip(listener.local_addr());
            let mut client = cfg.clone();
            client.rsa_private_key.clear();
            if version == 767 {
                client.protocol_version = 0;
            }
            let (mut a, mut b) = tokio::try_join!(
                registry.dial(dial(true, addr, vec![TypedMessage::pack(&client)])),
                listener.accept()
            )
            .unwrap();
            assert_eq!(ip(&a.peer_addr().unwrap().unwrap()), addr);
            let msg: Vec<_> = (0..100_003).map(|i| (i % 251) as u8).collect();
            let mut recv = vec![0; msg.len()];
            a.write_all(&msg).await.unwrap();
            b.read_exact(&mut recv).await.unwrap();
            assert_eq!(recv, msg);
            a.shutdown().await.unwrap();
            a.shutdown().await.unwrap();
            assert!(a.write_u8(1).await.is_err());
            assert_eq!(b.read(&mut recv).await.unwrap(), 0);
            b.write_all(b"echo").await.unwrap();
            b.flush().await.unwrap();
            a.read_exact(&mut recv[..4]).await.unwrap();
            assert_eq!(&recv[..4], b"echo");
            b.shutdown().await.unwrap();
            assert_eq!(a.read(&mut recv).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xmc_status_ping_is_not_an_app_connection() {
    let mut listener = TransportRegistry::new()
        .listen(listen(true, vec![TypedMessage::pack(&*XMC)]))
        .await
        .unwrap();
    let addr = ip(listener.local_addr());
    let probe = async {
        for ping in [vec![0xfe], vec![0xfe, 1]] {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(&ping).await.unwrap();
            assert_eq!(tcp.read_u8().await.unwrap(), 0xff);
            let mut chars = Vec::new();
            for _ in 0..tcp.read_u16().await.unwrap() {
                chars.push(tcp.read_u16().await.unwrap());
            }
            let status = String::from_utf16(&chars).unwrap();
            assert!(status.contains("A Minecraft Server"));
            assert_eq!(status.contains("26.3"), ping.len() == 2);
        }
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(&[
            8, 0, 0x89, 6, 1, b'x', 0x63, 0xdd, 1, 1, 0, 9, 1, 0, 1, 2, 3, 4, 5, 6, 7,
        ])
        .await
        .unwrap();
        let mut b = Vec::new();
        tcp.read_to_end(&mut b).await.unwrap();
        assert!(b.ends_with(&[9, 1, 0, 1, 2, 3, 4, 5, 6, 7]));
        assert!(String::from_utf8_lossy(&b).contains("\"protocol\":777"));
    };
    timeout(LIMIT, async {
        tokio::select! {
            r = listener.accept() => panic!("unexpected status accept: {:?}",r.err()),
            () = probe => {}
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xmc_wrong_password_texture_and_protocol_mismatch() {
    let cfg = XMC.clone();
    timeout(LIMIT, async {
        for fault in 0..4 {
            let mut client = cfg.clone();
            match fault {
                0 => client.password.push('x'),
                1 => client.profiles[0].textures_value.push('x'),
                2 => client.protocol_version = 768,
                _ => client.profiles[0].uuid[0] ^= 0x80,
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (a, (b, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            )
            .unwrap();
            let c = memory(true, vec![TypedMessage::pack(&client)])
                .finalmask
                .tcp_chain()
                .unwrap();
            let s = memory(true, vec![TypedMessage::pack(&cfg)])
                .finalmask
                .tcp_chain()
                .unwrap();
            let (r, _) = tokio::join!(c.wrap_client(Box::new(a), None), s.wrap_server(Box::new(b)));
            assert!(r.is_err());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xmc_close_flushes_and_cancel_interrupts_startup() {
    let registry = TransportRegistry::new();
    let cfg = XMC.clone();
    timeout(LIMIT, async {
        let mut listener = registry
            .listen(listen(true, vec![TypedMessage::pack(&cfg)]))
            .await
            .unwrap();
        let addr = ip(listener.local_addr());
        let (mut client, mut server) = tokio::try_join!(
            registry.dial(dial(true, addr, vec![TypedMessage::pack(&cfg)])),
            listener.accept()
        )
        .unwrap();
        client.write_all(b"last tick").await.unwrap();
        drop(client);
        let mut b = Vec::new();
        server.read_to_end(&mut b).await.unwrap();
        assert_eq!(b, b"last tick");

        let mut slow = cfg.clone();
        slow.no_padding = false;
        slow.paddings.push(XmcPadding {
            direction: 1,
            length_min: 15,
            length_max: 15,
            delay_min: 60000,
            delay_max: 60000,
        });
        let ctx = dial(true, addr, vec![TypedMessage::pack(&slow)]);
        let cancel = ctx.cancel.clone();
        let dial = registry.dial(ctx);
        tokio::pin!(dial);
        let mut peer = tokio::select! {
            b=listener.accept() => b.unwrap(),
            _=&mut dial => panic!("startup delay skipped")
        };
        cancel.cancel();
        assert!(matches!(
            dial.await,
            Err(xrustcore_transport::TransportError::Cancelled)
        ));
        // Cancelling the handshake aborts the TCP connection: the peer may
        // observe an orderly EOF or a reset if unread handshake bytes remain.
        match peer.read(&mut [0; 1]).await {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("unexpected peer result after cancel: {other:?}"),
        }
    })
    .await
    .unwrap();
}
