use std::{io, sync::Arc, time::Duration};

use tokio::sync::mpsc;
use xrustcore_proto::xray::proxy::vless;
use xrustcore_proxy::{
    DirectConnector,
    vless::{MuxClient, MuxOptions, VlessServerConfig, VlessUser, connect_vless_mux, handle_vless},
};

use super::{
    AsyncReadExt, AsyncWriteExt, ConfigValue, Destination, ID, JoinSet, LIMIT, Runtime, SocketAddr,
    Socks5ReplyCode, TcpStream, TypedMessage, Value, VlessClientConfig, build_config_with_env,
    echo, identity, inbound, json, listener, outbound, round_trip, runtime, socks_dial, timeout,
    tls_dial, tls_server,
};

fn multiplexed(addr: SocketAddr, streams: u32, reuse: u32) -> Value {
    let mut outbound = outbound(addr);
    outbound["settings"]["multiplex"] = json!({
        "maxInnerConns": streams, "maxReuseTimes": reuse, "hrayNoUdpMux": true,
        "xudpProxyUDP443": "allow"
    });
    outbound
}

async fn start_socks(outbound: Value, policy: Value) -> (Runtime, SocketAddr) {
    let runtime = runtime(json!({
        "inbounds": [inbound("socks", "socks")], "outbounds": [outbound],
        "policy": policy
    }));
    runtime.start().await.unwrap();
    let addr = runtime.local_addrs()[0].addr;
    (runtime, addr)
}

async fn socks_stream(proxy: SocketAddr, target: &Destination) -> TcpStream {
    let (stream, status) = socks_dial(proxy, target.clone()).await;
    assert_eq!(status, Socks5ReplyCode::Success);
    stream
}

async fn ping(stream: &mut TcpStream, byte: u8) {
    stream.write_u8(byte).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), byte);
}

#[test]
fn multiplex_limits_and_udp_options_are_validated_in_text_and_protobuf() {
    let config = json!({"outbounds": [outbound("127.0.0.1:9000".parse().unwrap())]});
    for (mux, expected) in [
        (json!({"maxInnerConns": -1}), "non-negative"),
        (json!({"maxReuseTimes": -1}), "non-negative"),
        (json!({"xudpProxyUDP443": "bad"}), "xudpProxyUDP443"),
        (
            json!({"hrayNoUdpMux": true, "xudpMaxInnerConns": 1}),
            "hrayNoUdpMux",
        ),
        (
            json!({"maxInnerConns": 1, "xudpMaxInnerConns": 1}),
            "XUDP pool",
        ),
    ] {
        let mut config = config.clone();
        config["outbounds"][0]["settings"]["multiplex"] = mux;
        let error = Runtime::from_config_value(&ConfigValue::Json(config))
            .err()
            .unwrap();
        assert!(error.to_string().contains(expected), "{error}");
    }

    let mut config = build_config_with_env(&ConfigValue::Json(config))
        .unwrap()
        .config;
    let mut vless: vless::outbound::Config = config.outbound[0]
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    for mux in [
        vless::Multiplex {
            max_inner_conns: -1,
            ..Default::default()
        },
        vless::Multiplex {
            max_reuse_times: -1,
            ..Default::default()
        },
        vless::Multiplex {
            xudp_max_reuse_times: -1,
            ..Default::default()
        },
        vless::Multiplex {
            xudp_proxy_udp443: "bad".into(),
            ..Default::default()
        },
    ] {
        vless.multiplex = Some(mux);
        config.outbound[0].proxy_settings = Some(TypedMessage::pack(&vless));
        assert!(Runtime::from_proto(&config).is_err());
    }
}

#[tokio::test]
async fn cancelled_admission_releases_the_logical_slot() {
    timeout(LIMIT, async {
        let (stream, _unread_peer) = tokio::io::duplex(1);
        let carrier = MuxClient::new(
            stream,
            MuxOptions {
                write_queue_capacity: 1,
                ..MuxOptions::client_default()
            },
        );
        let target: Destination = "127.0.0.1:9".parse().unwrap();
        let _first = carrier.open_stream(target.clone()).await.unwrap();
        let _queued = carrier.open_stream(target.clone()).await.unwrap();
        assert!(
            timeout(Duration::from_millis(20), carrier.open_stream(target))
                .await
                .is_err()
        );
        assert_eq!(carrier.active_streams(), 2);
        carrier.close();
        carrier.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_mux_tls_routes_each_target_and_keeps_carrier_after_errors() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let addr = origin.local_addr().unwrap();
        let target: Destination = addr.to_string().parse().unwrap();
        let blocked = listener().await;
        let held = listener().await;
        let held_addr = held.local_addr().unwrap();
        let refused = listener().await;
        let refused_addr = refused.local_addr().unwrap();
        drop(refused);
        let key = identity();
        let mut incoming = inbound("mux-in", "vless");
        incoming["streamSettings"] = tls_server(&key);
        let runtime = runtime(json!({
            "inbounds": [incoming],
            "outbounds": [{"protocol": "blackhole"}, {"protocol": "freedom", "tag": "allow"}],
            "routing": {"rules": [{
                "inboundTag": ["mux-in"],
                "port": format!("{},{},{}", addr.port(), refused_addr.port(), held_addr.port()),
                "outboundTag": "allow"
            }]}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let connect = || async {
            connect_vless_mux(
                tls_dial(proxy, &key).await.unwrap(),
                &VlessClientConfig::new(ID.parse().unwrap()),
            )
            .await
            .unwrap()
        };
        let carrier = connect().await;
        for rejected in [blocked.local_addr().unwrap(), refused_addr] {
            let mut stream = carrier
                .open_stream(rejected.to_string().parse().unwrap())
                .await
                .unwrap();
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
        }
        let requests = async {
            let (one, two) = tokio::join!(
                carrier.open_stream(target.clone()),
                carrier.open_stream(target.clone()),
            );
            tokio::join!(
                round_trip(one.unwrap(), b"first"),
                round_trip(two.unwrap(), b"second")
            );
        };
        tokio::join!(echo(origin, 2), requests);

        let mut active = carrier
            .open_stream(held_addr.to_string().parse().unwrap())
            .await
            .unwrap();
        let (mut socket, _) = held.accept().await.unwrap();
        runtime.shutdown().await.unwrap();
        assert!(active.read_u8().await.is_err());
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        carrier.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_mux_rejects_malformed_frames_without_stopping_listener() {
    timeout(LIMIT, async {
        let runtime = runtime(json!({
            "inbounds": [inbound("mux-in", "vless")],
            "outbounds": [{"protocol": "freedom"}]
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let mut raw = TcpStream::connect(proxy).await.unwrap();
        write_mux_header(&mut raw, proxy).await;
        raw.write_u16(513).await.unwrap();
        assert_eq!(raw.read(&mut [0]).await.unwrap(), 0);

        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let carrier = connect_vless_mux(
            TcpStream::connect(proxy).await.unwrap(),
            &VlessClientConfig::new(ID.parse().unwrap()),
        )
        .await
        .unwrap();
        let stream = carrier.open_stream(target).await.unwrap();
        tokio::join!(echo(origin, 1), round_trip(stream, b"still accepting"));
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn write_mux_header(raw: &mut TcpStream, proxy: SocketAddr) {
    use xrustcore_proxy::vless::{Addons, RequestCommand, RequestHeader, encode_request_header};
    let mut wire = Vec::new();
    encode_request_header(
        &RequestHeader {
            version: 0,
            uuid: ID.parse().unwrap(),
            addons: Addons::default(),
            command: RequestCommand::Mux,
            destination: proxy.to_string().parse().unwrap(),
        },
        &mut wire,
    )
    .unwrap();
    raw.write_all(&wire).await.unwrap();
    assert_eq!(raw.read_u16().await.unwrap(), 0);
}

#[tokio::test]
async fn outbound_mux_reuses_carrier_until_full_then_replaces_closed_carrier() {
    timeout(LIMIT, async {
        let remote = listener().await;
        let remote_addr = remote.local_addr().unwrap();
        let (accepted, mut carriers) = mpsc::unbounded_channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    result = remote.accept() => {
                        let (stream, _) = result.unwrap();
                        let handle = connections.spawn(async move {
                            let server = VlessServerConfig::new([VlessUser::new(ID.parse().unwrap())]);
                            let _ = handle_vless(stream, Arc::new(DirectConnector::default()), &server).await;
                        });
                        accepted.send(handle).unwrap();
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        let (runtime, proxy) = start_socks(multiplexed(remote_addr, 2, 0), json!({})).await;
        assert!(carriers.try_recv().is_err()); // lazy dial
        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mut echoes = JoinSet::new();
        echoes.spawn(echo(origin, 5));

        let (mut one, mut two) =
            tokio::join!(socks_stream(proxy, &target), socks_stream(proxy, &target));
        tokio::join!(ping(&mut one, 1), ping(&mut two, 2));
        let first = carriers.try_recv().unwrap();
        assert!(carriers.try_recv().is_err());

        let mut three = socks_stream(proxy, &target).await;
        ping(&mut three, 3).await;
        let second = carriers.try_recv().unwrap();
        round_trip(one, b"free a slot").await;
        round_trip(socks_stream(proxy, &target).await, b"reuse slot").await;
        assert!(carriers.try_recv().is_err());

        first.abort();
        second.abort();
        assert!(matches!(two.read(&mut [0]).await, Ok(0) | Err(_)));
        assert!(matches!(three.read(&mut [0]).await, Ok(0) | Err(_)));
        let mut replacement = socks_stream(proxy, &target).await;
        ping(&mut replacement, 5).await;
        assert!(carriers.try_recv().is_ok());
        runtime.shutdown().await.unwrap();
        assert!(matches!(replacement.read(&mut [0]).await, Ok(0) | Err(_)));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_mux_defers_response_and_recovers_from_bad_header_and_timeout() {
    timeout(LIMIT, async {
        let remote = listener().await;
        let (runtime, proxy) = start_socks(
            multiplexed(remote.local_addr().unwrap(), 2, 1),
            json!({"levels": {"1": {"handshake": 1}}}),
        )
        .await;
        let target: Destination = "127.0.0.1:9".parse().unwrap();
        for response in [Some(1u8), None] {
            let (client, remote) = tokio::join!(socks_stream(proxy, &target), remote.accept());
            let mut client = client;
            let (mut remote, _) = remote.unwrap();
            let mut header = [0; 19];
            remote.read_exact(&mut header).await.unwrap();
            assert_eq!(header[18], 3);
            let length = usize::from(remote.read_u16().await.unwrap());
            let mut new = vec![0; length];
            remote.read_exact(&mut new).await.unwrap();
            assert_eq!(new[2], 1); // New arrives before any VLESS response.
            if let Some(version) = response {
                remote.write_u8(version).await.unwrap();
            }
            assert!(matches!(client.read(&mut [0]).await, Ok(0) | Err(_)));
        }
        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let server = async {
            let mut carriers = JoinSet::new();
            for _ in 0..2 {
                let (stream, _) = remote.accept().await.unwrap();
                carriers.spawn(async move {
                    let server = VlessServerConfig::new([VlessUser::new(ID.parse().unwrap())]);
                    handle_vless(stream, Arc::new(DirectConnector::default()), &server)
                        .await
                        .unwrap();
                });
            }
            while let Some(result) = carriers.join_next().await {
                result.unwrap();
            }
        };
        let client = async {
            // Both overlap; maxReuseTimes=1 forces a second physical carrier
            // even though maxInnerConns=2 would otherwise allow reuse.
            let (one, two) =
                tokio::join!(socks_stream(proxy, &target), socks_stream(proxy, &target));
            tokio::join!(round_trip(one, b"recovered"), round_trip(two, b"rotated"));
            runtime.shutdown().await.unwrap();
        };
        tokio::join!(echo(origin, 2), client, server);
    })
    .await
    .unwrap();
}
