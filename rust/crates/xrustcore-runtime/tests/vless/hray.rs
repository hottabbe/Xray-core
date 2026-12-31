use std::io;

use xrustcore_proxy::vless::{RequestHeader, decode_request_header};
use xrustcore_util::PlatformEnv;

use super::*;

const WARM: &str = "hray-telegram-warm";

pub(super) async fn request(peer: &mut (impl AsyncRead + Unpin)) -> RequestHeader {
    let mut bytes = vec![0; 18];
    peer.read_exact(&mut bytes).await.unwrap();
    // Read through the address type, then the IPv4 or domain in these tests.
    let header = 18 + usize::from(bytes[17]) + 4;
    bytes.resize(header, 0);
    peer.read_exact(&mut bytes[18..]).await.unwrap();
    let address_len = if bytes[header - 1] == 2 {
        let length = peer.read_u8().await.unwrap();
        bytes.push(length);
        usize::from(length)
    } else {
        assert_eq!(bytes[header - 1], 1);
        4
    };
    let start = bytes.len();
    bytes.resize(start + address_len, 0);
    peer.read_exact(&mut bytes[start..]).await.unwrap();
    decode_request_header(&bytes).unwrap().0
}

#[tokio::test]
async fn hray_lazy_drops_empty_flows_and_dials_silent_clients_after_peek() {
    timeout(LIMIT, async {
        let server = listener().await;
        let remote = server.local_addr().unwrap();
        let target: Destination = "127.0.0.1:12345".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("error.log");
        let runtime = runtime(json!({
            "log": {"error": log, "loglevel": "debug"},
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [outbound(remote)],
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (mut abandoned, status) = socks_dial(proxy, target.clone()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        abandoned.shutdown().await.unwrap();
        expect_tunnel_closed(abandoned).await;
        assert!(
            timeout(Duration::from_millis(130), server.accept())
                .await
                .is_err()
        );

        let (mut idle, status) = socks_dial(proxy, target.clone()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        assert!(
            timeout(Duration::from_millis(45), server.accept())
                .await
                .is_err()
        );
        let (mut carrier, _) = timeout(Duration::from_millis(250), server.accept())
            .await
            .unwrap()
            .unwrap();
        // The second wait happens after transport dial and before the request.
        assert!(
            timeout(Duration::from_millis(75), carrier.read_u8())
                .await
                .is_err()
        );
        assert_eq!(request(&mut carrier).await.destination, target);
        carrier.write_all(b"\0\0banner").await.unwrap();
        idle.read_exact(&mut [0; 6]).await.unwrap();
        runtime.shutdown().await.unwrap();
        expect_tunnel_closed(carrier).await;
        let log = std::fs::read_to_string(log).unwrap();
        assert!(log.contains("hray.lazy.skip"), "{log}");
        assert!(
            log.lines()
                .any(|line| line.contains("hray.flow") && flow_counts(line, 6, 0)),
            "{log}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hray_client_first_preserves_sniffed_prefix_and_reports_exact_plain_bytes() {
    timeout(LIMIT, async {
        let server = listener().await;
        let remote = server.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("error.log");
        let mut socks = inbound("socks", "socks");
        socks["sniffing"] = json!({"enabled":true, "destOverride":["http"], "routeOnly":true});
        let runtime = runtime(json!({
            "log": {"error": log, "loglevel": "debug"},
            "inbounds": [socks],
            "outbounds": [{"protocol": "blackhole"}, outbound(remote)],
            "routing": {"rules":[{"domain":["full:route.test"], "outboundTag":"tunnel"}]},
        }));
        runtime.start().await.unwrap();
        let target: Destination = "not-logged.test:12345".parse().unwrap();
        let mut input = b"POST / HTTP/1.1\r\nHost: route.test\r\n\r\n".to_vec();
        input.extend(vec![b'x'; 150_000]);
        let client = async {
            let (mut socket, status) =
                socks_dial(runtime.local_addrs()[0].addr, target.clone()).await;
            assert_eq!(status, Socks5ReplyCode::Success);
            socket.write_all(&input[..25]).await.unwrap();
            assert!(
                timeout(Duration::from_millis(20), socket.read_u8())
                    .await
                    .is_err()
            );
            socket.write_all(&input[25..]).await.unwrap();
            socket.shutdown().await.unwrap();
            let mut answer = Vec::new();
            socket.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, b"answer");
        };
        let peer = async {
            let (mut carrier, _) = server.accept().await.unwrap();
            assert_eq!(request(&mut carrier).await.destination, target);
            let mut received = Vec::new();
            carrier.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, input);
            // Like Go, don't send any response header before the uplink.
            carrier.write_all(b"\0\0answer").await.unwrap();
            carrier.shutdown().await.unwrap();
        };
        tokio::join!(client, peer);
        runtime.shutdown().await.unwrap();
        let log = std::fs::read_to_string(log).unwrap();
        let flow = log.lines().find(|line| line.contains("hray.flow")).unwrap();
        assert!(
            flow.contains(&format!(
                "target=tcp:<domain>:12345 via=tcp:{remote} dur_ms="
            )),
            "{flow}"
        );
        assert!(flow_counts(flow, 6, input.len()), "{flow}");
        assert_tcp_info(flow);
        assert!(log.contains("hray.lazy.hit"), "{log}");
    })
    .await
    .unwrap();
}

pub(super) fn flow_counts(line: &str, rx: usize, tx: usize) -> bool {
    let counts = format!(" rx={rx} tx={tx}");
    line.split_once(&counts)
        .is_some_and(|(_, tail)| tail.is_empty() || tail.starts_with(' '))
}

pub(super) fn assert_tcp_info(line: &str) {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        for field in [
            "rtt_us",
            "rttvar_us",
            "min_rtt_us",
            "retrans",
            "retrans_bytes",
            "lost",
            "cwnd",
            "mss",
            "delivery_bps",
        ] {
            let value = line
                .split_whitespace()
                .find_map(|part| part.strip_prefix(&format!("{field}=")))
                .unwrap_or_else(|| panic!("missing {field}: {line}"))
                .parse::<u64>()
                .unwrap();
            if matches!(field, "rtt_us" | "cwnd" | "mss") {
                assert!(value > 0, "{line}");
            }
        }
    } else {
        assert!(!line.contains("rtt_us="), "{line}");
    }
}

#[tokio::test]
async fn hray_warm_is_outbound_tagged_and_consumed_once_with_optional_refill() {
    timeout(LIMIT, async {
        for refill in [false, true] {
            let warm = listener().await;
            let cold = listener().await;
            let mut warmed = outbound(warm.local_addr().unwrap());
            warmed["tag"] = json!(WARM);
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("error.log");
            let built = build_config_with_env(&ConfigValue::Json(json!({
                "log": {"error": log, "loglevel": "debug"},
                "inbounds": [inbound(WARM, "socks")],
                "outbounds": [warmed, outbound(cold.local_addr().unwrap())],
            })))
            .unwrap();
            let env: PlatformEnv = [
                ("HRAY_WARM_REFILL", "true"),
                (
                    "xray.hray.warm.refill",
                    if refill { "true" } else { "false" },
                ),
            ]
            .into_iter()
            .collect();
            let runtime = Runtime::from_proto_with_env(&built.config, &env).unwrap();
            assert!(
                timeout(Duration::from_millis(20), warm.accept())
                    .await
                    .is_err()
            );
            runtime.start().await.unwrap();
            let mut peers = Vec::new();
            for _ in 0..3 {
                peers.push(warm.accept().await.unwrap().0);
            }
            assert!(
                timeout(Duration::from_millis(30), cold.accept())
                    .await
                    .is_err()
            );
            assert!(
                timeout(Duration::from_millis(20), warm.accept())
                    .await
                    .is_err()
            );
            for peer in &peers {
                assert_eq!(
                    peer.try_read(&mut [0]).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }

            let proxy = runtime.local_addrs()[0].addr;
            let target: Destination = "127.0.0.1:42".parse().unwrap();
            let (mut abandoned, status) = socks_dial(proxy, target.clone()).await;
            assert_eq!(status, Socks5ReplyCode::Success);
            abandoned.shutdown().await.unwrap();
            expect_tunnel_closed(abandoned).await;

            let (mut client, status) = socks_dial(proxy, target.clone()).await;
            assert_eq!(status, Socks5ReplyCode::Success);
            client.write_all(b"first").await.unwrap();
            // Any of the original sockets may have completed dial first.
            let (readable, index, remaining) = futures_util::future::select_all(
                peers.iter().map(|peer| Box::pin(peer.readable())),
            )
            .await;
            drop(remaining);
            readable.unwrap();
            let peer = &mut peers[index];
            assert_eq!(request(peer).await.destination, target);
            let mut first = [0; 5];
            peer.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"first");
            peer.write_all(b"\0\0OK").await.unwrap();
            assert_eq!(client.read_u16().await.unwrap(), u16::from_be_bytes(*b"OK"));
            if refill {
                peers.push(warm.accept().await.unwrap().0);
            }
            assert!(
                timeout(Duration::from_millis(40), warm.accept())
                    .await
                    .is_err()
            );
            runtime.shutdown().await.unwrap();
            for peer in peers {
                expect_tunnel_closed(peer).await;
            }
            let output = std::fs::read_to_string(log).unwrap();
            assert!(output.contains("hray.warm.hit"), "{output}");
            assert_eq!(output.contains("hray.warm.refill"), refill, "{output}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hray_warm_excludes_encryption_testpre_and_reverse() {
    timeout(LIMIT, async {
        let remote = listener().await;
        let mut tunnel = outbound(remote.local_addr().unwrap());
        tunnel["tag"] = json!(WARM);
        tunnel["settings"]["encryption"] = json!(encryption::settings(
            "native",
            "1rtt",
            encryption::PUBLIC_KEY
        ));
        let encrypted = runtime(json!({"outbounds": [tunnel]}));
        encrypted.start().await.unwrap();
        assert!(
            timeout(Duration::from_millis(150), remote.accept())
                .await
                .is_err()
        );
        encrypted.shutdown().await.unwrap();

        tunnel["settings"]["encryption"] = json!("none");
        tunnel["settings"]["testpre"] = json!(1);
        let preconnect = runtime(json!({"outbounds": [tunnel]}));
        preconnect.start().await.unwrap();
        assert!(
            timeout(Duration::from_millis(150), remote.accept())
                .await
                .is_err()
        );
        preconnect.shutdown().await.unwrap();
        tunnel["settings"]
            .as_object_mut()
            .unwrap()
            .remove("multiplex");
        tunnel["settings"]["reverse"] = json!({"tag": "bridge"});
        let reverse = runtime(json!({"outbounds": [tunnel]}));
        reverse.start().await.unwrap();
        let (mut carrier, _) = remote.accept().await.unwrap();
        let mut header = [0; 19];
        carrier.read_exact(&mut header).await.unwrap();
        assert_eq!(
            decode_request_header(&header).unwrap().0.command,
            xrustcore_proxy::vless::RequestCommand::Rvs
        );
        assert!(
            timeout(Duration::from_millis(150), remote.accept())
                .await
                .is_err()
        );
        reverse.shutdown().await.unwrap();
        expect_tunnel_closed(carrier).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn testpre_starts_on_demand_and_refills_used_slots() {
    timeout(LIMIT, async {
        let remote = listener().await;
        let mut tunnel = outbound(remote.local_addr().unwrap());
        tunnel["tag"] = json!(WARM);
        tunnel["settings"]["testpre"] = json!(2);
        let runtime = runtime(json!({
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [tunnel],
        }));
        runtime.start().await.unwrap();
        let socks = runtime.local_addrs()[0].addr;
        let target: Destination = "127.0.0.1:12345".parse().unwrap();
        let (mut abandoned, _) = socks_dial(socks, target.clone()).await;
        abandoned.shutdown().await.unwrap();
        expect_tunnel_closed(abandoned).await;
        assert!(
            timeout(Duration::from_millis(125), remote.accept())
                .await
                .is_err()
        );

        let (mut client, _) = socks_dial(socks, target.clone()).await;
        client.write_all(b"first").await.unwrap();
        let (mut a, _) = remote.accept().await.unwrap();
        let (mut b, _) = remote.accept().await.unwrap();
        let (used, got) = tokio::select! {
            got = request(&mut a) => (&mut a, got),
            got = request(&mut b) => (&mut b, got),
        };
        assert_eq!(got.destination, target);
        let mut data = [0; 5];
        used.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"first");
        used.write_all(b"\0\0OK").await.unwrap();
        assert_eq!(client.read_u16().await.unwrap(), u16::from_be_bytes(*b"OK"));
        let (replacement, _) = remote.accept().await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), remote.accept())
                .await
                .is_err()
        );
        runtime.shutdown().await.unwrap();
        for stream in [a, b, replacement] {
            expect_tunnel_closed(stream).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn testpre_accepts_uint32_max() {
    let remote = listener().await;
    let mut tunnel = outbound(remote.local_addr().unwrap());
    tunnel["settings"]["testpre"] = json!(u32::MAX);
    let runtime = runtime(json!({
        "inbounds": [inbound("socks", "socks")],
        "outbounds": [tunnel],
    }));
    runtime.start().await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), remote.accept())
            .await
            .is_err()
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn testpre_rust_client_to_go_server() {
    timeout(Duration::from_secs(30), async {
        let reservation = listener().await;
        let remote = reservation.local_addr().unwrap();
        let mut incoming = inbound("incoming", "vless");
        incoming["port"] = json!(remote.port());
        drop(reservation);
        let mut go = super::vision::go_xray(
            json!({
                "inbounds": [incoming],
                "outbounds": [{"protocol": "freedom", "settings": {
                    "firewall": [{"action": "allow", "ip": ["127.0.0.1/32"]}]
                }}]
            }),
            remote,
        )
        .await;

        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(echo(origin, 2));
        let mut tunnel = outbound(remote);
        tunnel["settings"]["testpre"] = json!(2);
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("error.log");
        let runtime = runtime(json!({
            "log": {"error": log, "loglevel": "info"},
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [tunnel],
        }));
        runtime.start().await.unwrap();
        for _ in 0..2 {
            let (mut client, status) =
                socks_dial(runtime.local_addrs()[0].addr, target.clone()).await;
            assert_eq!(status, Socks5ReplyCode::Success);
            client.write_all(b"preconnected").await.unwrap();
            let mut answer = [0; 12];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"preconnected");
            client.shutdown().await.unwrap();
        }
        echo.await.unwrap();
        runtime.shutdown().await.unwrap();
        go.kill().await.unwrap();
        let output = std::fs::read_to_string(log).unwrap();
        let flows = output
            .lines()
            .filter(|line| line.contains("hray.flow"))
            .collect::<Vec<_>>();
        assert_eq!(flows.len(), 2, "{output}");
        for flow in flows {
            assert_tcp_info(flow);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hray_warm_dynamic_outbound_starts_and_removal_closes_idle_sockets() {
    use xrustcore_api::{
        ApiClient,
        handler::{AddOutboundRequest, RemoveOutboundRequest},
    };
    timeout(LIMIT, async {
        let server = listener().await;
        let runtime = runtime(json!({
            "api": {"tag": "api", "listen": "127.0.0.1:0", "services": ["HandlerService"]},
            "outbounds": [{"protocol": "blackhole"}],
        }));
        runtime.start().await.unwrap();
        let mut api = ApiClient::connect(&runtime.api_addrs()[0].to_string(), LIMIT)
            .await
            .unwrap();
        let mut tunnel = outbound(server.local_addr().unwrap());
        tunnel["tag"] = json!(WARM);
        let built =
            build_config_with_env(&ConfigValue::Json(json!({"outbounds": [tunnel]}))).unwrap();
        api.handler
            .add_outbound(AddOutboundRequest {
                outbound: built.config.outbound.into_iter().next(),
            })
            .await
            .unwrap();
        let mut idle = Vec::new();
        for _ in 0..3 {
            idle.push(server.accept().await.unwrap().0);
        }
        api.handler
            .remove_outbound(RemoveOutboundRequest { tag: WARM.into() })
            .await
            .unwrap();
        for peer in idle {
            expect_tunnel_closed(peer).await;
        }
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hray_warm_websocket_upgrades_without_waiting_for_early_data() {
    timeout(LIMIT, async {
        let mut server = TransportRegistry::new()
            .listen(ListenContext::new(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(
                    upgrade_proto("ws", "warm", NAME, "vless")
                        .try_into()
                        .unwrap(),
                ),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let StreamAddr::Ip(address) = server.local_addr() else {
            panic!("expected IP listener")
        };
        let mut tunnel = outbound(*address);
        tunnel["tag"] = json!(WARM);
        tunnel["streamSettings"] = upgrade_json("ws", "warm?ed=1024", NAME);
        let runtime = runtime(json!({"outbounds": [tunnel]}));
        runtime.start().await.unwrap();
        let mut idle = Vec::new();
        for _ in 0..3 {
            idle.push(server.accept().await.unwrap());
        }
        for peer in &mut idle {
            assert!(
                timeout(Duration::from_millis(20), peer.read_u8())
                    .await
                    .is_err()
            );
        }
        runtime.shutdown().await.unwrap();
        for mut peer in idle {
            match peer.read(&mut [0]).await {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::InvalidData
                    ) => {}
                result => panic!("expected closed WebSocket, got {result:?}"),
            }
        }
        server.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hray_native_mux_opens_without_peeking_at_client_payload() {
    timeout(LIMIT, async {
        let remote = listener().await;
        let mut tunnel = outbound(remote.local_addr().unwrap());
        tunnel["settings"]["multiplex"]["maxInnerConns"] = json!(4);
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("error.log");
        let runtime = runtime(json!({
            "log": {"error": log, "loglevel": "debug"},
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [tunnel],
        }));
        runtime.start().await.unwrap();
        let client = socks_dial(
            runtime.local_addrs()[0].addr,
            "127.0.0.1:1345".parse().unwrap(),
        );
        let server = async {
            let (mut carrier, _) = remote.accept().await.unwrap();
            let mut header = [0; 19];
            carrier.read_exact(&mut header).await.unwrap();
            assert_eq!(
                decode_request_header(&header).unwrap().0.command,
                xrustcore_proxy::vless::RequestCommand::Mux
            );
            carrier
        };
        let ((client, response), _carrier) = tokio::join!(client, server);
        assert_eq!(response, Socks5ReplyCode::Success);
        drop(client);
        runtime.shutdown().await.unwrap();
        assert!(!std::fs::read_to_string(log).unwrap().contains("hray.lazy."));
    })
    .await
    .unwrap();
}
