use tokio::net::UdpSocket;
use xrustcore_mux::{FrameMetadata, FrameOption, MAX_XUDP_PAYLOAD, SessionStatus, encode_frame};
use xrustcore_proxy::vless::{Addons, RequestCommand, RequestHeader, encode_request_header};

use super::{
    AsyncReadExt, AsyncWriteExt, Destination, ID, LIMIT, TcpStream, VlessClientConfig,
    connect_vless_mux, identity, inbound, json, runtime, timeout, tls_dial, tls_server,
};

#[tokio::test]
async fn tls_inbound_xudp_routes_target_changes_and_transfers_associations() {
    timeout(LIMIT, async {
        let key = identity();
        let mut vless = inbound("secure", "vless");
        vless["streamSettings"] = tls_server(&key);
        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = v4.local_addr().unwrap();
        let domain: Destination = format!("udp:loopback.test:{}", addr.port()).parse().unwrap();
        let literal: Destination = format!("udp:{addr}").parse().unwrap();
        let v6 = UdpSocket::bind("[::1]:0").await.ok();
        let config = runtime(json!({
            "inbounds":[vless],
            "dns":{"hosts":{"loopback.test":"127.0.0.1"}},
            "outbounds":[{"tag":"deny","protocol":"blackhole"},
                         {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIP"}}],
            "routing":{"domainStrategy":"IPOnDemand","rules":[
                {"inboundTag":["secure"],"network":"udp","ip":["127.0.0.1","::1"],"outboundTag":"direct"}
            ]}
        }));
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        let client = VlessClientConfig::new(ID.parse().unwrap());
        let first = connect_vless_mux(tls_dial(proxy, &key).await.unwrap(), &client).await.unwrap();
        let second = connect_vless_mux(tls_dial(proxy, &key).await.unwrap(), &client).await.unwrap();
        // A nonzero GlobalID creates a shared association in the runtime
        // manager. A second carrier with the same GlobalID transfers the
        // association (Go XUDPManager rebind): the old session gets End(Error)
        // and the UDP socket/source address is preserved across carriers.
        let id = *b"unknown!";
        let a = first.open_udp_session_with_global_id(domain.clone(), id).await.unwrap();
        let b = second.open_udp_session_with_global_id(domain.clone(), id).await.unwrap();
        let exchange = async |flow: &xrustcore_mux::MuxUdpSocket, echo: &UdpSocket, dest: Destination, payload: &[u8]| {
            flow.send_to(dest, payload).await.unwrap();
            let mut buf = [0; 32];
            let (size, from) = echo.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..size], payload);
            echo.send_to(&buf[..size], from).await.unwrap();
            let (src, body) = flow.recv_packet().await.unwrap().unwrap();
            assert_eq!(src, format!("udp:{}", echo.local_addr().unwrap()).parse().unwrap());
            assert_eq!(body, payload);
            from
        };
        let first_source = exchange(&a, &v4, domain.clone(), b"first").await;
        assert_eq!(
            first_source,
            exchange(&b, &v4, domain.clone(), b"second client").await,
            "same GlobalID must preserve the association UDP source across carriers"
        );
        let old_result = timeout(LIMIT, a.recv_packet()).await.unwrap();
        assert!(matches!(old_result, Err(xrustcore_mux::MuxSessionError::Io(_))));
        let switched = exchange(&b, &v4, literal, b"changed target").await;
        assert_ne!(first_source, switched);
        if let Some(v6) = &v6 {
            exchange(&b, v6, format!("udp:{}", v6.local_addr().unwrap()).parse().unwrap(), b"IPv6").await;
        }
        assert_eq!(exchange(&b, &v4, domain.clone(), b"back to hostname").await, first_source);
        // A different GlobalID on another carrier stays isolated.
        let other = first
            .open_udp_session_with_global_id(domain.clone(), *b"isolated")
            .await
            .unwrap();
        let other_source = exchange(&other, &v4, domain.clone(), b"other association").await;
        assert_ne!(other_source, first_source);
        assert_eq!(exchange(&b, &v4, domain.clone(), b"still mine").await, first_source);
        other.shutdown().await.unwrap();
        // Gracefully detach, then rebind the same association on the first
        // carrier: the underlying UDP source port is preserved.
        b.shutdown().await.unwrap();
        let rebound = first.open_udp_session_with_global_id(domain.clone(), id).await.unwrap();
        assert_eq!(exchange(&rebound, &v4, domain, b"rebound").await, first_source);
        config.shutdown().await.unwrap();
        assert!(rebound.recv_packet().await.unwrap_or_default().is_none());
        assert!(b.recv_packet().await.unwrap_or_default().is_none());
    }).await.unwrap();
}

#[tokio::test]
async fn remove_user_closes_vision_and_udp_carriers_for_that_account() {
    use super::{OTHER_ID, listener};
    use std::{io::ErrorKind, time::Duration};
    use xrustcore_api::{
        ApiClient,
        handler::{AddUserOperation, AlterInboundRequest, RemoveUserOperation},
        tonic::Code,
    };
    use xrustcore_proto::{
        TypedMessage,
        xray::{common::protocol::User, proxy::vless},
    };
    use xrustcore_proxy::vless::{connect_vless_udp, connect_vless_with_flow};

    timeout(LIMIT, async {
        let key = identity();
        let mut vless = inbound("secure", "vless");
        vless["streamSettings"] = tls_server(&key);
        vless["streamSettings"]["tlsSettings"]["minVersion"] = json!("1.3");
        vless["streamSettings"]["tlsSettings"]["maxVersion"] = json!("1.3");
        vless["settings"]["clients"][0]["flow"] = json!("xtls-rprx-vision");
        let config = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService"]},
            "inbounds":[vless],
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        let mut api = ApiClient::connect(&config.api_addrs()[0].to_string(), LIMIT)
            .await
            .unwrap();
        let add = AlterInboundRequest {
            tag: "secure".into(),
            operation: Some(TypedMessage::pack(&AddUserOperation {
                user: Some(User {
                    email: "PRIMARY".into(),
                    account: Some(TypedMessage::pack(&vless::Account {
                        id: ID.into(),
                        flow: "xtls-rprx-vision".into(),
                        ..Default::default()
                    })),
                    ..Default::default()
                }),
            })),
        };
        assert_eq!(
            api.handler
                .alter_inbound(add.clone())
                .await
                .unwrap_err()
                .code(),
            Code::AlreadyExists
        );

        let vision = VlessClientConfig::new(ID.parse().unwrap()).with_flow("xtls-rprx-vision");
        let plain = VlessClientConfig::new(ID.parse().unwrap());
        let other = VlessClientConfig::new(OTHER_ID.parse().unwrap());
        let origin = listener().await;
        let tcp: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mut active =
            connect_vless_with_flow(tls_dial(proxy, &key).await.unwrap(), &vision, tcp)
                .await
                .unwrap();
        active.write_all(b"hello").await.unwrap();
        let (mut upstream, _) = origin.accept().await.unwrap();
        let mut hello = [0; 5];
        upstream.read_exact(&mut hello).await.unwrap();
        upstream.write_all(&hello).await.unwrap();
        active.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target: Destination = format!("udp:{}", echo.local_addr().unwrap())
            .parse()
            .unwrap();
        let mut udp =
            connect_vless_udp(tls_dial(proxy, &key).await.unwrap(), &plain, target.clone())
                .await
                .unwrap();
        let mux = connect_vless_mux(tls_dial(proxy, &key).await.unwrap(), &vision)
            .await
            .unwrap();
        let other_mux = connect_vless_mux(tls_dial(proxy, &key).await.unwrap(), &other)
            .await
            .unwrap();
        let global = *b"revoking";
        let mut packet = [0; 16];
        udp.send_packet(b"plain UDP").await.unwrap();
        let (size, from) = echo.recv_from(&mut packet).await.unwrap();
        echo.send_to(&packet[..size], from).await.unwrap();
        assert_eq!(udp.recv_packet().await.unwrap(), b"plain UDP");

        let exchange = async |flow: &xrustcore_mux::MuxUdpSocket, body: &[u8]| {
            flow.send_to(target.clone(), body).await.unwrap();
            let mut packet = [0; 16];
            let (size, from) = echo.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..size], body);
            echo.send_to(&packet[..size], from).await.unwrap();
            assert_eq!(flow.recv_packet().await.unwrap().unwrap().1, body);
            from
        };
        let xudp = mux
            .open_udp_session_with_global_id(target.clone(), global)
            .await
            .unwrap();
        exchange(&xudp, b"vision XUDP").await;
        let unaffected = other_mux
            .open_udp_session_with_global_id(target.clone(), global)
            .await
            .unwrap();
        let unaffected_peer = exchange(&unaffected, b"other XUDP").await;

        api.handler
            .alter_inbound(AlterInboundRequest {
                tag: "secure".into(),
                operation: Some(TypedMessage::pack(&RemoveUserOperation {
                    email: "PRIMARY".into(),
                })),
            })
            .await
            .unwrap();
        // Re-add while the old carriers are still held by the client.
        api.handler.alter_inbound(add).await.unwrap();
        let budget = Duration::from_secs(2);
        let closed = timeout(budget, active.read(&mut [0])).await.unwrap();
        assert!(
            matches!(closed, Ok(0))
                || closed.is_err_and(|error| matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ))
        );
        assert_eq!(
            timeout(budget, upstream.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(timeout(budget, udp.recv_packet()).await.unwrap().is_err());
        assert!(
            timeout(budget, xudp.recv_packet())
                .await
                .unwrap()
                .unwrap_or_default()
                .is_none()
        );
        assert_eq!(exchange(&unaffected, b"still open").await, unaffected_peer);

        let fresh = connect_vless_mux(tls_dial(proxy, &key).await.unwrap(), &vision)
            .await
            .unwrap();
        let new_flow = fresh
            .open_udp_session_with_global_id(target.clone(), global)
            .await
            .unwrap();
        exchange(&new_flow, b"fresh XUDP").await;
        assert_eq!(
            exchange(&unaffected, b"still separate").await,
            unaffected_peer
        );
        config.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn oversized_and_malformed_udp_frames_do_not_panic_runtime() {
    timeout(LIMIT, async {
        let config = runtime(json!({
            "inbounds":[inbound("incoming", "vless")],
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target: Destination = format!("udp:{}", echo.local_addr().unwrap())
            .parse()
            .unwrap();
        let mut carrier = TcpStream::connect(proxy).await.unwrap();
        let mut wire = Vec::new();
        encode_request_header(
            &RequestHeader {
                version: 0,
                uuid: ID.parse().unwrap(),
                addons: Addons::default(),
                command: RequestCommand::Mux,
                destination: "v1.mux.cool:0".parse().unwrap(),
            },
            &mut wire,
        )
        .unwrap();
        encode_frame(
            &FrameMetadata {
                session_id: 1,
                status: SessionStatus::New,
                option: FrameOption::DATA,
                target: Some(target.clone()),
                global_id: Some(*b"oversize"),
                endpoints: None,
            },
            Some(&vec![1; MAX_XUDP_PAYLOAD + 1]),
            &mut wire,
        )
        .unwrap();
        carrier.write_all(&wire).await.unwrap();
        let mut reply = [0; 8];
        carrier.read_exact(&mut reply).await.unwrap();
        // VLESS response then mux End(Error) for the oversized datagram.
        assert_eq!(reply, [0, 0, 0, 4, 0, 1, 3, 2]);
        carrier.write_all(&[0, 4, 0, 1, 0xff, 1]).await.unwrap();
        assert_eq!(carrier.read(&mut [0]).await.unwrap(), 0);

        let client = VlessClientConfig::new(ID.parse().unwrap());
        let mux = connect_vless_mux(TcpStream::connect(proxy).await.unwrap(), &client)
            .await
            .unwrap();
        let flow = mux.open_udp_session(target.clone()).await.unwrap();
        flow.send_to(target, b"healthy").await.unwrap();
        let mut buf = [0; 32];
        let (size, peer) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..size], peer).await.unwrap();
        assert_eq!(flow.recv_packet().await.unwrap().unwrap().1, b"healthy");
        config.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_association_reuses_one_vless_xudp_link_for_multiple_targets() {
    use super::{listener, outbound};
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use xrustcore_proxy::socks::{
        Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, decode_udp_packet,
        encode_request, encode_udp_packet,
    };

    timeout(LIMIT, async {
        let remote = runtime(json!({
            "inbounds": [inbound("remote", "vless")],
            "outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
        }));
        remote.start().await.unwrap();
        let remote_addr = remote.local_addrs()[0].addr;

        let tap = listener().await;
        let tap_addr = tap.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let tap_accepts = Arc::clone(&accepts);
        let tap_task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = tap.accept().await else {
                    break;
                };
                tap_accepts.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut remote) = TcpStream::connect(remote_addr).await else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
                });
            }
        });

        let mut socks_in = inbound("socks", "socks");
        socks_in["settings"] = json!({"udp": true});
        let mut tunnel = outbound(tap_addr);
        tunnel["settings"]["multiplex"] = json!({"hrayNoUdpMux": true});
        let local = runtime(json!({
            "inbounds": [socks_in],
            "outbounds": [{"protocol": "blackhole"}, tunnel],
            "routing": {"rules": [{
                "inboundTag": ["socks"], "network": "udp", "outboundTag": "tunnel"
            }]}
        }));
        local.start().await.unwrap();
        let proxy = local.local_addrs()[0].addr;

        let echo1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target1: Destination = format!("udp:{}", echo1.local_addr().unwrap())
            .parse()
            .unwrap();
        let target2: Destination = format!("udp:{}", echo2.local_addr().unwrap())
            .parse()
            .unwrap();
        let echoes = tokio::spawn(async move {
            let mut buffer1 = [0u8; 2048];
            let mut buffer2 = [0u8; 2048];
            loop {
                tokio::select! {
                    result = echo1.recv_from(&mut buffer1) => {
                        let Ok((size, peer)) = result else { break };
                        let _ = echo1.send_to(&buffer1[..size], peer).await;
                    }
                    result = echo2.recv_from(&mut buffer2) => {
                        let Ok((size, peer)) = result else { break };
                        let _ = echo2.send_to(&buffer2[..size], peer).await;
                    }
                }
            }
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let mut control = TcpStream::connect(proxy).await.unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0u8; 2];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut request = Vec::new();
        encode_request(
            &SocksRequest {
                command: SocksCommand::UdpAssociate,
                destination: format!("udp:{client_addr}").parse().unwrap(),
            },
            &mut request,
        )
        .unwrap();
        control.write_all(&request).await.unwrap();
        let mut raw_reply = [0u8; 10];
        control.read_exact(&mut raw_reply).await.unwrap();
        let reply = decode_reply(&raw_reply).unwrap().0;
        assert_eq!(reply.code, Socks5ReplyCode::Success);
        let relay: SocketAddr = format!("{}:{}", reply.address, reply.port).parse().unwrap();

        let exchange = async |target: &Destination, payload: &[u8]| {
            let mut wire = Vec::new();
            encode_udp_packet(target, payload, &mut wire).unwrap();
            client.send_to(&wire, relay).await.unwrap();
            let mut buffer = [0u8; 2048];
            let (size, from) = timeout(Duration::from_secs(3), client.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, relay);
            let (source, body) = decode_udp_packet(&buffer[..size]).unwrap();
            assert_eq!(source, *target);
            assert_eq!(body, payload);
        };
        exchange(&target1, b"vless-1").await;
        exchange(&target2, b"vless-2").await;
        exchange(&target1, b"vless-3").await;
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        drop(control);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        tap_task.abort();
        echoes.abort();
    })
    .await
    .unwrap();
}
