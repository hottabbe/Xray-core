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
                         {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIP"}}],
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
async fn oversized_and_malformed_udp_frames_do_not_panic_runtime() {
    timeout(LIMIT, async {
        let config = runtime(json!({
            "inbounds":[inbound("incoming", "vless")],
            "outbounds":[{"protocol":"freedom"}]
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
