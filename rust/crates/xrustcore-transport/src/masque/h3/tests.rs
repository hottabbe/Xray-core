//! A raw Quinn WARP peer. This deliberately does not use MasqueServer:
//! Cloudflare can offer only draft datagrams and no Extended CONNECT.

use super::*;
use crate::masque::{MasqueClient, MasqueConn, warp::tests::Peer};
use quinn::{Endpoint, crypto::rustls::QuicServerConfig};
use std::time::Duration;
use tokio::time::timeout;

struct Tunnel {
    _endpoint: Endpoint,
    _stalled: SendStream,
    control: SendStream,
    send: SendStream,
    recv: RecvStream,
    server: Connection,
    client: MasqueConn,
}

async fn tunnel(draft: bool) -> Tunnel {
    let peer = Peer::new(true);
    let crypto = QuicServerConfig::try_from(peer.server.clone()).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(1u32.into());
    config.transport_config(Arc::new(transport));
    let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let ctx = peer.dial(endpoint.local_addr().unwrap());
    let dial = tokio::spawn(async move { MasqueClient::connect(&ctx).await });
    let server = endpoint.accept().await.unwrap().await.unwrap();
    assert!(server.peer_identity().is_some());
    let mut incoming = server.accept_uni().await.unwrap();
    assert_eq!(
        read_varint_required(&mut incoming).await.unwrap(),
        STREAM_CONTROL
    );
    let (ty, len) = read_frame_header_opt(&mut incoming).await.unwrap().unwrap();
    assert_eq!(ty, FRAME_SETTINGS);
    let settings = read_payload(&mut incoming, len, 8192).await.unwrap();
    assert_eq!(
        settings,
        encode_settings(&[(6, 10 << 20), (0x33, 1), (0x276, 1)]).unwrap()
    );
    // An earlier unidirectional stream with a partial type must not stall
    // delivery of SETTINGS on another stream.
    let mut stalled = server.open_uni().await.unwrap();
    stalled.write_all(&[0x40]).await.unwrap();
    let setting = if draft { 0x276 } else { 0x33 };
    let control = open_control_stream(&server, &[(setting, 1)]).await.unwrap();
    let (mut send, mut recv) = server.accept_bi().await.unwrap();
    let (ty, len) = read_frame_header_opt(&mut recv).await.unwrap().unwrap();
    assert_eq!(ty, FRAME_HEADERS);
    let block = read_payload(&mut recv, len, MAX_REQUEST_HEADERS)
        .await
        .unwrap();
    let request = decode_header_block(&block, MAX_REQUEST_HEADERS).unwrap();
    assert_eq!(request.protocol.as_deref(), Some("cf-connect-ip"));
    assert_eq!(request.authority.as_deref(), Some("cloudflareaccess.com"));
    assert_eq!(request.path.as_deref(), Some("/"));
    assert_eq!(request.headers["capsule-protocol"], "?1");
    let response = encode_header_block(&[(":status", b"205".to_vec())]).unwrap();
    write_frame(&mut send, FRAME_HEADERS, &response)
        .await
        .unwrap();
    let client = dial.await.unwrap().unwrap();
    Tunnel {
        _endpoint: endpoint,
        _stalled: stalled,
        control,
        send,
        recv,
        server,
        client,
    }
}

#[tokio::test]
async fn warp_draft_datagrams_filter_and_stream_reset() {
    timeout(Duration::from_secs(10), async {
        let mut t = tunnel(true).await;
        // Draft skips invalid quarter IDs, other streams, and other contexts.
        for bytes in [&[0xff][..], &[1, 0], &[0, 1]] {
            t.server
                .send_datagram(Bytes::copy_from_slice(bytes))
                .unwrap();
        }
        let mut packet = vec![
            0, 0, 0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 172, 16, 0, 2,
        ];
        t.server
            .send_datagram(Bytes::copy_from_slice(&packet))
            .unwrap();
        let mut buf = [0; 1280];
        let n = t.client.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &packet[2..]);
        packet[14..].rotate_left(4);
        t.client.write_packet(&packet[2..]).await.unwrap();
        let reply = t.server.read_datagram().await.unwrap();
        assert_eq!(&reply[..3], &[0, 0, 0x45]);
        assert_eq!(reply[10], 63);
        assert_eq!(&reply[14..], &packet[14..]);
        // 8-byte type + 8-byte length, fragmented capsule payload.
        t.send
            .write_all(&[0xc0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 1, 3])
            .await
            .unwrap();
        write_frame(&mut t.send, FRAME_DATA, &[0]).await.unwrap();
        assert!(t.client.connectip().routes().await.unwrap().is_empty());
        t.send.reset(0x10cu32.into()).unwrap();
        assert_eq!(
            t.recv.received_reset().await.unwrap(),
            Some(0x10cu32.into())
        );
        assert!(t.client.connectip().is_closed());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn standard_datagram_and_control_errors_close_connection() {
    timeout(Duration::from_secs(10), async {
        for code in [H3_DATAGRAM_ERROR, H3_FRAME_UNEXPECTED, H3_CLOSED_CRITICAL_STREAM, H3_ID_ERROR, H3_STREAM_CREATION_ERROR] {
            let mut t = tunnel(false).await;
            match code {
                H3_DATAGRAM_ERROR => t.server.send_datagram(Bytes::from_static(&[0xff])).unwrap(),
                H3_FRAME_UNEXPECTED => write_frame(&mut t.control, FRAME_SETTINGS, &[]).await.unwrap(),
                H3_CLOSED_CRITICAL_STREAM => t.control.finish().unwrap(),
                H3_ID_ERROR => write_frame(&mut t.control, FRAME_GOAWAY, &[1]).await.unwrap(),
                _ => { let _duplicate = open_control_stream(&t.server, &[]).await.unwrap(); }
            }
            let err = t.server.closed().await;
            assert!(matches!(&err, quinn::ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == code), "wanted {code:x}, got {err:?}");
            t.client.connectip().closed().await;
        }
    }).await.unwrap();
}
