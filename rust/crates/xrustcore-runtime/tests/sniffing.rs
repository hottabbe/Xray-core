use std::time::Duration;

use serde_json::json;
use tokio::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use xrustcore_config::ConfigValue;
use xrustcore_net::Destination;
use xrustcore_proxy::vless::{VlessClientConfig, connect_vless_mux, connect_vless_udp};
use xrustcore_runtime::{
    Runtime,
    sniff::{Detection, Sniffed, sniff_quic, sniff_tcp, sniff_utp},
};

fn detected(protocol: &'static str, domain: Option<&str>) -> Detection {
    Detection::Matched(Sniffed {
        protocol,
        domain: domain.map(str::to_owned),
    })
}

fn quic_vector(name: &str) -> Vec<u8> {
    // Reuse the Go sniffer's wire fixtures rather than copying the captures.
    let go = include_str!("../../../../common/protocol/quic/sniff_test.go");
    let (_, test) = go.split_once(&format!("func {name}(")).unwrap();
    let (_, wire) = test.split_once("hex.DecodeString(\"").unwrap();
    hex(wire.split('"').next().unwrap())
}

fn hex(wire: &str) -> Vec<u8> {
    (0..wire.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&wire[i..i + 2], 16).unwrap())
        .collect()
}

fn tls_vector() -> Vec<u8> {
    let go = include_str!("../../../../common/protocol/tls/sniff_test.go");
    let (_, wire) = go.split_once("input: []byte{").unwrap();
    wire.split('}')
        .next()
        .unwrap()
        .split(',')
        .filter_map(|s| s.trim().strip_prefix("0x"))
        .map(|s| u8::from_str_radix(s, 16).unwrap())
        .collect()
}

#[test]
fn http_host_ports_and_absolute_form() {
    for (wire, domain) in [
        (
            "pOsT / HTTP/1.1\r\nhOsT: M.Example:8080\r\n\r\n",
            "m.example",
        ),
        ("GET http://a.test/ HTTP/1.1\nHost: B.Test\n\n", "b.test"),
        ("GET http://C.TEST:88/path HTTP/1.0\r\n\r\nbody", "c.test"),
        ("GET / HTTP/1.1\r\nHost: [::1]:444\r\n\r\n", "::1"),
    ] {
        assert_eq!(sniff_tcp(wire.as_bytes()), detected("http1", Some(domain)));
    }
    for wire in [
        "GETS / HTTP/1.1\r\nHost: b.test\r\n",
        "GET / HTTP/2.0\r\nHost: b.test\r\n",
        "GET / HTTP/1.1\r\nHost: b.test:abc\r\n",
        "GET / HTTP/1.1\r\nHost: a/b\r\n",
        "GET / HTTP/1.1\r\n\r\nHost: body.test\r\n",
    ] {
        assert_eq!(sniff_tcp(wire.as_bytes()), Detection::NotMatched);
    }
    let mut huge = b"GET / HTTP/1.1\r\nX: ".to_vec();
    huge.resize(8192, b'x');
    assert_eq!(sniff_tcp(&huge), Detection::NotMatched);
    for prefix in [
        b"G".as_slice(),
        b"GET / HTTP/1.1\r\nHo",
        b"GET / HTTP/1.1\r\nHost: a.",
    ] {
        assert_eq!(sniff_tcp(prefix), Detection::NeedMore);
    }
}

#[test]
fn tls_client_hello_reassembles_records_and_rejects_bad_lengths() {
    let wire = tls_vector();
    let expected = detected("tls", Some("c.s-microsoft.com"));
    assert_eq!(sniff_tcp(&wire), expected);
    for i in 0..wire.len() {
        assert_eq!(sniff_tcp(&wire[..i]), Detection::NeedMore, "{i}");
    }
    for cut in [1, 3, 42, wire.len() - 6] {
        let body = &wire[5..];
        let mut fragmented = Vec::new();
        for segment in [&body[..cut], &body[cut..]] {
            fragmented.extend_from_slice(&wire[..3]);
            fragmented.extend_from_slice(&(segment.len() as u16).to_be_bytes());
            fragmented.extend_from_slice(segment);
        }
        assert_eq!(sniff_tcp(&fragmented), expected, "{cut}");
    }
    let mut bad = wire.clone();
    bad[3..5].copy_from_slice(&[0x41, 0x00]);
    assert_eq!(sniff_tcp(&bad), Detection::NotMatched);
    bad = wire.clone();
    bad[8] -= 1;
    assert_eq!(sniff_tcp(&bad), Detection::NotMatched);
    let start = wire
        .windows(17)
        .position(|w| w == b"c.s-microsoft.com")
        .unwrap();
    bad = wire;
    bad[start + 16] = b'.';
    assert_eq!(sniff_tcp(&bad), Detection::NotMatched);
}

#[test]
fn bittorrent_tcp_and_utp_syn() {
    assert_eq!(sniff_tcp(b"\x13BitTorrent p"), Detection::NeedMore);
    assert_eq!(sniff_tcp(b"\x13No"), Detection::NotMatched);
    assert_eq!(
        sniff_tcp(b"\x13BitTorrent protocol\0\0"),
        detected("bittorrent", None)
    );
    let mut packet = vec![0; 20];
    packet[0] = 0x41;
    assert_eq!(sniff_utp(&packet), detected("bittorrent", None));
    packet[1] = 2;
    packet.extend_from_slice(&[0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(sniff_utp(&packet), detected("bittorrent", None));
    assert_eq!(sniff_utp(&packet[..29]), Detection::NotMatched);
    packet[8] = 1;
    assert_eq!(sniff_utp(&packet), Detection::NotMatched);
}

#[test]
fn quic_go_initials_v1_v2_and_coalesced_crypto() {
    for (vector, name) in [
        ("TestSniffQUIC", "www.google.com"),
        ("TestSniffQUICPacketNumberLength4", "www.google.com"),
        ("TestSniffQUICv2", "test.example.com"),
        ("TestSniffQUICIncompleteServerName", "play.google.com"),
    ] {
        let mut wire = quic_vector(vector);
        assert_eq!(sniff_quic(&wire), detected("quic", Some(name)), "{vector}");
        if vector == "TestSniffQUICIncompleteServerName" {
            assert_eq!(sniff_quic(&wire[..1250]), Detection::NeedMore);
        } else {
            wire[65] ^= 0x01;
            assert_eq!(sniff_quic(&wire), Detection::NotMatched);
        }
    }
}

#[test]
fn arbitrary_prefixes_and_mutations_are_safe() {
    let mut state = 0x1234_5678u32;
    for mut bytes in [
        tls_vector(),
        quic_vector("TestSniffQUIC"),
        b"GET / HTTP/1.1\r\nHost: e.test\r\n\r\n".to_vec(),
    ] {
        for i in 0..bytes.len() {
            let _ = (
                sniff_tcp(&bytes[..i]),
                sniff_quic(&bytes[..i]),
                sniff_utp(&bytes[..i]),
            );
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let original = bytes[i];
            bytes[i] = (state >> 24) as u8;
            let _ = (sniff_tcp(&bytes), sniff_quic(&bytes), sniff_utp(&bytes));
            bytes[i] = original;
        }
    }
}

#[tokio::test]
async fn dokodemo_udp_routes_quic_and_replays_first_datagram() {
    timeout(Duration::from_secs(5), async {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = Runtime::from_config_value(&ConfigValue::Json(json!({
            "inbounds": [{
                "listen":"127.0.0.1", "port":0, "protocol":"dokodemo-door",
                "settings":{"address":"127.0.0.1", "port":origin.local_addr().unwrap().port(), "network":"udp"},
                "sniffing":{"enabled":true, "routeOnly":true, "destOverride":["quic"]}
            }],
            "outbounds":[{"protocol":"blackhole"}, {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing":{"rules":[{"type":"field","protocol":["quic"], "domain":["full:www.google.com"],"outboundTag":"direct"}]}
        }))).unwrap();
        runtime.start().await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wire = quic_vector("TestSniffQUIC");
        client.send_to(&wire, runtime.local_addrs()[0].addr).await.unwrap();
        let mut buffer = vec![0; 8192];
        let (size, peer) = origin.recv_from(&mut buffer).await.unwrap();
        assert!(buffer[..size] == wire, "uplink QUIC payload differs");
        origin.send_to(&buffer[..size], peer).await.unwrap();
        let (size, _) = client.recv_from(&mut buffer).await.unwrap();
        assert!(buffer[..size] == wire, "downlink QUIC payload differs");
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn vless_datagram_carriers_recover_fake_dns_misses_from_the_first_packet() {
    const ID: &str = "a10dce6c-44f4-4a85-8db9-47dcb40dd856";
    timeout(Duration::from_secs(5), async {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let wire = quic_vector("TestSniffQUIC");
        let echo = tokio::spawn(async move {
            let mut buffer = vec![0; 8192];
            for _ in 0..4 {
                let (size, peer) = origin.recv_from(&mut buffer).await.unwrap();
                assert_eq!(buffer[..size], wire);
                origin.send_to(&buffer[..size], peer).await.unwrap();
            }
        });
        let runtime = Runtime::from_config_value(&ConfigValue::Json(json!({
            "inbounds": [{
                "listen":"127.0.0.1","port":0,"protocol":"vless",
                "settings":{"clients":[{"id":ID}],"decryption":"none"},
                "sniffing":{"enabled":true,"routeOnly":true,"destOverride":["fakedns+others"]}
            }],
            "fakeDns":[{"ipPool":"198.18.0.0/24","poolSize":2},{"ipPool":"2001:2::/48","poolSize":2}],
            "dns":{"hosts":{"www.google.com":"127.0.0.1"}},
            "outbounds":[
                {"protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}}
            ],
            "routing":{"rules":[{
                "protocol":["fakedns+others"],"domain":["full:www.google.com"],"outboundTag":"direct"
            }]}
        }))).unwrap();
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let client = VlessClientConfig::new(ID.parse().unwrap());
        let wire = quic_vector("TestSniffQUIC");
        for (index, endpoint) in ["198.18.0.9", "[2001:2::9]"].into_iter().enumerate() {
            let target: Destination = format!("udp:{endpoint}:{port}").parse().unwrap();
            let mut udp = connect_vless_udp(TcpStream::connect(addr).await.unwrap(), &client, target.clone()).await.unwrap();
            udp.send_packet(&wire).await.unwrap();
            assert_eq!(udp.recv_packet().await.unwrap(), wire);
            let mux = connect_vless_mux(TcpStream::connect(addr).await.unwrap(), &client).await.unwrap();
            let id = (index as u64 + 1).to_be_bytes();
            let session = mux.open_udp_session_with_global_id(target.clone(), id).await.unwrap();
            session.send_to(target, &wire).await.unwrap();
            let (_, packet) = session.recv_packet().await.unwrap().unwrap();
            assert_eq!(packet.as_slice(), wire.as_slice());
        }
        echo.await.unwrap();
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
}
