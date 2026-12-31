//! Additional deterministic fuzz/property targets for M10: Route12d,
//! TUN virtio/GSO/GRO, XHTTP downloadSettings/h2Params, VMess replay state,
//! MASQUE/CONNECT-IP capsules and WARP config, WireGuard config, ECH/REALITY
//! tails, encrypted DNS endpoint parsing, FinalMask/XICMP/REALM and XUDP.

use std::{collections::HashMap, net::IpAddr, time::Duration};

use xrustcore_bench::fuzz::{from_hex, iterations, run};
use xrustcore_dns::NameServer;
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{
    Message as ProstMessage, TypedMessage,
    xray::{
        common::net::{IpOrDomain, ip_or_domain},
        proxy::wireguard as proto_wireguard,
        transport::internet::{
            StreamConfig as ProtoStreamConfig, TransportConfig, finalmask as proto_finalmask,
            masque as proto_masque, splithttp as proto_xhttp, tls as proto_tls,
        },
    },
};
use xrustcore_proxy::{
    masque::{MasqueProxyConfig, MasqueServerConfig, MasqueUser, MasqueUsers},
    vmess::{ReplayCache, decode_auth_id, validate_auth_id_time},
    xudp::{XudpGlobalIdGenerator, decode_base_key, inbound_uses_xudp_global_id},
};
use xrustcore_route12d::{
    decode_key32, parse_client_hello as parse_route12d_hello, parse_config, parse_duration,
    route12_mac, route12_verified_bucket, sign_client_hello, valid_route_sni, validate_address,
};
use xrustcore_tls::RealityServerConfig;
use xrustcore_transport::{
    FinalMask, MemoryStreamConfig,
    connectip::{
        AddressAssignCapsule, AddressPool, AddressRequestCapsule, AssignedAddress, Capsule,
        IpHeader, IpPrefix, IpRoute, RouteAdvertisementCapsule, compose_icmp_too_large_packet,
        inspect_incoming_packet, last_ip_in_prefix, parse_address_assign, parse_address_request,
        parse_capsule, parse_capsule_body, parse_route_advertisement, prepare_outgoing_packet,
        range_to_prefixes, varint,
    },
    finalmask::{PunchMetadata, PunchType, SudokuConfig, XicmpConfig, xicmp::Echo},
};
use xrustcore_tun::{
    Config as TunConfig, Engine, GroCoalescer, MAX_GSO_SEGMENTS, MemoryTun, TunPacket, VirtioNetHdr,
};
use xrustcore_util::base64::STANDARD;
use xrustcore_utls::parse_client_hello as parse_utls_hello;
use xrustcore_wireguard::{
    AllowedIps, DeviceConfig, Prefix, PublicKey, SecretKey, Time, WireGuardDevice,
};

const WARP_PRIV_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze+hRANCAATYzRLqXGfy+KAMESSJPtz6Z1TE1s7ea+E73yKVyBCpf6WonS0qNgwMqaTWx8ntSyjT4ZnWYn8uaW1onDEKWw9I";
const WARP_PUB_B64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2M0S6lxn8vigDBEkiT7c+mdUxNbO3mvhO98ilcgQqX+lqJ0tKjYMDKmk1sfJ7Uso0+GZ1mJ/LmltaJwxClsPSA==";

fn dest(network: Network, address: Address, port: u16) -> Destination {
    Destination::new(network, address, Port::new(port)).expect("destination")
}

fn run_target<F>(
    name: &str,
    seed: u64,
    default_iterations: usize,
    max_len: usize,
    seeds: &[Vec<u8>],
    f: F,
) where
    F: FnMut(&[u8]),
{
    let count = iterations(default_iterations);
    let (done, elapsed) = run(name, seed, count, max_len, seeds, f);
    eprintln!("{name}: {done} iterations in {:.2?}", elapsed);
}

fn base_seeds() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        vec![0],
        vec![0xff],
        vec![0; 4],
        vec![0xff; 64],
        from_hex("160301"),
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
    ]
}

fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Minimal signed-ClientHello layout for Route12d (handshake message only).
fn route12_hello_raw(sni: &str, ticket: Option<&[u8]>, tls13: bool) -> Vec<u8> {
    let mut extensions = Vec::new();
    let name = sni.as_bytes();
    let mut sni_data = (3 + name.len() as u16).to_be_bytes().to_vec();
    sni_data.push(0);
    sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(name);
    extensions.extend_from_slice(&ext(0, &sni_data));
    extensions.extend_from_slice(&ext(16, &[0, 3, 2, b'h', b'2']));
    extensions.extend_from_slice(&ext(23, &[]));
    if let Some(ticket) = ticket {
        extensions.extend_from_slice(&ext(35, ticket));
    }
    if tls13 {
        extensions.extend_from_slice(&ext(43, &[4, 0x03, 0x04, 0x03, 0x03]));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0xc02fu16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut msg = vec![1, 0, 0, 0];
    msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    msg
}

#[test]
fn fuzz_route12d_hello_config_and_key_helpers() {
    let key = [0x5a; 32];
    let now = 1_700_000_000i64;
    let mut signed = route12_hello_raw("site.test", Some(b"ticket"), true);
    sign_client_hello(&key, &mut signed, now).expect("sign seed");
    let mut seeds = base_seeds();
    seeds.push(signed);
    seeds.push(route12_hello_raw("entry.test", None, true));
    seeds.push(
        br#"{"listen":"127.0.0.1:443","fallbackSni":"site.test","replayDir":"","handshakeTimeout":"2s","dialTimeout":"2s","serverHelloTimeout":"5s","maxRecords":16,"maxClientHelloBytes":86016,"maxMessageBytes":65536,"maxPending":256,"routes":[{"sni":"site.test","target":"127.0.0.1:1","local":"127.0.0.1:2","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","direct":"full-or-resume"}]}"#
            .to_vec(),
    );
    seeds.push(b"1m30s".to_vec());
    seeds.push(b"unix:/tmp/route12.sock".to_vec());
    run_target(
        "route12d_hello_config_and_key_helpers",
        0x2001,
        1200,
        4096,
        &seeds,
        |input| {
            let _ = parse_route12d_hello(input);
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = valid_route_sni(text);
                let _ = parse_config(text);
                let _ = parse_duration(text);
                let _ = decode_key32(text);
                let _ = validate_address("listen", text, false);
                let _ = validate_address("local", text, true);
            }
            let _ = route12_mac(&key, 200, input, 39, 32);
            let _ = route12_verified_bucket(&key, input, now);
            let mut copy = input.to_vec();
            if sign_client_hello(&key, &mut copy, now).is_ok() {
                assert_eq!(route12_verified_bucket(&key, &copy, now), Some(now / 30));
                if let Ok(hello) = parse_route12d_hello(&copy) {
                    assert_eq!(hello.session_id.len(), 32);
                    assert!(hello.session_id_offset + 32 <= copy.len());
                }
            }
        },
    );
}

#[test]
fn fuzz_tun_virtio_gso_gro_and_engine_frames() {
    use xrustcore_tun::{
        ip::{PROTO_TCP, build_ip_packet},
        tcp::{TcpFlags, build_tcp_segment},
        virtio::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN},
    };
    let src: IpAddr = "10.0.0.1".parse().expect("src");
    let dst: IpAddr = "10.0.0.2".parse().expect("dst");
    let tcp = build_tcp_segment(
        src,
        dst,
        1234,
        443,
        1,
        1,
        TcpFlags::SYN,
        65535,
        &[],
        &[0x44; 128],
    )
    .expect("tcp");
    let ip = build_ip_packet(src, dst, PROTO_TCP, &tcp).expect("ip");
    let header = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 64,
        csum_start: 20,
        csum_offset: 16,
        num_buffers: 0,
    };
    let mut frame = header.to_bytes_10().expect("header").to_vec();
    frame.extend_from_slice(&ip);
    let mut seeds = base_seeds();
    seeds.push(frame);
    seeds.push(header.to_bytes_10().expect("header").to_vec());
    seeds.push(ip);
    let v6_src: IpAddr = "fd00::1".parse().expect("v6 src");
    let v6_dst: IpAddr = "fd00::2".parse().expect("v6 dst");
    let v6_tcp = build_tcp_segment(
        v6_src,
        v6_dst,
        1234,
        443,
        1,
        1,
        TcpFlags::SYN,
        65535,
        &[],
        &[0x55; 64],
    )
    .expect("v6 tcp");
    seeds.push(build_ip_packet(v6_src, v6_dst, PROTO_TCP, &v6_tcp).expect("v6 ip"));
    run_target(
        "tun_virtio_gso_gro_and_engine_frames",
        0x2002,
        1000,
        1024,
        &seeds,
        |input| {
            let _ = VirtioNetHdr::parse(input);
            for header_len in [10usize, 12] {
                if let Ok((parsed, payload)) = VirtioNetHdr::parse_prefix(input, header_len) {
                    let _ = parsed.to_bytes_10();
                    let _ = parsed.to_bytes_12();
                    if let Ok(segments) = parsed.segment_payload(payload) {
                        assert!(segments.len() <= MAX_GSO_SEGMENTS);
                        let bound = payload.len().saturating_add(64);
                        assert!(segments.iter().all(|segment| segment.len() <= bound));
                        for segment in segments {
                            let _ = xrustcore_tun::ip::parse_ip_packet(&segment);
                        }
                    }
                    if let Ok(frame) =
                        TunPacket::with_header(parsed, payload.to_vec()).encode_frame(header_len)
                    {
                        assert!(frame.len() <= input.len() + 2);
                    }
                }
            }
            let mut packets = Vec::new();
            if !input.is_empty() {
                let chunk = input.len().div_ceil(4).max(1);
                for part in input.chunks(chunk).take(4) {
                    packets.push(part.to_vec());
                }
            }
            let out = GroCoalescer::new()
                .coalesce_with_options(packets.clone(), xrustcore_tun::GroOptions::ALL);
            assert!(out.len() <= packets.len());
            let total_in: usize = packets.iter().map(Vec::len).sum();
            let total_out: usize = out.iter().map(|packet| packet.payload.len()).sum();
            assert!(total_out <= total_in);
            for packet in out {
                if packet.header.is_some() && packet.payload.len() + VIRTIO_NET_HDR_LEN < 1 << 20 {
                    let encoded = packet.encode_frame(VIRTIO_NET_HDR_LEN).expect("encode");
                    assert!(encoded.len() <= packet.payload.len() + 12);
                }
            }
            let mut engine = Engine::new(
                TunConfig::local()
                    .address("10.0.0.1".parse().expect("addr"))
                    .seed(7),
            )
            .expect("engine");
            let _ = engine.input_vnet_frame(input, 10, Duration::from_millis(1));
            let _ = engine.input_packet(input, Duration::from_millis(2));
            engine.poll(Duration::from_millis(3));
            let tun = MemoryTun::with_vnet_hdr(8);
            let _ = tun.try_inject_tun_packet(TunPacket::raw(input.to_vec()));
            let _ = tun.try_recv_outbound_tun_packet();
            tun.close();
        },
    );
}

fn xhttp_stream_config(config: proto_xhttp::Config) -> ProtoStreamConfig {
    let nested = proto_xhttp::Config {
        host: "edge.test".into(),
        path: "/origin?leg=download".into(),
        mode: "auto".into(),
        session_id_placement: "cookie".into(),
        session_id_key: "sid".into(),
        seq_placement: "query".into(),
        x_padding_bytes: Some(proto_xhttp::RangeConfig { from: 5, to: 36 }),
        h2_params: br#"{"MaxReadFrameSize":32768,"MaxReceiveBufferPerStream":131072}"#.to_vec(),
        ..Default::default()
    };
    let download = ProtoStreamConfig {
        address: Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Domain("edge.test".into())),
        }),
        port: 8443,
        protocol_name: "splithttp".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "splithttp".into(),
            settings: Some(TypedMessage::pack(&nested)),
        }],
        security_type: "tls".into(),
        security_settings: vec![TypedMessage::pack(&proto_tls::Config {
            server_name: "edge.test".into(),
            next_protocol: vec!["h2".into()],
            ..Default::default()
        })],
        ..Default::default()
    };
    let mut upload = config;
    upload.download_settings = Some(download);
    ProtoStreamConfig {
        address: Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Domain("127.0.0.1".into())),
        }),
        port: 443,
        protocol_name: "xhttp".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "xhttp".into(),
            settings: Some(TypedMessage::pack(&upload)),
        }],
        security_type: "none".into(),
        ..Default::default()
    }
}

#[test]
fn fuzz_xhttp_download_settings_and_h2_params() {
    let upload_config = proto_xhttp::Config {
        host: "send.test".into(),
        path: "/origin?leg=upload".into(),
        mode: "stream-up".into(),
        headers: HashMap::from([("X-Uplink".into(), "1".into())]),
        x_padding_bytes: Some(proto_xhttp::RangeConfig { from: 5, to: 36 }),
        h2_params: br#"{"MaxReadFrameSize":32768,"MaxReceiveBufferPerStream":131072,"MaxConcurrentStreams":128}"#.to_vec(),
        session_id_placement: "cookie".into(),
        session_id_key: "sid".into(),
        seq_placement: "query".into(),
        seq_key: "seq".into(),
        xmux: Some(proto_xhttp::XmuxConfig {
            max_connections: Some(proto_xhttp::RangeConfig { from: 1, to: 1 }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let outer = xhttp_stream_config(upload_config.clone());
    let seed_memory =
        MemoryStreamConfig::try_from(outer.clone()).expect("xhttp seed memory config");
    seed_memory
        .validate_xhttp_settings()
        .expect("xhttp downloadSettings seed validates");
    let mut seeds = base_seeds();
    seeds.push(outer.encode_to_vec());
    seeds.push(upload_config.encode_to_vec());
    seeds.push(
        br#"{"MaxReadFrameSize":32768,"MaxReceiveBufferPerStream":131072,"SendPingTimeout":1000000000}"#
            .to_vec(),
    );
    run_target(
        "xhttp_download_settings_and_h2_params",
        0x2003,
        1200,
        4096,
        &seeds,
        |input| {
            if let Ok(stream) = ProtoStreamConfig::decode(input)
                && let Ok(memory) = MemoryStreamConfig::try_from(stream)
            {
                let _ = memory.validate_xhttp_settings();
            }
            if let Ok(config) = proto_xhttp::Config::decode(input) {
                let stream = xhttp_stream_config(config);
                if let Ok(memory) = MemoryStreamConfig::try_from(stream) {
                    let _ = memory.validate_xhttp_settings();
                }
            }
            if let Ok(text) = std::str::from_utf8(input) {
                if let Ok(value) = xrustcore_config::load_bytes(
                    input,
                    xrustcore_config::ConfigFormat::Json,
                    &xrustcore_config::LoadOptions::default(),
                ) {
                    let _ = xrustcore_config::build_config(&value);
                }
                let _ = text;
            }
        },
    );
}

#[test]
fn fuzz_vmess_replay_cache_and_auth_helpers() {
    let cmd_key = [0x11; 16];
    let auth_id = xrustcore_proxy::vmess::create_auth_id(&cmd_key, 1_700_000_000, [1, 2, 3, 4]);
    let mut seeds = base_seeds();
    seeds.push(auth_id.to_vec());
    seeds.push(vec![7u8; 128]);
    seeds.push(from_hex("0011223344556677"));
    run_target(
        "vmess_replay_cache_and_auth_helpers",
        0x2004,
        1500,
        512,
        &seeds,
        |input| {
            let mut auth = [0u8; 16];
            let n = input.len().min(16);
            auth[..n].copy_from_slice(&input[..n]);
            let _ = decode_auth_id(&cmd_key, &auth);
            if input.len() >= 8 {
                let time = i64::from_be_bytes(input[..8].try_into().expect("time"));
                let now = if input.len() >= 16 {
                    i64::from_be_bytes(input[8..16].try_into().expect("now"))
                } else {
                    0
                };
                let _ = validate_auth_id_time(time, now);
                let _ = validate_auth_id_time(time, 1_700_000_000);
            }
            let capacity = usize::from(input.first().copied().unwrap_or(0) % 8);
            let mut cache = ReplayCache::<u16>::new(capacity);
            let mut cursor = 1usize;
            let mut steps = 0usize;
            while cursor + 5 <= input.len() && steps < 24 {
                let key = u16::from_be_bytes([input[cursor], input[cursor + 1]]) % 12;
                let now = i64::from(input[cursor + 2]);
                let ttl = i64::from(input[cursor + 3]) + 1;
                let op = input[cursor + 4];
                cursor += 5;
                steps += 1;
                match op & 3 {
                    0 => {
                        let inserted = cache.check_and_insert(key, now, ttl);
                        if inserted {
                            assert!(cache.contains(&key, now));
                        }
                    }
                    1 => {
                        let _ = cache.contains(&key, now);
                    }
                    2 => {
                        cache.prune(now);
                    }
                    _ => {
                        assert!(
                            !cache.check_and_insert(key, now, -100)
                                || (capacity > 0 && cache.contains(&key, now))
                        );
                    }
                }
                assert!(cache.len() <= capacity);
            }
            // Fixed boundary properties independent of the mutated cache.
            let mut fixed = ReplayCache::<u32>::new(2);
            assert!(fixed.check_and_insert(1, 0, 10));
            assert!(!fixed.check_and_insert(1, 10, 10));
            assert!(fixed.check_and_insert(1, 11, 10));
            assert!(fixed.check_and_insert(2, 11, 10));
            assert!(!fixed.check_and_insert(3, 11, 10));
            assert!(fixed.contains(&1, 11));
            assert!(fixed.contains(&2, 11));
            assert!(!fixed.contains(&3, 11));
        },
    );
}

#[test]
fn fuzz_connectip_capsules_and_ip_frames() {
    let v4 = IpPrefix::parse("10.0.0.0/24").expect("v4 prefix");
    let v6 = IpPrefix::parse("fd00::/64").expect("v6 prefix");
    let mut seeds = base_seeds();
    for capsule in [
        Capsule::Datagram(vec![0x55; 64]),
        Capsule::AddressAssign(AddressAssignCapsule {
            addresses: vec![
                AssignedAddress {
                    request_id: 1,
                    prefix: v4,
                },
                AssignedAddress {
                    request_id: 2,
                    prefix: v6,
                },
            ],
        }),
        Capsule::AddressRequest(AddressRequestCapsule {
            request_ids: vec![7],
            prefixes: vec![v4],
        }),
        Capsule::RouteAdvertisement(RouteAdvertisementCapsule {
            routes: vec![IpRoute::new(
                "10.0.0.0".parse().expect("start"),
                "10.0.0.255".parse().expect("end"),
                0,
            )],
        }),
        Capsule::Unknown {
            type_id: 77,
            payload: vec![0x66; 32],
        },
    ] {
        seeds.push(capsule.encoded().expect("capsule"));
    }
    let mut ipv4 = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
    ipv4.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    ipv4.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 8, 0, 0]);
    seeds.push(ipv4);
    seeds.push(b"10.0.0.1/29".to_vec());
    seeds.push(b"fd00::1/64".to_vec());
    run_target(
        "connectip_capsules_and_ip_frames",
        0x2005,
        1500,
        2048,
        &seeds,
        |input| {
            if let Ok((capsule, consumed)) = parse_capsule(input) {
                assert!(consumed <= input.len());
                if let Ok(encoded) = capsule.encoded() {
                    let (reparsed, again) = parse_capsule(&encoded).expect("roundtrip parse");
                    assert_eq!(again, encoded.len());
                    assert_eq!(reparsed.type_id(), capsule.type_id());
                }
            }
            let _ = parse_address_assign(input);
            let _ = parse_address_request(input);
            let _ = parse_route_advertisement(input);
            if let Some(&type_byte) = input.first() {
                let body = input.get(1..).unwrap_or(&[]).to_vec();
                let _ = parse_capsule_body(u64::from(type_byte), body, 1280);
            }
            let _ = IpHeader::parse(input);
            let _ = inspect_incoming_packet(input);
            let mut copy = input.to_vec();
            if prepare_outgoing_packet(&mut copy).is_ok() {
                let _ = IpHeader::parse(&copy);
            }
            let mtu = 1280 + i64::from(input.first().copied().unwrap_or(0));
            if let Ok(reply) = compose_icmp_too_large_packet(input, mtu) {
                assert!(reply.len() <= input.len().min(1232) + 68);
                let _ = IpHeader::parse(&reply);
            }
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = IpPrefix::parse(text);
                let _ = IpPrefix::parse_unmasked(text);
                if let Some(prefix) = IpPrefix::parse(text) {
                    let _ = last_ip_in_prefix(prefix);
                    let _ = prefix.contains(prefix.addr());
                }
                if let Ok(pool) = AddressPool::parse(text) {
                    let _ = pool.prefix();
                    let _ = pool.server();
                }
            }
            let mut rest = input;
            if let Ok(value) = varint::read(&mut rest) {
                let _ = value;
            }
            if input.len() >= 8 {
                let start = IpAddr::from([input[0], input[1], input[2], input[3]]);
                let end = IpAddr::from([input[4], input[5], input[6], input[7]]);
                let (lo, hi) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                assert!(range_to_prefixes(lo, hi).len() <= 128);
            }
        },
    );
}

fn masque_stream_config(config: proto_masque::Config) -> ProtoStreamConfig {
    ProtoStreamConfig {
        address: Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Domain("cloudflareaccess.com".into())),
        }),
        port: 443,
        protocol_name: "masque".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "masque".into(),
            settings: Some(TypedMessage::pack(&config)),
        }],
        security_type: "tls".into(),
        security_settings: vec![TypedMessage::pack(&proto_tls::Config {
            server_name: "cloudflareaccess.com".into(),
            next_protocol: vec!["h3".into()],
            ..Default::default()
        })],
        ..Default::default()
    }
}

#[test]
fn fuzz_masque_warp_config_and_users() {
    let private_key = STANDARD.decode(WARP_PRIV_B64).expect("warp private");
    let public_key = STANDARD.decode(WARP_PUB_B64).expect("warp public");
    let config = proto_masque::Config {
        host: "cloudflareaccess.com".into(),
        path: "/".into(),
        headers: HashMap::from([("X-Token".into(), "a".into())]),
        warp: Some(proto_masque::Warp {
            private_key,
            public_key,
            address: vec!["172.16.0.2".into(), "2606:4700:110:8a36::2/128".into()],
        }),
        xmux: Some(proto_xhttp::XmuxConfig {
            max_connections: Some(proto_xhttp::RangeConfig { from: 1, to: 1 }),
            h_max_reusable_secs: Some(proto_xhttp::RangeConfig {
                from: 1800,
                to: 3000,
            }),
            ..Default::default()
        }),
    };
    let stream = masque_stream_config(config.clone());
    let seed_memory =
        MemoryStreamConfig::try_from(stream.clone()).expect("masque seed memory config");
    seed_memory
        .validate_masque_settings()
        .expect("masque WARP seed validates");
    let mut seeds = base_seeds();
    seeds.push(stream.encode_to_vec());
    seeds.push(config.encode_to_vec());
    seeds.push(b"10.13.0.1/24".to_vec());
    seeds.push(b"user@example.com".to_vec());
    run_target(
        "masque_warp_config_and_users",
        0x2006,
        1200,
        2048,
        &seeds,
        |input| {
            if let Ok(stream) = ProtoStreamConfig::decode(input)
                && let Ok(memory) = MemoryStreamConfig::try_from(stream)
            {
                let _ = memory.validate_masque_settings();
            }
            if let Ok(config) = proto_masque::Config::decode(input) {
                let stream = masque_stream_config(config);
                if let Ok(memory) = MemoryStreamConfig::try_from(stream) {
                    let _ = memory.validate_masque_settings();
                }
            }
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = MasqueUser::new(text.to_owned(), "p".into(), 0);
                let _ = MasqueUser::new("u".into(), text.to_owned(), 0);
                let users = match MasqueUser::new(text.to_owned(), "p".into(), 0) {
                    Ok(user) => MasqueUsers::new(vec![user]),
                    Err(_) => MasqueUsers::new(vec![]),
                };
                if let Ok(users) = users {
                    let _ = users.authenticate(text, "p");
                    let _ = users.authenticate(text, text);
                }
                let server = MasqueServerConfig {
                    addresses: vec![text.to_owned()],
                    mtu: 1280 + u32::from(input.first().copied().unwrap_or(0)),
                    ..Default::default()
                };
                let _ = MasqueProxyConfig::new(&server);
            }
        },
    );
}

#[test]
fn fuzz_wireguard_config_prefixes_and_allowed_ips() {
    let proto_seed = proto_wireguard::DeviceConfig {
        secret_key: {
            let mut bytes = [0u8; 32];
            bytes[0] = 1;
            STANDARD.encode(&bytes)
        },
        endpoint: vec!["10.0.0.1/32".into()],
        dns: vec!["1.1.1.1".into()],
        reserved: vec![1, 2, 3],
        is_client: true,
        peers: vec![proto_wireguard::PeerConfig {
            public_key: {
                let mut bytes = [0u8; 32];
                bytes[0] = 2;
                STANDARD.encode(&bytes)
            },
            endpoint: "192.0.2.2:51820".into(),
            keep_alive: "25".into(),
            allowed_ips: vec!["10.0.0.2/32".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut seeds = base_seeds();
    seeds.push(proto_seed.encode_to_vec());
    seeds.push(b"10.0.0.0/24".to_vec());
    seeds.push(b"fd00::/64".to_vec());
    run_target(
        "wireguard_config_prefixes_and_allowed_ips",
        0x2007,
        1200,
        1024,
        &seeds,
        |input| {
            if let Ok(proto) = proto_wireguard::DeviceConfig::decode(input)
                && let Ok(config) = DeviceConfig::try_from(proto)
            {
                let _ = config.validate();
                if let Ok(mut device) = WireGuardDevice::new(config) {
                    let now = Time {
                        monotonic: Duration::from_secs(1),
                        unix: Duration::from_secs(1_700_000_000),
                    };
                    let _ = device.peer_for_ip("10.0.0.2".parse().expect("peer ip"));
                    let _ = device.poll_timeout(now);
                }
            }
            if let Ok(text) = std::str::from_utf8(input) {
                let prefix = text.parse::<Prefix>();
                let mut allowed = AllowedIps::default();
                let key = PublicKey([0x22; 32]);
                if let Ok(prefix) = prefix {
                    allowed.insert(prefix, key);
                    assert_eq!(allowed.lookup(prefix.address()), Some(key));
                }
                if let Ok(prefix) = text.parse::<Prefix>() {
                    let _ = prefix.address();
                    let _ = prefix.bits();
                }
            }
            if input.len() >= 64 {
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&input[..32]);
                bytes[0] |= 1;
                if let Ok(secret) = SecretKey::from_bytes(bytes) {
                    let mut public = [0u8; 32];
                    public.copy_from_slice(&input[32..64]);
                    let mut config = DeviceConfig::new(secret);
                    config
                        .peers
                        .push(xrustcore_wireguard::PeerConfig::new(PublicKey(public)));
                    let _ = config.validate();
                    let _ = WireGuardDevice::new(config);
                }
            }
        },
    );
}

fn ech_server_keys_seed() -> Vec<u8> {
    fn field(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }
    let secret = [0x44u8; 32];
    let public = RealityServerConfig::new(String::new(), vec![], secret, vec![]).public_key();
    let mut body = vec![42, 0, 32];
    field(&mut body, &public);
    field(&mut body, &[0, 1, 0, 1]);
    body.extend([32, 11]);
    body.extend_from_slice(b"public.test");
    body.extend([0, 0]);
    let mut config = vec![0xfe, 0x0d];
    field(&mut config, &body);
    let mut keys = Vec::new();
    field(&mut keys, &secret);
    field(&mut keys, &config);
    keys
}

#[test]
fn fuzz_ech_reality_server_keys_and_open() {
    let keys = ech_server_keys_seed();
    xrustcore_tls::ech::ServerKeys::parse(&keys).expect("valid ECH key seed");
    let mut seeds = base_seeds();
    seeds.push(keys);
    let golden = include_bytes!("../../xrustcore-utls/tests/go/chrome155.bin");
    seeds.push(golden.to_vec());
    let server = RealityServerConfig::new(
        "127.0.0.1:443".into(),
        vec!["example.com".into()],
        [0x55; 32],
        vec![[0x11; 8]],
    );
    server.validate().expect("reality seed config");
    let ech_keys = xrustcore_tls::ech::ServerKeys::parse(&ech_server_keys_seed()).expect("ech");
    run_target(
        "ech_reality_server_keys_and_open",
        0x2008,
        1000,
        4096,
        &seeds,
        |input| {
            let _ = xrustcore_tls::ech::ServerKeys::parse(input);
            let _ = xrustcore_tls::ech::client_config(input);
            let _ = ech_keys.open(input);
            let _ = server.open(input, Duration::from_secs(1_700_000_000));
            let _ = parse_utls_hello(input);
            if let Ok(text) = std::str::from_utf8(input) {
                let cfg = xrustcore_utls::reality::RealityClientConfig::new(
                    text.to_owned(),
                    [0; 32],
                    [0; 8],
                );
                let _ = cfg.spec();
                let _ = cfg.validate();
                let srv = RealityServerConfig::new(
                    text.to_owned(),
                    vec![text.to_owned()],
                    [0x55; 32],
                    vec![[0x11; 8]],
                );
                let _ = srv.validate();
            }
        },
    );
}

#[test]
fn fuzz_dns_encrypted_endpoint_parsing() {
    let mut seeds = base_seeds();
    for endpoint in [
        "udp://1.1.1.1",
        "tcp://dns.example.com:53",
        "tls://dns.example.com:853",
        "https://dns.example.com/dns-query",
        "https://dns.example.com:8443/resolve?x=1",
        "https://dns.example.com/path#frag",
        "h2c://127.0.0.1:8080/dns-query",
        "quic://dns.example.com:853",
        "https+local://dns.example.com/dns-query",
        "quic+local://[2001:db8::1]:853",
        "127.0.0.1:5353",
        "[2001:db8::1]:53",
        "localhost",
        "fakedns",
    ] {
        seeds.push(endpoint.as_bytes().to_vec());
    }
    run_target(
        "dns_encrypted_endpoint_parsing",
        0x2009,
        1500,
        512,
        &seeds,
        |input| {
            if let Ok(text) = std::str::from_utf8(input)
                && let Ok(server) = NameServer::parse(text)
            {
                assert!(server.destination.port.get() != 0);
                let _ = server.destination.to_string();
            }
        },
    );
}

#[test]
fn fuzz_finalmask_chains_xicmp_and_realm() {
    let sudoku = TypedMessage::pack(&SudokuConfig {
        password: "fuzz".into(),
        ascii: "ascii".into(),
        ..Default::default()
    });
    let xicmp = TypedMessage::pack(&XicmpConfig {
        i_ps: vec!["127.0.0.1".into()],
        ..Default::default()
    });
    let proxy = TypedMessage::pack(&proto_finalmask::proxyprotocol::Config { version: 2 });
    let gecko = TypedMessage::pack(&proto_finalmask::salamander::GeckoConfig {
        password: "abcd".into(),
        min_packet_size: 0,
        max_packet_size: 0,
    });
    let names = [
        "xray.transport.internet.finalmask.filter.Config",
        "xray.transport.internet.finalmask.fragment.Config",
        "xray.transport.internet.finalmask.proxyprotocol.Config",
        "xray.transport.internet.finalmask.header.custom.TcpConfig",
        "xray.transport.internet.finalmask.header.custom.UdpConfig",
        "xray.transport.internet.finalmask.noise.Config",
        "xray.transport.internet.finalmask.salamander.Config",
        "xray.transport.internet.finalmask.salamander.GeckoConfig",
        "xray.transport.internet.finalmask.udphop.Config",
        "xray.transport.internet.finalmask.sudoku.Config",
        "xray.transport.internet.finalmask.turn.Config",
        "xray.transport.internet.finalmask.realm.Config",
        "xray.transport.internet.finalmask.xdns.Config",
        "xray.transport.internet.finalmask.xicmp.Config",
        "xray.transport.internet.finalmask.xmc.Config",
    ];
    let mut seeds = base_seeds();
    for (type_index, message) in [
        (
            names
                .iter()
                .position(|n| *n == sudoku.r#type)
                .expect("sudoku name"),
            sudoku,
        ),
        (
            names
                .iter()
                .position(|n| *n == xicmp.r#type)
                .expect("xicmp name"),
            xicmp,
        ),
        (
            names
                .iter()
                .position(|n| *n == proxy.r#type)
                .expect("proxy name"),
            proxy,
        ),
        (
            names
                .iter()
                .position(|n| *n == gecko.r#type)
                .expect("gecko name"),
            gecko,
        ),
    ] {
        let mut seed = vec![type_index as u8];
        seed.extend_from_slice(&message.value);
        seeds.push(seed);
    }
    let echo = Echo {
        id: 0x1234,
        sequence: 2,
    }
    .encode(false, false, &[0x55; 32])
    .expect("echo");
    seeds.push(echo);
    let meta = PunchMetadata::from_hex(
        "00112233445566778899aabbccddeeff",
        &"00112233445566778899aabbccddeeff".repeat(2),
    )
    .expect("punch");
    seeds.push(meta.to_hex().0.into_bytes());
    seeds.push(from_hex(
        "b9dfcc31059126218f33a6a25b3df05905c5180f34597254c079dca7cf08ccc61e",
    ));
    run_target(
        "finalmask_chains_xicmp_and_realm",
        0x200a,
        1200,
        2048,
        &seeds,
        |input| {
            let type_index = usize::from(input.first().copied().unwrap_or(0)) % names.len();
            let value = input.get(1..).unwrap_or(&[]).to_vec();
            let message = TypedMessage {
                r#type: names[type_index].to_owned(),
                value,
            };
            let mut masks = FinalMask {
                tcp: vec![message.clone()],
                udp: vec![message],
                ..Default::default()
            };
            if let Ok(chain) = masks.tcp_chain() {
                let _ = chain.is_empty();
            }
            if let Ok(chain) = masks.udp_chain() {
                let _ = chain.is_empty();
                let _ = chain.validate_server();
            }
            // Also exercise arbitrary type/value combinations from the input.
            if input.len() >= 2 {
                let other = TypedMessage {
                    r#type: names[usize::from(input[0]) % names.len()].to_owned(),
                    value: input[1..].to_vec(),
                };
                masks.tcp = vec![other.clone()];
                masks.udp = vec![other];
                let _ = masks.tcp_chain();
                let _ = masks.udp_chain();
            }
            for v6 in [false, true] {
                for reply in [false, true] {
                    if let Some((decoded, payload)) = Echo::decode(v6, reply, input) {
                        let wire = decoded.encode(v6, reply, payload).expect("echo encode");
                        let (again, again_payload) =
                            Echo::decode(v6, reply, &wire).expect("echo roundtrip");
                        assert_eq!(again, decoded);
                        assert_eq!(again_payload, payload);
                    }
                }
            }
            if let Ok(text) = std::str::from_utf8(input) {
                if let Some((nonce, obfs)) = text.split_once('|')
                    && let Ok(metadata) = PunchMetadata::from_hex(nonce, obfs)
                {
                    let wire = metadata.encode(PunchType::Hello).expect("punch encode");
                    assert_eq!(metadata.decode(&wire), Some(PunchType::Hello));
                }
                let _ = xrustcore_transport::finalmask::parse_turn_server(text);
            }
            let mut rest = input;
            let _ = xrustcore_transport::finalmask::xmc::varint(&mut rest);
        },
    );
}

#[test]
fn fuzz_xudp_global_id_and_payload_roundtrip() {
    let key_text = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let destination = dest(Network::Udp, Address::Domain("dns.example.com".into()), 53);
    let mut seeds = base_seeds();
    seeds.push(key_text.as_bytes().to_vec());
    seeds.push(destination.to_string().into_bytes());
    seeds.push(b"udp:127.0.0.1:5353".to_vec());
    let mut initial = Vec::new();
    xrustcore_mux::xudp::encode_new(&destination, [9; 8], b"payload", &mut initial)
        .expect("xudp seed");
    seeds.push(initial);
    run_target(
        "xudp_global_id_and_payload_roundtrip",
        0x200b,
        1500,
        512,
        &seeds,
        |input| {
            if let Ok(text) = std::str::from_utf8(input) {
                let key = decode_base_key(text);
                if let Ok(key) = key {
                    let generator = XudpGlobalIdGenerator::new(key);
                    let _ = generator.global_id("socks", &destination);
                    let _ = generator.global_id(text, &destination);
                }
                let _ = inbound_uses_xudp_global_id(text);
                if let Ok(parsed) = text.parse::<Destination>() {
                    let generator = XudpGlobalIdGenerator::new([0x33; 32]);
                    let id = generator.global_id("tun", &parsed);
                    assert!(id.len() == xrustcore_proxy::XUDP_GLOBAL_ID_LEN);
                }
            }
            assert_eq!(
                xrustcore_mux::xudp::validate_xudp_payload(input).is_ok(),
                !input.is_empty() && input.len() <= xrustcore_mux::xudp::MAX_XUDP_PAYLOAD
            );
            let mut encoded = Vec::new();
            if xrustcore_mux::xudp::encode_new(&destination, [1; 8], input, &mut encoded).is_ok() {
                let decoded = xrustcore_mux::xudp::decode_packet(&encoded).expect("xudp decode");
                assert_eq!(decoded.consumed, encoded.len());
                assert_eq!(decoded.payload, Some(input));
            }
            let mut keep = Vec::new();
            if xrustcore_mux::xudp::encode_keep(Some(&destination), input, &mut keep).is_ok() {
                let decoded = xrustcore_mux::xudp::decode_packet(&keep).expect("keep decode");
                assert_eq!(decoded.consumed, keep.len());
                assert_eq!(decoded.payload, Some(input));
            }
        },
    );
}
