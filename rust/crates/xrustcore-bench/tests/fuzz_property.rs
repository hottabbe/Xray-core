//! Deterministic fuzz/property tests for untrusted wire and configuration
//! inputs. Every target uses a fixed seed, a corpus of valid/structural seeds
//! and bounded mutations; failures print the target and exact input hex.

use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use xrustcore_bench::fuzz::{from_hex, iterations, run};
use xrustcore_config::{ConfigFormat, LoadOptions, build_config, load_bytes};
use xrustcore_dns::wire::{Message, Name, Record, RecordClass, RecordData, RecordType};
use xrustcore_geodata::{
    Cidr, Domain, GeoData, GeoIpDb, GeoIpList, GeoSiteDb, GeoSiteList, domain::Type,
};
use xrustcore_mux::{
    FrameMetadata, FrameOption, SessionStatus,
    xudp::{encode_keep, encode_new},
};
use xrustcore_net::{Address, AddressCodec, Destination, Network, Port};
use xrustcore_proto::{
    Message as ProstMessage, TypedMessage,
    xray::{
        common::geodata::{GeoIp, GeoSite},
        core::Config as CoreConfig,
        proxy::vless::encoding::Addons,
        transport::internet::chimera::{Config as ChimeraProto, Route12},
    },
};
use xrustcore_proxy::{
    http::{
        decode_request as decode_http_request, decode_response as decode_http_response,
        parse_basic_authorization,
    },
    hysteria::{
        protocol::{
            decode_tcp_request as decode_hysteria_request,
            decode_tcp_response as decode_hysteria_response, decode_varint,
            encode_tcp_request as encode_hysteria_request,
            encode_tcp_response as encode_hysteria_response, encode_varint,
        },
        udp::{Defragger, UdpMessage},
    },
    shadowsocks::{
        AeadStreamReader, DecodedChunk, LegacyMethod, decode_tcp_request_header,
        decode_udp_packet as decode_ss_udp, derive_key as ss_derive_key, encode_tcp_request_header,
        encode_udp_packet as encode_ss_udp,
    },
    shadowsocks_2022::{
        CipherMethod, decode_client_request, decode_client_request_with_user_psk,
        decode_client_udp_packet, decode_server_fixed_header, decode_server_response,
        decode_server_udp_packet, decrypt_eih, decrypt_udp_eih,
        encode_client_request as encode_ss2022_request,
        encode_client_udp_packet as encode_ss2022_udp, parse_key, parse_psk_list,
    },
    socks::{
        decode_auth, decode_auth_reply, decode_greeting, decode_method_selection,
        decode_reply as decode_socks5_reply, decode_request as decode_socks5_request,
        decode_socks4_reply, decode_socks4_request, decode_udp_header, decode_udp_packet,
        encode_greeting, encode_request as encode_socks5_request,
    },
    trojan::{
        TrojanCommand, decode_request_header as decode_trojan_header,
        decode_udp_packet as decode_trojan_udp, encode_request_header as encode_trojan_header,
        encode_udp_packet as encode_trojan_udp, hash_password, parse_password_hash,
        verify_password_hash,
    },
    vless::{
        Addons as VlessAddons, RequestCommand, RequestHeader, ResponseHeader, VLESS_VERSION,
        XRV_FLOW, decode_request_header as decode_vless_header,
        decode_response_header as decode_vless_response, decode_udp_packet as decode_vless_udp,
        encode_request_header as encode_vless_header,
        encode_response_header as encode_vless_response, encode_udp_packet as encode_vless_udp,
    },
    vless::{
        Uuid as VlessUuid,
        encryption::EncryptionConfig,
        vision::{
            PaddingCommand, RandomSource, TestSeed, TlsFilter, TrafficState, VisionError,
            finish_unpadding, reshape_multi_buffer, tls_record_end, xtls_filter_tls, xtls_padding,
            xtls_unpadding,
        },
    },
    vmess::{
        ChunkSizeDecoder, ChunkSizeEncoder, PlainChunkSizeParser, RequestCommand as VmessCommand,
        RequestHeader as VmessRequestHeader, RequestOption, SecurityType, ShakeSizeParser,
        VmessBodyKeys, VmessBodyReader, VmessBodyWriter,
        decode_request_header as decode_vmess_header,
        decode_request_header_plain as decode_vmess_plain,
        decode_response_header as decode_vmess_response,
        decode_response_header_plain as decode_vmess_response_plain,
        encode_request_header as encode_vmess_header, open_aead_request_header,
    },
};
use xrustcore_route12d::{
    parse_client_hello as parse_route12d_hello, route12_mac, route12_verified_bucket,
    valid_route_sni,
};
use xrustcore_transport::{
    chimera::{Route12Config, breaker::Id as BreakerId, valid_http_host},
    finalmask::{
        Sudoku, SudokuConfig, XdnsDomain, parse_turn_server, xdns::Domain as XdnsDomainCodec,
        xmc::varint as xmc_varint,
    },
};
use xrustcore_tun::{
    icmp::{parse_icmp_echo, parse_icmp_error},
    ip::{PROTO_ICMP, PROTO_TCP, PROTO_UDP, build_ip_packet, parse_ip_packet},
    tcp::{TcpFlags, build_tcp_segment, parse_tcp_options, parse_tcp_segment},
    udp::{build_udp_datagram, parse_udp_datagram},
};
use xrustcore_util::{
    Uuid,
    base64::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD, decode_xray},
};
use xrustcore_utls::{
    ClientHelloSpec, agent_len, build_client_hello, parse_client_hello,
    reality::RealityClientConfig,
};
use xrustcore_wireguard::{
    DeviceConfig, Event, PeerConfig, PresharedKey, SecretKey, Time, WireGuardDevice,
    wire::Message as WireGuardMessage,
};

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
        b"\r\n".to_vec(),
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
    ]
}

fn config_seeds() -> Vec<Vec<u8>> {
    let mut seeds = base_seeds();
    seeds.push(
        br#"{"inbounds":[{"listen":"127.0.0.1","port":1080,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"freedom"}]}"#.to_vec(),
    );
    seeds.push(include_bytes!("../../../../testdata/configs/local-proxies.yaml").to_vec());
    seeds.push(include_bytes!("../../../../testdata/configs/dns-loopback.toml").to_vec());
    seeds.push(include_bytes!("../../../../testdata/configs/apps.jsonc").to_vec());
    seeds.push(include_bytes!("../../../../testdata/configs/vless-vision-tls.json").to_vec());
    seeds.push(b"log:\n  loglevel: warning\ninbounds: []\n".to_vec());
    seeds.push(b"[log]\nloglevel = \"warning\"\n".to_vec());
    seeds.push(vec![b'['; 256]);
    seeds.push(vec![b'{'; 256]);
    seeds.push(b"{\"a\":".iter().cycle().take(1024).copied().collect());
    seeds
}

#[test]
fn fuzz_vless_headers_and_udp_framing() {
    let uuid = VlessUuid::from_bytes([0x11; 16]);
    let make_req = |command, destination, flow: &str| RequestHeader {
        version: VLESS_VERSION,
        uuid,
        addons: VlessAddons {
            flow: flow.into(),
            ..Default::default()
        },
        command,
        destination,
    };
    let mut seeds = base_seeds();
    for header in [
        make_req(
            RequestCommand::Tcp,
            dest(Network::Tcp, Address::Domain("www.example.com".into()), 443),
            "",
        ),
        make_req(
            RequestCommand::Tcp,
            dest(
                Network::Tcp,
                Address::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                443,
            ),
            XRV_FLOW,
        ),
        make_req(
            RequestCommand::Udp,
            dest(Network::Udp, Address::Domain("dns.example.com".into()), 53),
            "",
        ),
    ] {
        let mut wire = Vec::new();
        encode_vless_header(&header, &mut wire).expect("encode vless header");
        seeds.push(wire);
    }
    let mut response_wire = Vec::new();
    encode_vless_response(
        &ResponseHeader {
            version: VLESS_VERSION,
            addons: VlessAddons::default(),
        },
        &mut response_wire,
    )
    .expect("encode response");
    seeds.push(response_wire);
    for payload_len in [0usize, 1, 1200, 8190] {
        let mut wire = Vec::new();
        if payload_len == 0 {
            // Empty payload is rejected by the writer; keep a declared-zero seed.
            wire.extend_from_slice(&[0, 0]);
        } else {
            encode_vless_udp(&vec![0x5a; payload_len], &mut wire).expect("encode udp");
        }
        seeds.push(wire);
    }
    run_target(
        "vless_headers_and_udp_framing",
        0x1001,
        2000,
        4096,
        &seeds,
        |input| {
            if let Ok((_, consumed)) = decode_vless_header(input) {
                assert!(consumed <= input.len());
            }
            if let Ok((_, consumed)) = decode_vless_response(input, 0) {
                assert!(consumed <= input.len());
            }
            if let Ok((payload, consumed)) = decode_vless_udp(input) {
                assert_eq!(consumed, 2 + payload.len());
                assert!(consumed <= input.len());
            }
        },
    );
}

#[test]
fn fuzz_vmess_headers_and_body_chunks() {
    let cmd_key = [0x11u8; 16];
    let auth_id = xrustcore_proxy::vmess::create_auth_id(&cmd_key, 1_700_000_000, [1, 2, 3, 4]);
    let header = VmessRequestHeader {
        version: 1,
        body_iv: [0x21; 16],
        body_key: [0x22; 16],
        response_header: 0xab,
        option: RequestOption::from_bits(0x1c),
        security: SecurityType::Aes128Gcm,
        command: VmessCommand::Tcp,
        destination: dest(Network::Tcp, Address::Domain("www.example.com".into()), 443),
    };
    let mut seeds = base_seeds();
    let mut wire = Vec::new();
    encode_vmess_header(
        &header, &cmd_key, &auth_id, &[0x33; 8], &[0u8; 3], &mut wire,
    )
    .expect("vmess header");
    seeds.push(wire);
    let mut plain = Vec::new();
    xrustcore_proxy::vmess::encode_request_header_plain(&header, &[0u8; 5], &mut plain)
        .expect("plain header");
    seeds.push(plain);
    let keys = VmessBodyKeys::request([0x41; 16], [0x42; 16]);
    for security in [SecurityType::Aes128Gcm, SecurityType::ChaCha20Poly1305] {
        let options = RequestOption::NONE
            | RequestOption::CHUNK_MASKING
            | RequestOption::GLOBAL_PADDING
            | RequestOption::AUTHENTICATED_LENGTH;
        let mut writer = VmessBodyWriter::new(security, options, &keys).expect("writer");
        let mut chunk = Vec::new();
        writer
            .write_chunk_with(&[0x55; 1024], &mut chunk, &mut |_| {})
            .expect("chunk");
        seeds.push(chunk);
    }
    run_target(
        "vmess_headers_and_body_chunks",
        0x1002,
        1500,
        4096,
        &seeds,
        |input| {
            let _ = decode_vmess_plain(input);
            let _ = decode_vmess_header(input, &cmd_key);
            let _ = decode_vmess_response(input, &[0x51; 16], &[0x52; 16], 0xab);
            let _ = decode_vmess_response_plain(input, input.first().copied().unwrap_or(0));
            let _ = open_aead_request_header(&cmd_key, &auth_id, input);
            let mut plain_parser = PlainChunkSizeParser::new();
            let _ = plain_parser.decode(input);
            let mut shake = ShakeSizeParser::new(&[0x61; 16]);
            if let Ok(_size) = shake.decode(input) {
                let _ = ChunkSizeEncoder::size_bytes(&shake);
            }
            for option in [
                RequestOption::NONE,
                RequestOption::CHUNK_MASKING | RequestOption::GLOBAL_PADDING,
                RequestOption::AUTHENTICATED_LENGTH
                    | RequestOption::CHUNK_MASKING
                    | RequestOption::GLOBAL_PADDING,
            ] {
                if let Ok(mut reader) = VmessBodyReader::new(SecurityType::Aes128Gcm, option, &keys)
                    && let Ok(decoded) = reader.decode_size(input)
                {
                    assert!(decoded.ciphertext_len() <= 8192);
                    let _ =
                        reader.open_payload(input.get(..decoded.ciphertext_len()).unwrap_or(input));
                }
            }
        },
    );
}

#[test]
fn fuzz_trojan_headers_and_udp() {
    let password = "fuzz-password";
    let expected = hash_password(password);
    let mut seeds = base_seeds();
    let header = xrustcore_proxy::trojan::RequestHeader::new(
        password,
        TrojanCommand::Tcp,
        dest(Network::Tcp, Address::Domain("www.example.com".into()), 443),
    );
    let mut wire = Vec::new();
    encode_trojan_header(&header, &mut wire).expect("encode");
    seeds.push(wire);
    let udp = dest(Network::Udp, Address::Domain("dns.example.com".into()), 53);
    let mut udp_wire = Vec::new();
    encode_trojan_udp(&udp, &[0x21; 1200], &mut udp_wire).expect("encode udp");
    seeds.push(udp_wire);
    seeds.push(expected.to_vec());
    run_target(
        "trojan_headers_and_udp",
        0x1003,
        2000,
        2048,
        &seeds,
        |input| {
            let _ = parse_password_hash(input);
            let _ = verify_password_hash(&expected, input);
            if let Ok((decoded, consumed)) = decode_trojan_header(input, &expected) {
                assert!(consumed <= input.len());
                assert_eq!(decoded.destination.network, Network::Tcp);
            }
            if let Ok((packet, consumed)) = decode_trojan_udp(input) {
                assert_eq!(consumed, input.len().min(consumed));
                assert!(consumed <= input.len());
                assert!(packet.payload.len() <= xrustcore_proxy::trojan::MAX_UDP_PAYLOAD);
            }
        },
    );
}

#[test]
fn fuzz_socks_and_http_codecs() {
    let request = xrustcore_proxy::socks::SocksRequest {
        command: xrustcore_proxy::socks::SocksCommand::Connect,
        destination: dest(Network::Tcp, Address::Domain("www.example.com".into()), 443),
    };
    let mut seeds = base_seeds();
    let mut wire = Vec::new();
    encode_greeting(&[0, 2], &mut wire).expect("greeting");
    seeds.push(wire);
    let mut wire = Vec::new();
    encode_socks5_request(&request, &mut wire).expect("socks req");
    seeds.push(wire);
    seeds.push(
        b"CONNECT www.example.com:443 HTTP/1.1\r\nHost: www.example.com:443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
            .to_vec(),
    );
    seeds.push(b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec());
    seeds.push(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n".to_vec());
    run_target(
        "socks_and_http_codecs",
        0x1004,
        2500,
        2048,
        &seeds,
        |input| {
            let _ = decode_greeting(input);
            let _ = decode_method_selection(input);
            let _ = decode_auth(input);
            let _ = decode_auth_reply(input);
            let _ = decode_socks5_request(input);
            let _ = decode_socks5_reply(input);
            let _ = decode_udp_header(input);
            let _ = decode_udp_packet(input);
            let _ = decode_socks4_request(input);
            let _ = decode_socks4_reply(input);
            if let Ok((_, consumed)) = decode_http_request(input) {
                assert!(consumed <= input.len());
            }
            if let Ok((_, consumed)) = decode_http_response(input) {
                assert!(consumed <= input.len());
            }
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = parse_basic_authorization(text);
            }
        },
    );
}

#[test]
fn fuzz_shadowsocks_legacy_codecs() {
    let master = ss_derive_key(b"fuzz-password", 32).expect("key");
    let mut seeds = base_seeds();
    for method in LegacyMethod::ALL {
        let key = &master[..method.key_len()];
        let salt = vec![0x61u8; method.iv_len()];
        let mut wire = Vec::new();
        encode_tcp_request_header(
            method,
            key,
            &salt,
            &dest(Network::Tcp, Address::Domain("example.com".into()), 443),
            &mut wire,
        )
        .expect("tcp req");
        seeds.push(wire);
        let mut udp = Vec::new();
        encode_ss_udp(
            method,
            key,
            &salt,
            &dest(Network::Udp, Address::Domain("dns.example.com".into()), 53),
            &[0x31; 100],
            &mut udp,
        )
        .expect("udp");
        seeds.push(udp);
    }
    run_target(
        "shadowsocks_legacy_codecs",
        0x1005,
        1500,
        4096,
        &seeds,
        |input| {
            for method in LegacyMethod::ALL {
                let key = &master[..method.key_len()];
                let _ = decode_ss_udp(method, key, input);
                let _ = decode_tcp_request_header(method, key, input);
                if input.len() >= method.iv_len() {
                    let salt = &input[..method.iv_len()];
                    let body = &input[method.iv_len()..];
                    if let Ok(mut reader) = AeadStreamReader::new(method, key, salt) {
                        let _ = reader.peek_chunk_payload_len(body);
                        let mut output = Vec::new();
                        if let Ok(chunk) = reader.open_chunk(body, &mut output) {
                            match chunk {
                                DecodedChunk::Data {
                                    consumed,
                                    payload_len,
                                } => {
                                    assert_eq!(output.len(), payload_len);
                                    assert!(consumed <= body.len());
                                }
                                DecodedChunk::End { consumed } => {
                                    assert_eq!(consumed, 18);
                                    assert!(consumed <= body.len());
                                }
                            }
                        }
                    }
                }
            }
        },
    );
}

#[test]
fn fuzz_shadowsocks_2022_codecs() {
    let now = 1_700_000_000i64;
    let destinations = dest(Network::Udp, Address::Domain("dns.example.com".into()), 53);
    let mut seeds = base_seeds();
    let methods = [
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    ];
    for name in methods {
        let method = CipherMethod::parse(name).expect("method");
        let psk = vec![0x71u8; method.key_salt_length()];
        let salt = vec![0x72u8; method.key_salt_length()];
        let mut tcp = Vec::new();
        encode_ss2022_request(
            method,
            std::slice::from_ref(&psk),
            &dest(Network::Tcp, Address::Domain("example.com".into()), 443),
            &salt,
            now as u64,
            &[],
            b"hello",
            &mut tcp,
        )
        .expect("request");
        seeds.push(tcp);
        let mut udp = Vec::new();
        let nonce = [0x73u8; 24];
        encode_ss2022_udp(
            method,
            std::slice::from_ref(&psk),
            1,
            2,
            now as u64,
            &[],
            &destinations,
            &[0x74; 1200],
            method.is_chacha().then_some(&nonce),
            &mut udp,
        )
        .expect("udp");
        seeds.push(udp);
    }
    run_target(
        "shadowsocks_2022_codecs",
        0x1006,
        1200,
        4096,
        &seeds,
        |input| {
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = parse_key(text, 16);
                let _ = parse_key(text, 32);
                let _ = parse_psk_list(text, 16);
            }
            for name in [
                "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305",
            ] {
                let method = CipherMethod::parse(name).expect("method");
                let psk = vec![0x71u8; method.key_salt_length()];
                let _ = decode_client_request(method, &psk, input, now);
                let _ = decode_client_request_with_user_psk(method, &psk, input, now, |_| {
                    Some(vec![0x71u8; method.key_salt_length()])
                });
                let _ = decode_client_udp_packet(method, &psk, input, now);
                let _ = decode_server_udp_packet(method, &psk, input, 0, now);
                if input.len() >= method.key_salt_length() * 2 {
                    let len = method.key_salt_length();
                    let client_salt = &input[..len];
                    let server_salt = &input[len..2 * len];
                    let rest = &input[2 * len..];
                    let _ = decode_server_fixed_header(
                        method,
                        &psk,
                        client_salt,
                        server_salt,
                        rest,
                        now,
                    );
                    let _ = decode_server_response(method, &psk, client_salt, input, now);
                    let _ = decrypt_eih(method, &psk, client_salt, rest);
                    let raw_header = [0x7au8; 16];
                    let _ = decrypt_udp_eih(method, &psk, &raw_header, rest);
                }
            }
        },
    );
}

#[test]
fn fuzz_mux_and_xudp_frames() {
    let mut seeds = base_seeds();
    let metadata = FrameMetadata {
        session_id: 7,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        target: Some(dest(
            Network::Tcp,
            Address::Domain("www.example.com".into()),
            443,
        )),
        global_id: None,
        endpoints: None,
    };
    let mut frame = Vec::new();
    xrustcore_mux::encode_frame(&metadata, Some(&[0x33; 512]), &mut frame).expect("frame");
    seeds.push(frame);
    let mut frame = Vec::new();
    let udp = dest(Network::Udp, Address::Domain("dns.example.com".into()), 53);
    encode_new(&udp, [9; 8], &[0x44; 1200], &mut frame).expect("xudp new");
    seeds.push(frame);
    let mut frame = Vec::new();
    encode_keep(Some(&udp), &[0x45; 100], &mut frame).expect("xudp keep");
    seeds.push(frame);
    let mut keepalive = Vec::new();
    xrustcore_mux::encode_frame(
        &FrameMetadata {
            session_id: 0,
            status: SessionStatus::KeepAlive,
            option: FrameOption::NONE,
            target: None,
            global_id: None,
            endpoints: None,
        },
        None,
        &mut keepalive,
    )
    .expect("keepalive");
    seeds.push(keepalive);
    run_target("mux_and_xudp_frames", 0x1007, 2500, 4096, &seeds, |input| {
        for read_endpoints in [false, true] {
            if let Ok(decoded) = xrustcore_mux::decode_frame(input, read_endpoints) {
                assert!(decoded.consumed <= input.len());
                if let Some(payload) = decoded.payload {
                    assert!(payload.len() <= xrustcore_mux::MAX_FRAME_PAYLOAD_SIZE);
                }
            }
            if let Ok((_, consumed)) = xrustcore_mux::decode_metadata(input, read_endpoints) {
                assert!(consumed <= input.len());
            }
        }
    });
}

#[test]
fn fuzz_hysteria_protocol() {
    let mut seeds = base_seeds();
    let mut wire = Vec::new();
    encode_varint(12345, &mut wire).expect("varint");
    seeds.push(wire);
    seeds.push(encode_hysteria_request("example.com:443", &[0u8; 64]).expect("request"));
    seeds.push(encode_hysteria_response(false, b"ok", &[0u8; 128]).expect("response"));
    // Minimal UDP message: session id, packet id, fragment id/count, address length + address, data.
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&1u32.to_be_bytes());
    datagram.extend_from_slice(&2u16.to_be_bytes());
    datagram.extend_from_slice(&[0, 1]);
    datagram.push(0x0b); // address length varint (11)
    datagram.extend_from_slice(b"example.com");
    datagram.extend_from_slice(&[0x55; 64]);
    seeds.push(datagram);
    run_target("hysteria_protocol", 0x1008, 2500, 4096, &seeds, |input| {
        let _ = decode_varint(input);
        if let Ok((_, consumed)) = decode_hysteria_request(input) {
            assert!(consumed <= input.len());
        }
        if let Ok((_, consumed)) = decode_hysteria_response(input) {
            assert!(consumed <= input.len());
        }
        if let Ok(message) = UdpMessage::decode(input) {
            let mut defragger = Defragger::default();
            let _ = defragger.feed(message);
        }
    });
}

#[test]
fn fuzz_dns_wire_parser() {
    let mut seeds = base_seeds();
    let query = Message::query("www.example.com", RecordType::A).expect("query");
    seeds.push(query.to_bytes().expect("query bytes"));
    let mut response = query.clone();
    response.header.id = 0x1234;
    response.header.flags = xrustcore_dns::wire::Header::RESPONSE;
    response.answers.push(Record {
        name: Name::new("www.example.com").expect("name"),
        class: RecordClass::IN,
        ttl: 300,
        data: RecordData::A(Ipv4Addr::new(93, 184, 216, 34)),
    });
    response.additionals.push(Record {
        name: Name::new(".").expect("root"),
        class: RecordClass(512),
        ttl: 0,
        data: RecordData::Opt(vec![]),
    });
    seeds.push(response.to_bytes().expect("response bytes"));
    seeds.push(from_hex(
        "00010100000100000000000003777777076578616d706c6503636f6d0000010001",
    ));
    run_target("dns_wire_parser", 0x1009, 2500, 2048, &seeds, |input| {
        if let Ok(message) = Message::parse(input) {
            let bytes = message.to_bytes().expect("parsed message serializes");
            assert!(bytes.len() <= 65535);
            let reparsed = Message::parse(&bytes).expect("serialized message reparses");
            assert_eq!(reparsed.counts(), message.counts());
        }
        if let Ok(text) = std::str::from_utf8(input) {
            let _ = Name::new(text);
        }
    });
}

#[test]
fn fuzz_geodata_protobuf() {
    let mut seeds = base_seeds();
    let ip_list = GeoIpList {
        entry: vec![GeoIp {
            code: "PRIVATE".into(),
            cidr: vec![Cidr {
                ip: vec![10, 0, 0, 0],
                prefix: 8,
            }],
            reverse_match: false,
        }],
    };
    let site_list = GeoSiteList {
        entry: vec![GeoSite {
            code: "EXAMPLE".into(),
            domain: vec![
                Domain {
                    r#type: Type::Domain.into(),
                    value: "example.com".into(),
                    attribute: vec![],
                },
                Domain {
                    r#type: Type::Regex.into(),
                    value: "^rx[0-9]+\\.test$".into(),
                    attribute: vec![],
                },
            ],
        }],
    };
    let ip_bytes = ip_list.encode_to_vec();
    let site_bytes = site_list.encode_to_vec();
    seeds.push(ip_bytes.clone());
    seeds.push(site_bytes.clone());
    let mut both = ip_bytes.clone();
    both.extend_from_slice(&site_bytes);
    seeds.push(both);
    run_target("geodata_protobuf", 0x100a, 1500, 2048, &seeds, |input| {
        let _ = GeoIpDb::from_bytes(input);
        let _ = GeoSiteDb::from_bytes(input);
        let _ = GeoData::from_bytes(input, input);
        let _ = GeoData::from_bytes(input, input.get(input.len() / 2..).unwrap_or(input));
    });
}

#[test]
fn fuzz_config_formats_and_build() {
    let seeds = config_seeds();
    run_target(
        "config_formats_and_build",
        0x100b,
        1000,
        8192,
        &seeds,
        |input| {
            for format in [ConfigFormat::Json, ConfigFormat::Yaml, ConfigFormat::Toml] {
                if let Ok(value) = load_bytes(input, format, &LoadOptions::default())
                    && format == ConfigFormat::Json
                {
                    let _ = build_config(&value);
                }
            }
            let _ = load_bytes(
                input,
                ConfigFormat::Json,
                &LoadOptions::default().with_strict_json(true),
            );
        },
    );
}

#[test]
fn fuzz_proto_and_typed_messages() {
    let mut seeds = base_seeds();
    let proto = CoreConfig::default();
    seeds.push(proto.encode_to_vec());
    let chimera = ChimeraProto {
        host: "example.com".into(),
        path: "/api".into(),
        token: "token".into(),
        route12: Some(Route12 {
            version: 1,
            sni: "example.com".into(),
            key: "11".repeat(32),
            direct: "full-or-resume".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    seeds.push(chimera.encode_to_vec());
    let packed = TypedMessage::pack(&Addons {
        flow: "xtls-rprx-vision".into(),
        ..Default::default()
    });
    seeds.push(packed.value.clone());
    run_target(
        "proto_and_typed_messages",
        0x100c,
        1500,
        4096,
        &seeds,
        |input| {
            if let Ok(config) = CoreConfig::decode(input) {
                let _ = config.encode_to_vec();
            }
            if let Ok(chimera) = ChimeraProto::decode(input) {
                let _ = chimera.encode_to_vec();
            }
            let message = TypedMessage {
                r#type: "xray.proxy.vless.encoding.Addons".into(),
                value: input.to_vec(),
            };
            let _ = message.unpack::<Addons>();
            let _ = message.unpack_dynamic();
            let message = TypedMessage {
                r#type: "xray.core.Config".into(),
                value: input.to_vec(),
            };
            let _ = message.unpack_dynamic();
        },
    );
}

#[test]
fn fuzz_utls_route12_and_chimera_front_door() {
    let golden = include_bytes!("../../xrustcore-utls/tests/go/chrome155.bin");
    let probe = build_client_hello(
        ClientHelloSpec::Chrome155,
        &xrustcore_utls::ClientHelloParams::new(ClientHelloSpec::Chrome155, "example.com")
            .expect("params"),
    )
    .expect("hello");
    let route12 = Route12Config::try_from(Route12 {
        version: 1,
        sni: "example.com".into(),
        key: "11".repeat(32),
        direct: "tls13-full".into(),
        ..Default::default()
    })
    .expect("route12");
    let mut signed = route12
        .custom_hello([0x11; 32], &[], Some([0x22; 32]))
        .expect("custom hello");
    route12
        .sign_client_hello(&mut signed, 1_700_000_000)
        .expect("sign");
    let mut seeds = base_seeds();
    seeds.push(golden.to_vec());
    seeds.push(probe);
    seeds.push(signed);
    run_target(
        "utls_route12_and_chimera_front_door",
        0x100d,
        1500,
        4096,
        &seeds,
        |input| {
            let _ = parse_client_hello(input);
            let _ = agent_len(input);
            let _ = parse_route12d_hello(input);
            let _ = route12.verify_client_hello(input, 1_700_000_000);
            let _ = route12_verified_bucket(&[0x11; 32], input, 1_700_000_000);
            let offset = input.len().saturating_sub(32);
            let _ = route12_mac(&[0x11; 32], 0, input, offset, 32);
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = valid_route_sni(text);
                let _ = BreakerId::parse(text);
                let _ = valid_http_host(text, "example.com");
                let _ = valid_http_host("example.com", text);
                let config = RealityClientConfig::new(text.to_string(), [0; 32], [0; 8]);
                let _ = config.validate();
            }
            if let Ok((_, receipt)) =
                xrustcore_transport::chimera::companion::challenge("token", 1, [0u8; 7], |_, _| {
                    Ok([0u8; 26])
                })
            {
                let _ = receipt.verify(input);
            }
            if input.len() >= 6 {
                let id = u16::from_be_bytes([input[0], input[1]]);
                let _ = id;
            }
        },
    );
}

#[test]
fn fuzz_finalmask_and_xdns() {
    let mut seeds = base_seeds();
    let sudoku = Sudoku::new(SudokuConfig {
        password: "fuzz".into(),
        ascii: "ascii".into(),
        ..Default::default()
    })
    .expect("sudoku");
    let wire = sudoku.encode_datagram(&[0x44; 256]).expect("sudoku encode");
    seeds.push(wire);
    let xdns = XdnsDomainCodec::new(&XdnsDomain {
        name: "t.example".into(),
        len_limit: 253,
        label_limit: 63,
        types: vec![1, 28],
        edns0: 0,
        alphabet: String::new(),
    })
    .expect("xdns domain");
    let capacity = xdns.capacity();
    let sample = vec![0x55; 64.min(capacity)];
    seeds.push(xdns.encode(&sample).expect("xdns encode").into_bytes());
    run_target("finalmask_and_xdns", 0x100e, 1200, 2048, &seeds, |input| {
        let _ = sudoku.decode_datagram(input);
        if !input.is_empty()
            && input.len() <= 8192 / 4
            && let Ok(wire) = sudoku.encode_datagram(input)
        {
            assert_eq!(sudoku.decode_datagram(&wire).expect("roundtrip"), input);
        }
        if let Ok(text) = std::str::from_utf8(input) {
            let _ = xdns.decode(text);
            let _ = parse_turn_server(text);
        }
        if !input.is_empty() && input.len() <= capacity {
            let encoded = xdns.encode(input).expect("xdns encode");
            assert_eq!(xdns.decode(&encoded).as_deref(), Some(input));
        }
        let mut rest = input;
        let _ = xmc_varint(&mut rest);
    });
}

#[test]
fn fuzz_tun_packet_parsers() {
    let mut seeds = base_seeds();
    let src: IpAddr = "10.0.0.1".parse().expect("ip");
    let dst: IpAddr = "10.0.0.2".parse().expect("ip");
    let tcp = build_tcp_segment(
        src,
        dst,
        1234,
        443,
        1,
        1,
        TcpFlags::SYN,
        65535,
        &[2, 4, 0x05, 0xb4, 1, 3, 3, 7, 1, 1, 4, 2],
        &[0x33; 64],
    )
    .expect("tcp");
    let ipv4 = build_ip_packet(src, dst, PROTO_TCP, &tcp).expect("ipv4");
    seeds.push(tcp);
    seeds.push(ipv4);
    let udp = build_udp_datagram(src, dst, 5353, 53, &[0x44; 128]).expect("udp");
    seeds.push(udp.clone());
    seeds.push(build_ip_packet(src, dst, PROTO_UDP, &udp).expect("ipv4 udp"));
    let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34, 0, 1];
    icmp.extend_from_slice(&[0x55; 32]);
    seeds.push(icmp.clone());
    seeds.push(build_ip_packet(src, dst, PROTO_ICMP, &icmp).expect("ipv4 icmp"));
    let v6src: IpAddr = "fd00::1".parse().expect("ipv6");
    let v6dst: IpAddr = "fd00::2".parse().expect("ipv6");
    seeds.push(build_ip_packet(v6src, v6dst, PROTO_UDP, &udp).expect("ipv6"));
    seeds.push(vec![0x60, 0, 0, 0, 0, 8, 17, 64]);
    run_target("tun_packet_parsers", 0x100f, 2500, 2048, &seeds, |input| {
        if let Ok(packet) = parse_ip_packet(input) {
            let _ = packet.verify_transport();
            assert!(packet.total_len <= input.len());
        }
        if let Ok(seg) = parse_tcp_segment(input) {
            assert!(seg.header_len <= input.len());
            assert!(seg.payload.len() <= input.len());
        }
        let _ = parse_tcp_options(input);
        if let Ok(datagram) = parse_udp_datagram(input) {
            assert!(usize::from(datagram.length) <= input.len());
        }
        let _ = parse_icmp_echo(input, false);
        let _ = parse_icmp_echo(input, true);
        let _ = parse_icmp_error(input, false);
        let _ = parse_icmp_error(input, true);
        let _ = build_echo_reply_probe(input);
    });
}

fn build_echo_reply_probe(input: &[u8]) -> Result<(), xrustcore_tun::PacketError> {
    let src: IpAddr = "10.0.0.1".parse().expect("ip");
    let dst: IpAddr = "10.0.0.2".parse().expect("ip");
    xrustcore_tun::icmp::build_echo_reply(src, dst, input, false).map(|_| ())
}

#[test]
fn fuzz_wireguard_wire_and_device() {
    let secret = |id: u8| SecretKey::from_bytes([id; 32]).expect("key");
    let key = |id: u8| secret(id).public_key();
    let mut cfg = DeviceConfig::new(secret(1));
    let mut peer = PeerConfig::new(key(2));
    peer.pre_shared_key = PresharedKey::from_bytes([7; 32]);
    peer.allowed_ips
        .push("10.0.0.2/32".parse().expect("prefix"));
    peer.endpoint = Some("udp:192.0.2.2:51820".parse().expect("endpoint"));
    cfg.is_client = true;
    cfg.peers.push(peer);
    let mut device = WireGuardDevice::new(cfg).expect("device");

    let mut server_cfg = DeviceConfig::new(secret(2));
    let mut server_peer = PeerConfig::new(key(1));
    server_peer.pre_shared_key = PresharedKey::from_bytes([7; 32]);
    server_peer
        .allowed_ips
        .push("10.0.0.1/32".parse().expect("prefix"));
    server_cfg.peers.push(server_peer);
    let mut server = WireGuardDevice::new(server_cfg).expect("server");

    let time = |seconds: u64| Time {
        monotonic: Duration::from_secs(seconds),
        unix: Duration::from_secs(1_700_000_000 + seconds),
    };
    let client_addr: std::net::SocketAddr = "192.0.2.1:51820".parse().expect("addr");
    let server_addr: std::net::SocketAddr = "192.0.2.2:51820".parse().expect("addr");
    let mut seeds = base_seeds();
    let init = device.initiate(key(2), time(0)).expect("initiate");
    seeds.push(init.bytes.clone());
    let Event::Transmit(response) = server
        .handle_udp_packet(client_addr, &init.bytes, time(0))
        .expect("response")
    else {
        panic!("expected handshake response");
    };
    seeds.push(response.bytes.clone());
    let Event::Transmit(confirm) = device
        .handle_udp_packet(server_addr, &response.bytes, time(0))
        .expect("confirm")
    else {
        panic!("expected confirm");
    };
    seeds.push(confirm.bytes.clone());
    let _ = server.handle_udp_packet(client_addr, &confirm.bytes, time(0));
    let mut ip = vec![0x45, 0, 0, 21, 0, 0, 0, 0, 64, 17, 0, 0];
    ip.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2, 0x42]);
    if let Ok(Some(transport)) = device.encapsulate_ip(&ip, time(1)) {
        seeds.push(transport.bytes);
    }
    let _ = server.handle_udp_packet(client_addr, &seeds[0], time(6));
    let mut counter = 0u64;
    run_target(
        "wireguard_wire_and_device",
        0x1010,
        1000,
        2048,
        &seeds,
        |input| {
            let _ = WireGuardMessage::parse(input);
            let _ = xrustcore_wireguard::packet_addresses(input);
            counter += 1;
            let now = time(10 + counter / 100);
            let _ = handle_packet(&mut device, server_addr, input, now);
            let _ = handle_packet(&mut server, client_addr, input, now);
            let _ = device.encapsulate_ip(input, now);
            if counter.is_multiple_of(64) {
                let _ = device.poll_timeout(now);
                let _ = server.poll_timeout(now);
            }
        },
    );
}

fn handle_packet(
    device: &mut WireGuardDevice,
    src: std::net::SocketAddr,
    packet: &[u8],
    now: Time,
) -> Result<Event, xrustcore_wireguard::Error> {
    device.handle_udp_packet(src, packet, now)
}

struct VisionRng(xrustcore_bench::fuzz::Rng);

impl RandomSource for VisionRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VisionError> {
        self.0.fill(dest);
        Ok(())
    }
}

#[test]
fn fuzz_vision_padding_and_tls_filter() {
    let uuid = [0x11; 16];
    let seed = TestSeed::DEFAULT;
    let mut rng = VisionRng(xrustcore_bench::fuzz::Rng::new(9));
    let mut uuid_slot = Some(uuid);
    let block = xtls_padding(
        &[0x66; 128],
        PaddingCommand::End,
        Some(&mut uuid_slot),
        false,
        &seed,
        &mut rng,
    )
    .expect("padding");
    let mut seeds = base_seeds();
    seeds.push(block);
    let mut tls_record = vec![0x17, 0x03, 0x03, 0x00, 0x20];
    tls_record.extend_from_slice(&[0x77; 32]);
    seeds.push(tls_record);
    seeds.push(vec![0x16, 0x03, 0x03, 0x00, 0x40, 0x02]);
    run_target(
        "vision_padding_and_tls_filter",
        0x1011,
        1500,
        2048,
        &seeds,
        |input| {
            for uplink in [true, false] {
                let mut state = TrafficState::new(uuid);
                let _ = xtls_unpadding(&mut state, input, uplink);
                let _ = finish_unpadding(&mut state, uplink);
                let mut filter = TlsFilter::new();
                filter.feed(&mut state, input);
                filter.finish(&mut state);
                assert!(filter.buffered_len() <= 16_640);
                let mut state = TrafficState::new(uuid);
                xtls_filter_tls(&mut state, &[input]);
            }
            let _ = tls_record_end(&[input], 0, 0x17);
            let _ = reshape_multi_buffer(vec![input.to_vec()]);
        },
    );
}

#[test]
fn fuzz_util_base64_uuid_and_ech() {
    let mut seeds = base_seeds();
    seeds.push(b"11111111-1111-4111-8111-111111111111".to_vec());
    seeds.push(b"Zm9vYmFy".to_vec());
    seeds.push(b"base64:Zm9vYmFy".to_vec());
    seeds.push(b"base64+gzip:H4sIAAAAAAAC/6oADACDFtyMAQAAAA==".to_vec());
    seeds.push(b"example".to_vec());
    seeds.push(vec![0xfe, 0x0d, 0, 0, 0, 0]);
    run_target(
        "util_base64_uuid_and_ech",
        0x1012,
        2500,
        1024,
        &seeds,
        |input| {
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = Uuid::parse_xray(text);
                let _ = text.parse::<Uuid>();
                if let Ok(uuid) = Uuid::parse_xray(text) {
                    let rendered = uuid.to_string();
                    assert_eq!(Uuid::parse_xray(&rendered).expect("render parses"), uuid);
                }
                for codec in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
                    let _ = codec.decode(text);
                }
                assert!(decode_xray(text, false, 256).map_or(true, |out| out.len() <= 256));
                assert!(decode_xray(text, true, 256).map_or(true, |out| out.len() <= 256));
                let _ = EncryptionConfig::parse_client(text);
                let _ = EncryptionConfig::parse_server(text);
            }
            let _ = xrustcore_tls::ech::client_config(input);
            let _ = xrustcore_tls::ech::ServerKeys::parse(input);
        },
    );
}

#[test]
fn fuzz_vless_encryption_config_strings() {
    let mut seeds = base_seeds();
    seeds.push(b"none".to_vec());
    seeds.push(
        b"mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_vec(),
    );
    seeds.push(
        b"mlkem768x25519plus.xorpub.0rtt.100-600.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            .to_vec(),
    );
    run_target(
        "vless_encryption_config_strings",
        0x1013,
        1500,
        1024,
        &seeds,
        |input| {
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = EncryptionConfig::parse_client(text);
                let _ = EncryptionConfig::parse_server(text);
            }
        },
    );
}

#[test]
fn property_valid_encoders_roundtrip() {
    // Fixed valid inputs: encode -> decode must reproduce the semantic value.
    let uuid = VlessUuid::from_bytes([0x7a; 16]);
    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid,
        addons: VlessAddons {
            flow: XRV_FLOW.into(),
            ..Default::default()
        },
        command: RequestCommand::Tcp,
        destination: dest(Network::Tcp, Address::Domain("example.com".into()), 443),
    };
    let mut wire = Vec::new();
    encode_vless_header(&header, &mut wire).expect("encode");
    let (decoded, consumed) = decode_vless_header(&wire).expect("decode");
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded, header);

    let address = Address::Domain("example.com".into());
    for codec in [AddressCodec::Socks, AddressCodec::Xray] {
        let mut out = Vec::new();
        codec
            .encode(&address, Port::new(443), &mut out)
            .expect("addr encode");
        let (decoded_address, port, consumed) = codec.decode(&out).expect("addr decode");
        assert_eq!(consumed, out.len());
        assert_eq!(decoded_address, address);
        assert_eq!(port, Port::new(443));
    }

    let mut mux = Vec::new();
    let metadata = FrameMetadata {
        session_id: 1,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        target: Some(dest(Network::Tcp, address.clone(), 443)),
        global_id: None,
        endpoints: None,
    };
    xrustcore_mux::encode_frame(&metadata, Some(b"hello"), &mut mux).expect("mux encode");
    let decoded = xrustcore_mux::decode_frame(&mux, false).expect("mux decode");
    assert_eq!(decoded.metadata.session_id, metadata.session_id);
    assert_eq!(decoded.payload, Some(b"hello".as_slice()));
    assert_eq!(decoded.consumed, mux.len());

    let dns = Message::query("example.com", RecordType::A).expect("query");
    let wire = dns.to_bytes().expect("dns");
    assert_eq!(Message::parse(&wire).expect("dns parse"), dns);
}
