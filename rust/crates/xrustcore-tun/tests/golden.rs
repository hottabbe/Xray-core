use std::time::Duration;

use xrustcore_tun::{
    checksum,
    icmp::parse_icmp_echo,
    ip::{
        PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, Reassembler, build_ip_packet, fragment_packet,
        ipv4_header_checksum_valid, parse_ip_packet, verify_transport_payload,
    },
    tcp::{
        TcpFlags, build_tcp_segment, encode_mss_option, encode_sack_permitted_option,
        encode_timestamp_option, encode_window_scale_option, parse_tcp_options, parse_tcp_segment,
    },
    udp::{build_udp_datagram, parse_udp_datagram},
};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

// Golden vectors produced by a temporary Go test in proxy/tun using the
// original unexported helpers (sum/checksum/putIPHeader/transportChecksum/split).

const CHECKSUMS: &[(usize, u64, u16)] = &[
    (0, 0, 0xffff),
    (1, 1, 0xf4fe),
    (2, 2, 0xf4cd),
    (3, 3, 0x9fcc),
    (7, 7, 0x1689),
    (8, 8, 0x167a),
    (15, 15, 0x8c8b),
    (16, 16, 0x8c54),
    (31, 31, 0x98af),
    (64, 64, 0x2f50),
    (255, 255, 0xc026),
    (256, 256, 0xbf3f),
];

const TCP4SYN: &str = "4500003400004000400626c20a0000010a0000023039005010203040000000008002ffffea270000020405b40101040201030305";

const TCP6TS: &str = "6000000000250640fd000000000000000000000000000001fd00000000000000000000000000000200503039102030410a0b0c0d801812349e7700000101080a00000064000000c868656c6c6f";

const UDP4: &str = "4500002000000000401166cb0a0000010a00000214e90035000cfdf264617461";

const ICMP6: &str = "60000000000c3a40fd000000000000000000000000000001fd000000000000000000000000000002800094ae1234000170696e67";

const FRAG4_0: &str = "4500021400072000401144d00a0000010a00000204d2003503f04d81000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7";

const FRAG4_1: &str = "4500020400070040401164a00a0000010a000002f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7";

const FRAG6_0: &str = "6000000002082c40fd000000000000000000000000000001fd000000000000000000000000000002110000010000000904d2003503f0677f000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7";

const FRAG6_1: &str = "6000000001f82c40fd000000000000000000000000000001fd0000000000000000000000000000021100020000000009f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7";

#[test]
fn go_golden_checksums() {
    for &(n, init, expected) in CHECKSUMS {
        let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
        let got = checksum::checksum_from_sum(checksum::sum(&bytes, init));
        assert_eq!(got, expected, "checksum n={n} init={init}");
    }
}

#[test]
fn go_golden_ipv4_tcp_syn_packet() {
    let packet = hex(TCP4SYN);
    assert!(ipv4_header_checksum_valid(&packet).unwrap());
    let parsed = parse_ip_packet(&packet).unwrap();
    assert_eq!(parsed.version, 4);
    assert_eq!(parsed.protocol, PROTO_TCP);
    assert_eq!(parsed.source.to_string(), "10.0.0.1");
    assert_eq!(parsed.destination.to_string(), "10.0.0.2");
    assert_eq!(parsed.ttl, 64);
    assert!(parsed.verify_transport());
    assert!(verify_transport_payload(
        parsed.version,
        parsed.source,
        parsed.destination,
        parsed.protocol,
        parsed.payload
    ));
    let seg = parse_tcp_segment(parsed.payload).unwrap();
    assert_eq!(seg.source_port, 12345);
    assert_eq!(seg.destination_port, 80);
    assert_eq!(seg.seq, 0x1020_3040);
    assert_eq!(seg.ack, 0);
    assert_eq!(seg.flags, TcpFlags::SYN);
    assert_eq!(seg.window, 0xffff);
    assert_eq!(seg.options.mss, Some(1460));
    assert!(seg.options.sack_permitted);
    assert_eq!(seg.options.window_scale, Some(5));
    assert_eq!(seg.options_raw, [2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 5]);
    assert!(seg.payload.is_empty());

    let mut options = Vec::new();
    options.extend_from_slice(&encode_mss_option(1460));
    options.extend_from_slice(&encode_sack_permitted_option());
    options.extend_from_slice(&encode_window_scale_option(5));
    let rebuilt_seg = build_tcp_segment(
        parsed.source,
        parsed.destination,
        12345,
        80,
        0x1020_3040,
        0,
        TcpFlags::SYN,
        0xffff,
        &options,
        &[],
    )
    .unwrap();
    let rebuilt =
        build_ip_packet(parsed.source, parsed.destination, PROTO_TCP, &rebuilt_seg).unwrap();
    assert_eq!(rebuilt, packet);
}

#[test]
fn go_golden_ipv6_tcp_timestamps() {
    let packet = hex(TCP6TS);
    let parsed = parse_ip_packet(&packet).unwrap();
    assert_eq!(parsed.version, 6);
    assert_eq!(parsed.protocol, PROTO_TCP);
    assert_eq!(parsed.source.to_string(), "fd00::1");
    assert_eq!(parsed.destination.to_string(), "fd00::2");
    assert_eq!(parsed.ttl, 64);
    assert!(parsed.verify_transport());
    let seg = parse_tcp_segment(parsed.payload).unwrap();
    assert_eq!(seg.source_port, 80);
    assert_eq!(seg.destination_port, 12345);
    assert_eq!(seg.seq, 0x1020_3041);
    assert_eq!(seg.ack, 0x0a0b_0c0d);
    assert_eq!(seg.flags, TcpFlags::ACK | TcpFlags::PSH);
    assert_eq!(seg.window, 0x1234);
    assert_eq!(seg.options.timestamps, Some((100, 200)));
    assert_eq!(seg.payload, b"hello");
    let options = encode_timestamp_option(100, 200);
    let rebuilt_seg = build_tcp_segment(
        parsed.source,
        parsed.destination,
        80,
        12345,
        0x1020_3041,
        0x0a0b_0c0d,
        TcpFlags::ACK | TcpFlags::PSH,
        0x1234,
        &options,
        b"hello",
    )
    .unwrap();
    let rebuilt =
        build_ip_packet(parsed.source, parsed.destination, PROTO_TCP, &rebuilt_seg).unwrap();
    assert_eq!(rebuilt, packet);
}

#[test]
fn go_golden_ipv4_udp_and_ipv6_icmp() {
    let packet = hex(UDP4);
    assert!(ipv4_header_checksum_valid(&packet).unwrap());
    let parsed = parse_ip_packet(&packet).unwrap();
    assert_eq!(parsed.protocol, PROTO_UDP);
    assert!(parsed.verify_transport());
    let udp = parse_udp_datagram(parsed.payload).unwrap();
    assert_eq!(udp.source_port, 5353);
    assert_eq!(udp.destination_port, 53);
    assert_eq!(udp.payload, b"data");
    let seg = build_udp_datagram(parsed.source, parsed.destination, 5353, 53, b"data").unwrap();
    let rebuilt = build_ip_packet(parsed.source, parsed.destination, PROTO_UDP, &seg).unwrap();
    assert_eq!(rebuilt, packet);

    let packet = hex(ICMP6);
    let parsed = parse_ip_packet(&packet).unwrap();
    assert_eq!(parsed.protocol, PROTO_ICMPV6);
    assert!(parsed.verify_transport());
    let echo = parse_icmp_echo(parsed.payload, true).unwrap().unwrap();
    assert!(!echo.reply);
    assert_eq!(echo.identifier, 0x1234);
    assert_eq!(echo.sequence, 1);
    assert_eq!(echo.payload, b"ping");
}

#[test]
fn go_golden_fragments_roundtrip() {
    let payload: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();
    for (version, src, dst, frags, id, mtu) in [
        (
            4u8,
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            vec![hex(FRAG4_0), hex(FRAG4_1)],
            7u32,
            20 + 512,
        ),
        (
            6u8,
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            vec![hex(FRAG6_0), hex(FRAG6_1)],
            9u32,
            40 + 8 + 512,
        ),
    ] {
        let whole_udp = build_udp_datagram(src, dst, 1234, 53, &payload).unwrap();
        let whole = build_ip_packet(src, dst, PROTO_UDP, &whole_udp).unwrap();
        let rebuilt_fragments = fragment_packet(&whole, mtu, Some(id)).unwrap();
        assert_eq!(rebuilt_fragments, frags, "fragments v{version}");
        assert!(frags.iter().all(|f| f.len() <= mtu));
        for fragment in &frags {
            let parsed = parse_ip_packet(fragment).unwrap();
            assert!(parsed.fragment.is_some());
            if version == 4 {
                assert!(ipv4_header_checksum_valid(fragment).unwrap());
            }
        }
        let mut reassembler = Reassembler::default();
        let mut result = None;
        let order: Vec<usize> = (0..frags.len()).rev().collect();
        for index in order {
            let parsed = parse_ip_packet(&frags[index]).unwrap();
            if let Some(reassembled) = reassembler.add(&parsed, Duration::from_secs(1)).unwrap() {
                result = Some(reassembled);
            }
        }
        let done = result.expect("reassembled");
        assert_eq!(done.protocol, PROTO_UDP);
        assert_eq!(done.payload, whole_udp);
        assert!(verify_transport_payload(
            version,
            done.source,
            done.destination,
            done.protocol,
            &done.payload
        ));
        assert!(reassembler.is_empty());
    }
}

#[test]
fn go_golden_option_vectors() {
    // OPTIONS 0 2:05b4 4: (SACK permitted len 2, empty value)
    let parsed = parse_tcp_options(&[2, 4, 5, 0xb4, 1, 1, 4, 2]).unwrap();
    assert_eq!(parsed.mss, Some(1460));
    assert!(parsed.sack_permitted);
    // OPTIONS 1 8:00000064000000c8
    let parsed = parse_tcp_options(&[1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 200]).unwrap();
    assert_eq!(parsed.timestamps, Some((100, 200)));
    // OPTIONS 2 30:0102 2:05b4
    let parsed = parse_tcp_options(&[30, 4, 1, 2, 2, 4, 5, 0xb4]).unwrap();
    assert_eq!(parsed.mss, Some(1460));
    // OPTIONS 3 3:07
    let parsed = parse_tcp_options(&[3, 3, 7, 0]).unwrap();
    assert_eq!(parsed.window_scale, Some(7));
}
