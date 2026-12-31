//! Synthetic TSO/GSO/GRO microbenchmark for `xrustcore-tun`.
//!
//! Run with:
//! `cargo run --release --offline -p xrustcore-tun --example tso_bench`

use std::{
    hint::black_box,
    net::IpAddr,
    time::{Duration, Instant},
};

use xrustcore_tun::{
    GroCoalescer, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_GSO_UDP_L4, VirtioNetHdr,
    ip::{PROTO_TCP, PROTO_UDP, build_ip_packet},
    tcp::{TCP_ACK, TCP_PSH, TcpFlags, build_tcp_segment},
    udp::build_udp_datagram,
};

fn tcp_superpacket(
    source: &str,
    destination: &str,
    payload: &[u8],
) -> (VirtioNetHdr, Vec<u8>, usize) {
    let source: IpAddr = source.parse().unwrap();
    let destination: IpAddr = destination.parse().unwrap();
    let segment = build_tcp_segment(
        source,
        destination,
        12345,
        443,
        1000,
        77,
        TcpFlags(TCP_ACK | TCP_PSH),
        65535,
        &[],
        payload,
    )
    .unwrap();
    let packet = build_ip_packet(source, destination, PROTO_TCP, &segment).unwrap();
    let header = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: if source.is_ipv4() {
            VIRTIO_NET_HDR_GSO_TCPV4
        } else {
            VIRTIO_NET_HDR_GSO_TCPV6
        },
        hdr_len: if source.is_ipv4() { 40 } else { 60 },
        gso_size: 1360,
        csum_start: if source.is_ipv4() { 20 } else { 40 },
        csum_offset: 16,
        num_buffers: 0,
    };
    (
        header,
        packet,
        (payload.len() as f64 / 1360.0).ceil() as usize,
    )
}

fn udp_superpacket(payload: &[u8]) -> (VirtioNetHdr, Vec<u8>, usize) {
    let source: IpAddr = "10.0.0.1".parse().unwrap();
    let destination: IpAddr = "10.0.0.2".parse().unwrap();
    let segment = build_udp_datagram(source, destination, 12345, 53, payload).unwrap();
    let packet = build_ip_packet(source, destination, PROTO_UDP, &segment).unwrap();
    let header = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
        hdr_len: 28,
        gso_size: 1200,
        csum_start: 20,
        csum_offset: 6,
        num_buffers: 0,
    };
    (
        header,
        packet,
        (payload.len() as f64 / 1200.0).ceil() as usize,
    )
}

fn measure<F: FnMut() -> usize>(mut run: F, iterations: usize) -> (Duration, usize) {
    for _ in 0..64 {
        black_box(run());
    }
    let start = Instant::now();
    let mut total_segments = 0usize;
    for _ in 0..iterations {
        total_segments += black_box(run());
    }
    let elapsed = start.elapsed();
    (elapsed, total_segments)
}

fn report(name: &str, elapsed: Duration, iterations: usize, bytes: usize, segments: usize) {
    let seconds = elapsed.as_secs_f64();
    let per_iteration_us = seconds * 1e6 / iterations as f64;
    let mib_per_second = (bytes as f64 * iterations as f64 / (1024.0 * 1024.0)) / seconds;
    let ns_per_segment = seconds * 1e9 / (iterations * segments.max(1)) as f64;
    println!(
        "{name:<34} {per_iteration_us:8.2} us/pkt  {mib_per_second:8.1} MiB/s  {ns_per_segment:7.1} ns/seg  ({segments} seg)"
    );
}

fn main() {
    let payload: Vec<u8> = (0..64_000).map(|i| (i % 251) as u8).collect();
    let iterations = 3_000;

    let (tcp4_hdr, tcp4_packet, tcp4_segments) = tcp_superpacket("10.0.0.1", "10.0.0.2", &payload);
    let (tcp6_hdr, tcp6_packet, tcp6_segments) =
        tcp_superpacket("2001:db8::1", "2001:db8::2", &payload);
    let (udp_hdr, udp_packet, udp_segments) = udp_superpacket(&payload);

    // Prebuilt ordinary packets for the no-TSO baseline (clone/copy only).
    let mut ordinary_tcp: Vec<Vec<u8>> = Vec::new();
    let chunks: Vec<&[u8]> = payload.chunks(1360).collect();
    for (index, chunk) in chunks.iter().enumerate() {
        let source: IpAddr = "10.0.0.1".parse().unwrap();
        let destination: IpAddr = "10.0.0.2".parse().unwrap();
        let flags = if index + 1 == chunks.len() {
            TCP_ACK | TCP_PSH
        } else {
            TCP_ACK
        };
        let segment = build_tcp_segment(
            source,
            destination,
            12345,
            443,
            1000 + index as u32 * 1360,
            77,
            TcpFlags(flags),
            65535,
            &[],
            chunk,
        )
        .unwrap();
        ordinary_tcp.push(build_ip_packet(source, destination, PROTO_TCP, &segment).unwrap());
    }

    println!(
        "bytes/payload = {}, iterations = {iterations}",
        payload.len() + 40
    );
    let bytes = payload.len() + 40;

    let (elapsed, segs) = measure(
        || {
            tcp4_hdr
                .segment_payload(black_box(&tcp4_packet))
                .unwrap()
                .len()
        },
        iterations,
    );
    report(
        "TCPv4 GSO segmentation",
        elapsed,
        iterations,
        bytes,
        segs / iterations,
    );
    assert_eq!(segs / iterations, tcp4_segments);

    let (elapsed, segs) = measure(
        || {
            tcp6_hdr
                .segment_payload(black_box(&tcp6_packet))
                .unwrap()
                .len()
        },
        iterations,
    );
    report(
        "TCPv6 GSO segmentation",
        elapsed,
        iterations,
        bytes,
        segs / iterations,
    );
    assert_eq!(segs / iterations, tcp6_segments);

    let (elapsed, segs) = measure(
        || {
            udp_hdr
                .segment_payload(black_box(&udp_packet))
                .unwrap()
                .len()
        },
        iterations,
    );
    report(
        "UDP_L4 GSO segmentation",
        elapsed,
        iterations,
        bytes,
        segs / iterations,
    );
    assert_eq!(segs / iterations, udp_segments);

    // Pure copy baseline for the same total bytes.
    let mut destination = vec![0u8; tcp4_packet.len()];
    let (elapsed, _) = measure(
        || {
            destination.copy_from_slice(black_box(&tcp4_packet));
            black_box(&destination);
            destination.len()
        },
        iterations,
    );
    report("memcpy baseline", elapsed, iterations, bytes, tcp4_segments);

    // No-TSO baseline: cloning prebuilt ordinary packets (per-packet copy,
    // without header/checksum recomputation).
    let (elapsed, cloned) = measure(
        || {
            let mut count = 0usize;
            for packet in &ordinary_tcp {
                black_box(packet.clone());
                count += 1;
            }
            count
        },
        iterations,
    );
    report(
        "no-TSO prebuilt packet clones",
        elapsed,
        iterations,
        bytes,
        cloned / iterations,
    );
    assert_eq!(cloned / iterations, ordinary_tcp.len());

    // GRO: coalesce ordinary packets into one GSO superpacket.
    let mut coalescer = GroCoalescer::new();
    let (elapsed, coalesced) = measure(
        || {
            let packets = coalescer.coalesce(ordinary_tcp.clone());
            let gso = packets
                .iter()
                .filter(|packet| packet.header.is_some())
                .count();
            black_box(packets.len());
            gso
        },
        iterations,
    );
    report(
        "GRO coalescing (TCPv4)",
        elapsed,
        iterations,
        bytes,
        tcp4_segments,
    );
    assert_eq!(coalesced / iterations, 1);

    // GRO + segmentation round trip.
    let (elapsed, segs) = measure(
        || {
            let packets = coalescer.coalesce(ordinary_tcp.clone());
            let mut total = 0usize;
            for packet in packets {
                if let Some(header) = packet.header {
                    total += header.segment_payload(&packet.payload).unwrap().len();
                } else {
                    total += 1;
                }
            }
            total
        },
        iterations,
    );
    report(
        "GRO + GSO roundtrip (TCPv4)",
        elapsed,
        iterations,
        bytes,
        segs / iterations,
    );
}
