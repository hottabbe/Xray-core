use std::{net::SocketAddr, time::Duration};

use xrustcore_wireguard::{
    Datagram, DeviceConfig, Error, Event, PeerConfig, PresharedKey, PublicKey, SecretKey, Time,
    WireGuardDevice, wire::Message,
};

fn time(seconds: u64) -> Time {
    Time {
        monotonic: Duration::from_secs(seconds),
        unix: Duration::from_secs(1_700_000_000 + seconds),
    }
}

fn addr(id: u8) -> SocketAddr {
    ([192, 0, 2, id], 51820).into()
}

fn secret(id: u8) -> SecretKey {
    SecretKey::from_bytes([id; 32]).unwrap()
}

fn key(id: u8) -> PublicKey {
    secret(id).public_key()
}

fn config(local: u8, remote: u8) -> DeviceConfig {
    let mut device = DeviceConfig::new(secret(local));
    let mut peer = PeerConfig::new(key(remote));
    peer.pre_shared_key = PresharedKey::from_bytes([7; 32]);
    peer.allowed_ips
        .push(format!("10.0.0.{remote}/32").parse().unwrap());
    peer.allowed_ips
        .push(format!("fd00::{remote}/128").parse().unwrap());
    if local == 1 {
        peer.endpoint = Some(format!("udp:{}", addr(remote)).parse().unwrap());
        device.is_client = true;
    }
    device.peers.push(peer);
    device
}

fn pair() -> (WireGuardDevice, WireGuardDevice) {
    (
        WireGuardDevice::new(config(1, 2)).unwrap(),
        WireGuardDevice::new(config(2, 1)).unwrap(),
    )
}

fn ip(src: u8, dst: u8, marker: u8) -> Vec<u8> {
    vec![
        0x45, 0, 0, 21, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, src, 10, 0, 0, dst, marker,
    ]
}

fn ip6(src: u8, dst: u8) -> Vec<u8> {
    let mut packet = vec![0; 41];
    packet[0] = 0x60;
    packet[5] = 1;
    packet[6] = 58;
    packet[8] = 0xfd;
    packet[23] = src;
    packet[24] = 0xfd;
    packet[39] = dst;
    packet[40] = 42;
    packet
}

fn tx(event: Event) -> Datagram {
    let Event::Transmit(packet) = event else {
        panic!("expected outbound UDP packet")
    };
    packet
}

#[test]
fn live_peer_revocation_removes_keys_timers_and_only_its_prefixes() {
    let (mut client, mut server) = pair();
    let mut broad = PeerConfig::new(key(3));
    broad.allowed_ips.push("10.0.0.0/24".parse().unwrap());
    broad.allowed_ips.push("fd00::/64".parse().unwrap());
    server.add_peer(broad).unwrap();
    assert_eq!(
        server.peer_for_ip("10.0.0.1".parse().unwrap()),
        Some(key(1))
    );
    connect(&mut client, &mut server, time(0));
    let stale = client
        .encapsulate_ip(&ip(1, 2, 1), time(1))
        .unwrap()
        .unwrap();
    assert!(server.remove_peer(key(1)));
    assert!(!server.remove_peer(key(1)));
    assert_eq!(server.next_deadline(), None);
    for source in ["10.0.0.1", "fd00::1"] {
        assert_eq!(server.peer_for_ip(source.parse().unwrap()), Some(key(3)));
    }
    let mut replacement = config(2, 1).peers.remove(0);
    replacement.allowed_ips.push("10.0.0.9/24".parse().unwrap());
    assert_eq!(server.add_peer(replacement), Err(Error::DuplicatePeer));
    assert!(server.peer_config(key(1)).is_none());
    let init = client.initiate(key(2), time(6)).unwrap();
    assert_eq!(
        server.handle_udp_packet(addr(1), &init.bytes, time(6)),
        Err(Error::UnknownPeer)
    );
    server.add_peer(config(2, 1).peers.remove(0)).unwrap();
    assert_eq!(
        server.handle_udp_packet(addr(1), &stale.bytes, time(6)),
        Err(Error::UnknownPeer)
    );
    let response = tx(server
        .handle_udp_packet(addr(1), &init.bytes, time(6))
        .unwrap());
    let confirm = tx(client
        .handle_udp_packet(addr(2), &response.bytes, time(6))
        .unwrap());
    assert_eq!(
        server.handle_udp_packet(addr(1), &confirm.bytes, time(6)),
        Ok(Event::Keepalive(key(1)))
    );
    assert_eq!(
        server.encapsulate_for_peer(key(3), &ip(2, 1, 42), time(6)),
        Err(Error::NotAllowed)
    );
    assert!(
        server
            .encapsulate_for_peer(key(1), &ip(2, 1, 42), time(6))
            .unwrap()
            .is_some()
    );
}

#[test]
fn endpoint_refresh_preserves_roaming_and_updates_handshake_fallbacks() {
    let (mut client, mut server) = pair();
    client
        .set_endpoint_candidates(key(2), vec![addr(2), addr(3)])
        .unwrap();
    let init = client.initiate(key(2), time(0)).unwrap();
    assert_eq!(init.dst, addr(2));
    assert_eq!(client.handshake_fallbacks(&init), &[addr(2), addr(3)]);
    let response = tx(server
        .handle_udp_packet(addr(1), &init.bytes, time(0))
        .unwrap());
    let confirm = tx(client
        .handle_udp_packet(addr(4), &response.bytes, time(0))
        .unwrap());
    assert_eq!(confirm.dst, addr(4));
    assert!(client.handshake_fallbacks(&confirm).is_empty());
    client
        .set_endpoint_candidates(key(2), vec![addr(3), addr(5)])
        .unwrap();
    assert_eq!(client.endpoint(key(2)), Some(addr(4)));
    let rekey = client.initiate(key(2), time(6)).unwrap();
    assert_eq!(rekey.dst, addr(4));
    assert!(client.handshake_fallbacks(&rekey).is_empty());
    let retry = client.poll_timeout(time(12)).unwrap().unwrap();
    assert_eq!(retry.dst, addr(4));
    assert_eq!(client.handshake_fallbacks(&retry), &[addr(3), addr(5)]);
}

fn connect(a: &mut WireGuardDevice, b: &mut WireGuardDevice, at: Time) {
    let init = a.initiate(b.public_key(), at).unwrap();
    assert_eq!(init.dst, addr(2));
    let response = tx(b.handle_udp_packet(addr(1), &init.bytes, at).unwrap());
    assert_eq!(response.dst, addr(1));
    let ack = tx(a.handle_udp_packet(addr(2), &response.bytes, at).unwrap());
    assert_eq!(ack.bytes.len(), 32);
    assert_eq!(
        b.handle_udp_packet(addr(1), &ack.bytes, at),
        Ok(Event::Keepalive(a.public_key()))
    );
}

#[test]
fn staged_ip_confirms_keys_and_flushes_in_order() {
    let (mut a, mut b) = pair();
    let at = time(0);
    let first = ip(1, 2, 17);
    let second = ip6(1, 2);
    let init = a.encapsulate_ip(&first, at).unwrap().unwrap();
    assert!(matches!(
        Message::parse(&init.bytes),
        Ok(Message::Initiation(_))
    ));
    assert_eq!(a.encapsulate_ip(&second, at), Ok(None));
    let response = tx(b.handle_udp_packet(addr(1), &init.bytes, at).unwrap());
    // Responder is receive-only until the first authenticated transport.
    assert!(!b.session_ready(key(1), at));
    assert!(!a.session_ready(key(2), at));
    let reverse = ip6(2, 1);
    assert_eq!(b.encapsulate_ip(&reverse, at), Ok(None));
    let confirm = tx(a.handle_udp_packet(addr(2), &response.bytes, at).unwrap());
    assert!(a.session_ready(key(2), at));
    assert_eq!(confirm.bytes.len(), 32 + 32);
    assert_eq!(
        b.handle_udp_packet(addr(1), &confirm.bytes, at),
        Ok(Event::Deliver {
            peer: key(1),
            packet: first
        })
    );
    assert!(b.session_ready(key(1), at));
    let next = a.poll_timeout(at).unwrap().unwrap();
    assert_eq!(next.bytes.len(), 32 + 48);
    assert_eq!(
        b.handle_udp_packet(addr(1), &next.bytes, at),
        Ok(Event::Deliver {
            peer: key(1),
            packet: second
        })
    );
    let sent = b.poll_timeout(at).unwrap().unwrap();
    assert_eq!(
        a.handle_udp_packet(addr(2), &sent.bytes, at),
        Ok(Event::Deliver {
            peer: key(2),
            packet: reverse
        })
    );
    assert_eq!(a.poll_timeout(at), Ok(None));
    assert_eq!(b.poll_timeout(at), Ok(None));
}

#[test]
fn rejects_forgery_without_poisoning_replay_or_roaming() {
    let (mut a, mut b) = pair();
    let at = time(0);
    connect(&mut a, &mut b, at);
    let one = a.encapsulate_ip(&ip(1, 2, 1), at).unwrap().unwrap();
    let two = a.encapsulate_ip(&ip(1, 2, 2), at).unwrap().unwrap();
    let mut forged = two.bytes.clone();
    forged[8..16].copy_from_slice(&99999_u64.to_le_bytes());
    assert_eq!(
        b.handle_udp_packet(addr(3), &forged, at),
        Err(Error::Authentication)
    );
    assert_eq!(b.endpoint(key(1)), Some(addr(1)));
    for (packet, marker) in [(&two, 2), (&one, 1)] {
        assert_eq!(
            b.handle_udp_packet(addr(3), &packet.bytes, at),
            Ok(Event::Deliver {
                peer: key(1),
                packet: ip(1, 2, marker)
            })
        );
        assert_eq!(
            b.handle_udp_packet(addr(1), &packet.bytes, at),
            Err(Error::Replay)
        );
    }
    assert_eq!(b.endpoint(key(1)), Some(addr(3)));
    assert_eq!(
        b.encapsulate_ip(&ip(2, 1, 3), at).unwrap().unwrap().dst,
        addr(3)
    );
}

#[test]
fn invalid_handshakes_do_not_overwrite_state() {
    let (mut a, mut b) = pair();
    let at = time(0);
    let init = a.initiate(key(2), at).unwrap();
    let mut forged = init.bytes.clone();
    forged[116] ^= 128;
    b.set_under_load(true);
    assert_eq!(
        b.handle_udp_packet(addr(3), &forged, at),
        Err(Error::Authentication)
    );
    assert_eq!(b.endpoint(key(1)), None);
    b.set_under_load(false);
    let response = tx(b.handle_udp_packet(addr(1), &init.bytes, at).unwrap());
    assert_eq!(
        b.handle_udp_packet(addr(3), &init.bytes, time(1)),
        Err(Error::Replay)
    );
    assert_eq!(b.endpoint(key(1)), Some(addr(1)));
    let mut bad = response.bytes.clone();
    bad[60] ^= 1;
    assert_eq!(
        a.handle_udp_packet(addr(3), &bad, at),
        Err(Error::Authentication)
    );
    let mut wrong = config(2, 1);
    wrong.peers[0].pre_shared_key = PresharedKey::default();
    let mut wrong = WireGuardDevice::new(wrong).unwrap();
    let wrong = tx(wrong.handle_udp_packet(addr(1), &init.bytes, at).unwrap());
    assert_eq!(
        a.handle_udp_packet(addr(3), &wrong.bytes, at),
        Err(Error::Authentication)
    );
    assert_eq!(a.endpoint(key(2)), Some(addr(2)));
    let ack = tx(a.handle_udp_packet(addr(2), &response.bytes, at).unwrap());
    assert_eq!(
        a.handle_udp_packet(addr(3), &response.bytes, at),
        Err(Error::UnknownPeer)
    );
    assert_eq!(
        b.handle_udp_packet(addr(1), &ack.bytes, time(1)),
        Ok(Event::Keepalive(key(1)))
    );
}

#[test]
fn timestamp_is_monotone_on_clock_rollback_and_rate_limited() {
    let (mut a, mut b) = pair();
    let first = a.initiate(key(2), time(0)).unwrap();
    assert_eq!(a.initiate(key(2), time(4)), Err(Error::RateLimited));
    let old = tx(b.handle_udp_packet(addr(1), &first.bytes, time(0)).unwrap());
    let mut rollback = time(6);
    rollback.unix = Duration::ZERO;
    let retry = a.poll_timeout(rollback).unwrap().unwrap();
    assert_eq!(
        a.handle_udp_packet(addr(2), &old.bytes, rollback),
        Err(Error::UnknownPeer)
    );
    assert_eq!(
        b.handle_udp_packet(addr(1), &retry.bytes, time(0)),
        Err(Error::RateLimited)
    );
    let response = tx(b.handle_udp_packet(addr(1), &retry.bytes, time(6)).unwrap());
    assert_eq!(
        b.handle_udp_packet(addr(1), &first.bytes, time(7)),
        Err(Error::Replay)
    );
    assert!(matches!(
        a.handle_udp_packet(addr(2), &response.bytes, rollback),
        Ok(Event::Transmit(_))
    ));
}

#[test]
fn cookie_challenges_in_both_directions_are_bound_to_port_and_mac1() {
    let mut cfg = config(1, 2);
    cfg.reserved = [1, 2, 3];
    let mut a = WireGuardDevice::new(cfg).unwrap();
    let mut b = WireGuardDevice::new(config(2, 1)).unwrap();
    a.set_under_load(true);
    b.set_under_load(true);
    let first = a.initiate(key(2), time(0)).unwrap();
    let cookie = tx(b.handle_udp_packet(addr(1), &first.bytes, time(0)).unwrap());
    assert_eq!(cookie.bytes.len(), 64);
    let mut damaged = cookie.bytes.clone();
    damaged[63] ^= 1;
    assert_eq!(
        a.handle_udp_packet(addr(2), &damaged, time(0)),
        Err(Error::Authentication)
    );
    assert_eq!(
        a.handle_udp_packet(addr(2), &cookie.bytes, time(0)),
        Ok(Event::Cookie(key(2)))
    );
    assert_eq!(
        a.handle_udp_packet(addr(2), &cookie.bytes, time(0)),
        Err(Error::Replay)
    );
    let second = a.poll_timeout(time(6)).unwrap().unwrap();
    assert_ne!(&second.bytes[132..], &[0; 16]);
    let mut other = addr(1);
    other.set_port(51821);
    let challenge = tx(b.handle_udp_packet(other, &second.bytes, time(6)).unwrap());
    assert_eq!(challenge.bytes[0], 3);
    let response = tx(b
        .handle_udp_packet(addr(1), &second.bytes, time(6))
        .unwrap());
    assert_eq!(response.bytes[0], 2);
    let reply = tx(a
        .handle_udp_packet(addr(2), &response.bytes, time(6))
        .unwrap());
    assert_eq!(reply.bytes[0], 3);
    assert_eq!(
        b.handle_udp_packet(addr(1), &reply.bytes, time(6)),
        Ok(Event::Cookie(key(1)))
    );
    let third = a.poll_timeout(time(12)).unwrap().unwrap();
    let response = tx(b
        .handle_udp_packet(addr(1), &third.bytes, time(12))
        .unwrap());
    assert_ne!(&response.bytes[76..], &[0; 16]);
    let ack = tx(a
        .handle_udp_packet(addr(2), &response.bytes, time(12))
        .unwrap());
    assert_eq!(
        b.handle_udp_packet(addr(1), &ack.bytes, time(12)),
        Ok(Event::Keepalive(key(1)))
    );
}

#[test]
fn retry_jitter_timeout_and_bounded_staging() {
    let (mut a, mut b) = pair();
    let at = time(0);
    for marker in 0..16 {
        let out = a.encapsulate_ip(&ip(1, 2, marker), at).unwrap();
        assert_eq!(out.is_some(), marker == 0);
    }
    assert_eq!(a.encapsulate_ip(&ip(1, 2, 17), at), Err(Error::QueueFull));
    let deadline = a.next_deadline().unwrap();
    assert!((5000..=5333).contains(&deadline.as_millis()));
    assert_eq!(a.poll_timeout(time(4)), Ok(None));
    let retry = a.poll_timeout(time(6)).unwrap().unwrap();
    let late = tx(b.handle_udp_packet(addr(1), &retry.bytes, time(6)).unwrap());
    assert_eq!(a.poll_timeout(time(90)), Ok(None));
    assert_eq!(a.next_deadline(), None);
    assert_eq!(
        a.handle_udp_packet(addr(2), &late.bytes, time(90)),
        Err(Error::UnknownPeer)
    );
    connect(&mut a, &mut b, time(91));
    assert_eq!(a.poll_timeout(time(91)), Ok(None));
}

#[test]
fn keepalive_silence_and_persistent_deadlines() {
    let (mut a, mut b) = pair();
    connect(&mut a, &mut b, time(0));
    let packet = a.encapsulate_ip(&ip(1, 2, 0), time(1)).unwrap().unwrap();
    b.handle_udp_packet(addr(1), &packet.bytes, time(1))
        .unwrap();
    assert_eq!(b.next_deadline(), Some(Duration::from_secs(11)));
    assert!((16000..=16333).contains(&a.next_deadline().unwrap().as_millis()));
    assert_eq!(b.poll_timeout(time(10)), Ok(None));
    let ack = b.poll_timeout(time(11)).unwrap().unwrap();
    assert_eq!(
        a.handle_udp_packet(addr(2), &ack.bytes, time(11)),
        Ok(Event::Keepalive(key(2)))
    );
    assert_eq!(a.poll_timeout(time(17)), Ok(None));
    a.encapsulate_ip(&ip(1, 2, 1), time(18)).unwrap();
    assert_eq!(a.poll_timeout(time(34)).unwrap().unwrap().bytes[0], 1);

    let mut cfg = config(1, 2);
    cfg.peers[0].keep_alive = 25;
    let mut a = WireGuardDevice::new(cfg).unwrap();
    let mut b = WireGuardDevice::new(config(2, 1)).unwrap();
    assert_eq!(a.next_deadline(), Some(Duration::ZERO));
    let init = a.poll_timeout(time(0)).unwrap().unwrap();
    let response = tx(b.handle_udp_packet(addr(1), &init.bytes, time(0)).unwrap());
    a.handle_udp_packet(addr(2), &response.bytes, time(0))
        .unwrap();
    assert_eq!(a.poll_timeout(time(24)), Ok(None));
    assert_eq!(a.poll_timeout(time(25)).unwrap().unwrap().bytes.len(), 32);
    assert_eq!(a.next_deadline(), Some(Duration::from_secs(50)));
}

#[test]
fn rekey_preserves_previous_until_next_rotation() {
    let (mut a, mut b) = pair();
    connect(&mut a, &mut b, time(0));
    let late = a.keepalive(key(2), time(119)).unwrap().unwrap();
    let stale = a.keepalive(key(2), time(119)).unwrap().unwrap();
    assert_eq!(a.poll_timeout(time(119)), Ok(None));
    let old = a.keepalive(key(2), time(120)).unwrap().unwrap();
    let init = a.poll_timeout(time(120)).unwrap().unwrap();
    let response = tx(b
        .handle_udp_packet(addr(1), &init.bytes, time(120))
        .unwrap());
    let ack = tx(a
        .handle_udp_packet(addr(2), &response.bytes, time(120))
        .unwrap());
    assert_ne!(&old.bytes[4..8], &ack.bytes[4..8]);
    for packet in [old, ack, late] {
        assert_eq!(
            b.handle_udp_packet(addr(1), &packet.bytes, time(120)),
            Ok(Event::Keepalive(key(1)))
        );
    }
    connect(&mut a, &mut b, time(126));
    assert_eq!(
        b.handle_udp_packet(addr(1), &stale.bytes, time(127)),
        Err(Error::UnknownPeer)
    );
}

#[test]
fn initiator_last_minute_rekey_and_hard_expiration() {
    let (mut a, mut b) = pair();
    connect(&mut a, &mut b, time(0));
    let sent = b.keepalive(key(1), time(165)).unwrap().unwrap();
    assert_eq!(b.poll_timeout(time(165)), Ok(None));
    a.handle_udp_packet(addr(2), &sent.bytes, time(165))
        .unwrap();
    assert_eq!(a.poll_timeout(time(165)).unwrap().unwrap().bytes[0], 1);
    let old = b.keepalive(key(1), time(179)).unwrap().unwrap();
    assert_eq!(
        a.handle_udp_packet(addr(2), &old.bytes, time(180)),
        Err(Error::Expired)
    );
    assert_eq!(b.poll_timeout(time(180)), Ok(None));
    assert_eq!(b.next_deadline(), None);
    assert_eq!(
        b.encapsulate_ip(&ip(2, 1, 1), time(181))
            .unwrap()
            .unwrap()
            .bytes[0],
        1
    );
}

#[test]
fn multi_peer_routes_both_families_and_rejects_spoofed_sources() {
    let mut cfg = config(2, 1);
    cfg.peers[0].allowed_ips = vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()];
    cfg.peers.push(config(2, 3).peers.remove(0));
    let mut b = WireGuardDevice::new(cfg).unwrap();
    let mut a = WireGuardDevice::new(config(1, 2)).unwrap();
    let mut c = WireGuardDevice::new(config(3, 2)).unwrap();
    c.set_endpoint(key(2), addr(2)).unwrap();
    connect(&mut a, &mut b, time(0));
    let init = c.initiate(key(2), time(0)).unwrap();
    let response = tx(b.handle_udp_packet(addr(3), &init.bytes, time(0)).unwrap());
    let ack = tx(c
        .handle_udp_packet(addr(2), &response.bytes, time(0))
        .unwrap());
    b.handle_udp_packet(addr(3), &ack.bytes, time(0)).unwrap();
    for packet in [ip(3, 2, 42), ip6(3, 2)] {
        let bad = a.encapsulate_ip(&packet, time(1)).unwrap().unwrap();
        assert_eq!(
            b.handle_udp_packet(addr(1), &bad.bytes, time(1)),
            Err(Error::NotAllowed)
        );
        let good = c.encapsulate_ip(&packet, time(1)).unwrap().unwrap();
        assert_eq!(
            b.handle_udp_packet(addr(3), &good.bytes, time(1)),
            Ok(Event::Deliver {
                peer: key(3),
                packet
            })
        );
    }
    for packet in [ip(2, 3, 20), ip6(2, 3)] {
        assert_eq!(
            b.encapsulate_ip(&packet, time(2)).unwrap().unwrap().dst,
            addr(3)
        );
    }
    assert_eq!(
        b.encapsulate_ip(&ip(2, 1, 42), time(2))
            .unwrap()
            .unwrap()
            .dst,
        addr(1)
    );
    assert_eq!(
        a.encapsulate_ip(&ip(1, 3, 42), time(3)),
        Err(Error::NotAllowed)
    );
}

#[test]
fn xray_reserved_bytes_are_outside_handshake_macs() {
    let mut cfg = config(1, 2);
    cfg.reserved = [4, 5, 6];
    let mut a = WireGuardDevice::new(cfg).unwrap();
    let mut b = WireGuardDevice::new(config(2, 1)).unwrap();
    let init = a.initiate(key(2), time(0)).unwrap();
    assert_eq!(&init.bytes[1..4], &[4, 5, 6]);
    assert_eq!(Message::parse(&init.bytes), Err(Error::Message));
    let response = tx(b.handle_udp_packet(addr(1), &init.bytes, time(0)).unwrap());
    let ack = tx(a
        .handle_udp_packet(addr(2), &response.bytes, time(0))
        .unwrap());
    assert_eq!(&ack.bytes[1..4], &[4, 5, 6]);
    assert_eq!(
        b.handle_udp_packet(addr(1), &ack.bytes, time(0)),
        Ok(Event::Keepalive(key(1)))
    );
}

#[test]
fn malformed_ip_and_truncated_udp_never_reach_tun() {
    let (mut a, mut b) = pair();
    for mut packet in [ip(1, 2, 42), ip6(1, 2)] {
        for n in 0..packet.len() {
            assert_eq!(a.encapsulate_ip(&packet[..n], time(0)), Err(Error::Ip));
        }
        packet.push(0);
        assert_eq!(a.encapsulate_ip(&packet, time(0)), Err(Error::Ip));
    }
    let init = a.initiate(key(2), time(0)).unwrap();
    for n in 0..init.bytes.len() {
        assert!(
            b.handle_udp_packet(addr(1), &init.bytes[..n], time(0))
                .is_err()
        );
    }
    let resp = tx(b.handle_udp_packet(addr(1), &init.bytes, time(0)).unwrap());
    for n in 0..resp.bytes.len() {
        assert!(
            a.handle_udp_packet(addr(2), &resp.bytes[..n], time(0))
                .is_err()
        );
    }
    let ack = tx(a.handle_udp_packet(addr(2), &resp.bytes, time(0)).unwrap());
    b.handle_udp_packet(addr(1), &ack.bytes, time(0)).unwrap();
    let data = a.encapsulate_ip(&ip6(1, 2), time(1)).unwrap().unwrap();
    for n in 0..data.bytes.len() {
        assert!(
            b.handle_udp_packet(addr(1), &data.bytes[..n], time(1))
                .is_err()
        );
    }
    assert!(matches!(
        b.handle_udp_packet(addr(1), &data.bytes, time(1)),
        Ok(Event::Deliver { .. })
    ));
}
