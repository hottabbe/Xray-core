use std::io::ErrorKind;

use xrustcore_proxy::hysteria::{
    HysteriaError,
    protocol::{
        MAX_ADDRESS_LENGTH, MAX_MESSAGE_LENGTH, MAX_PADDING_LENGTH, decode_tcp_request,
        decode_tcp_response, decode_varint, encode_tcp_request, encode_tcp_response, encode_varint,
        read_tcp_request, read_tcp_response, read_varint, write_tcp_request, write_tcp_response,
    },
    udp::{Defragger, MAX_UDP_PAYLOAD, UdpMessage},
};

#[tokio::test]
async fn quic_varint_boundaries_and_truncation() {
    let vectors: &[(u64, &[u8])] = &[
        (0, &[0]),
        (63, &[0x3f]),
        (64, &[0x40, 0x40]),
        (0x401, &[0x44, 1]),
        (16383, &[0x7f, 0xff]),
        (16384, &[0x80, 0, 0x40, 0]),
        ((1 << 30) - 1, &[0xbf, 0xff, 0xff, 0xff]),
        (1 << 30, &[0xc0, 0, 0, 0, 0x40, 0, 0, 0]),
        ((1 << 62) - 1, &[0xff; 8]),
    ];
    for &(value, expected) in vectors {
        let mut encoded = vec![1];
        encode_varint(value, &mut encoded).unwrap();
        assert_eq!(&encoded[1..], expected);
        assert_eq!(decode_varint(expected), Ok((value, expected.len())));
        assert_eq!(read_varint(&mut &expected[..]).await.unwrap(), value);
        for i in 0..expected.len() {
            let mut short = &expected[..i];
            assert_eq!(decode_varint(short), Err(HysteriaError::NeedMore));
            assert_eq!(
                read_varint(&mut short).await.unwrap_err().kind(),
                ErrorKind::UnexpectedEof
            );
        }
    }
    for value in [1 << 62, u64::MAX] {
        let mut out = vec![42];
        assert_eq!(
            encode_varint(value, &mut out),
            Err(HysteriaError::VarintOverflow)
        );
        assert_eq!(out, [42]);
    }
    assert_eq!(decode_varint(&[0x40, 3, 5]), Ok((3, 2)));
    assert_eq!(decode_varint(&[0xc0, 0, 0, 0, 0, 0, 0, 3]), Ok((3, 8)));
}

#[tokio::test]
async fn tcp_wire_vectors_and_nonminimal_lengths_leave_early_data() {
    let req = b"\x0fexample.com:443\x03pad";
    assert_eq!(encode_tcp_request("example.com:443", b"pad").unwrap(), req);
    assert_eq!(encode_tcp_request("a:1", b"").unwrap(), b"\x03a:1\x00");
    let mut input = &b"\x40\x03a:1\x80\x00\x00\x00data"[..];
    assert_eq!(decode_tcp_request(input).unwrap(), ("a:1", 9));
    assert_eq!(read_tcp_request(&mut input).await.unwrap(), "a:1");
    assert_eq!(input, b"data");
    assert_eq!(encode_tcp_response(true, b"", b"").unwrap(), [0, 0, 0]);
    let error = b"\x01\x04nope\x02xy";
    assert_eq!(encode_tcp_response(false, b"nope", b"xy").unwrap(), error);
    for status in [0, 1, 0xff] {
        let bytes = [&[status][..], &b"\x02\xff\x00\x01\x00banner"[..]].concat();
        let (response, consumed) = decode_tcp_response(&bytes).unwrap();
        assert_eq!(consumed, 6);
        assert_eq!(response.is_ok(), status == 0);
        assert_eq!(response.message, [0xff, 0]);
        let mut stream = bytes.as_slice();
        assert_eq!(read_tcp_response(&mut stream).await.unwrap(), response);
        assert_eq!(stream, b"banner");
    }
}

#[tokio::test]
async fn async_writers_follow_go_padding_ranges_and_alphabet() {
    for _ in 0..16 {
        let mut req = Vec::new();
        write_tcp_request(&mut req, "host:80").await.unwrap();
        assert_eq!(&req[..8], b"\x07host:80");
        let mut resp = Vec::new();
        write_tcp_response(&mut resp, false, b"error")
            .await
            .unwrap();
        assert_eq!(&resp[..7], b"\x01\x05error");
        for (frame, bounds) in [(&req[8..], 64..512), (&resp[7..], 128..1024)] {
            let (n, used) = decode_varint(frame).unwrap();
            assert!(bounds.contains(&n));
            assert_eq!(n as usize, frame.len() - used);
            assert!(frame[used..].iter().all(u8::is_ascii_alphanumeric));
        }
    }
}

#[tokio::test]
async fn lengths_are_bounded_before_allocating_or_waiting_for_more_bytes() {
    let addr = "x".repeat(MAX_ADDRESS_LENGTH);
    let message = vec![0xab; MAX_MESSAGE_LENGTH];
    let padding = vec![0xff; MAX_PADDING_LENGTH];
    let req = encode_tcp_request(&addr, &padding).unwrap();
    assert_eq!(
        decode_tcp_request(&req).unwrap(),
        (addr.as_str(), req.len())
    );
    assert_eq!(read_tcp_request(&mut &req[..]).await.unwrap(), addr);
    let resp = encode_tcp_response(true, &message, &padding).unwrap();
    assert_eq!(decode_tcp_response(&resp).unwrap().0.message, message);
    assert_eq!(
        read_tcp_response(&mut &resp[..]).await.unwrap().message,
        message
    );
    assert_eq!(
        encode_tcp_request("", &[]),
        Err(HysteriaError::AddressLength)
    );
    assert_eq!(
        encode_tcp_request(&(addr + "x"), &[]),
        Err(HysteriaError::AddressLength)
    );
    assert_eq!(
        encode_tcp_response(false, &[1; MAX_MESSAGE_LENGTH + 1], &[]),
        Err(HysteriaError::MessageLength)
    );
    assert_eq!(
        encode_tcp_response(true, &[], &[0; MAX_PADDING_LENGTH + 1]),
        Err(HysteriaError::PaddingLength)
    );
    for (mut bytes, expected) in [
        (&[0][..], HysteriaError::AddressLength),
        (&[0x48, 1], HysteriaError::AddressLength),
        (&[0xff; 8], HysteriaError::AddressLength),
        (&[1, b'a', 0x50, 1], HysteriaError::PaddingLength),
        (&[1, 0xff, 0], HysteriaError::AddressEncoding),
    ] {
        assert_eq!(decode_tcp_request(bytes), Err(expected));
        assert_eq!(
            read_tcp_request(&mut bytes).await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
    for (mut bytes, expected) in [
        (&[0, 0x48, 1][..], HysteriaError::MessageLength),
        (&[0, 0, 0x50, 1], HysteriaError::PaddingLength),
        (&[0xff; 9], HysteriaError::MessageLength),
    ] {
        assert_eq!(decode_tcp_response(bytes), Err(expected));
        assert_eq!(
            read_tcp_response(&mut bytes).await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
}

#[tokio::test]
async fn prefixes_and_single_byte_mutations_agree_between_slice_and_stream() {
    let req = encode_tcp_request("[::1]:443", &[0; 65]).unwrap();
    let resp = encode_tcp_response(false, b"unreachable", &[1; 66]).unwrap();
    for i in 0..req.len() {
        let mut short = &req[..i];
        assert_eq!(decode_tcp_request(short), Err(HysteriaError::NeedMore));
        assert_eq!(
            read_tcp_request(&mut short).await.unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }
    for i in 0..resp.len() {
        let mut short = &resp[..i];
        assert_eq!(decode_tcp_response(short), Err(HysteriaError::NeedMore));
        assert_eq!(
            read_tcp_response(&mut short).await.unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }
    for mut bytes in [req, resp] {
        for i in 0..bytes.len() {
            let original = bytes[i];
            for byte in [0, 1, 63, 64, 127, 128, 191, 192, 255] {
                bytes[i] = byte;
                let mut stream = bytes.as_slice();
                let req = read_tcp_request(&mut stream).await.ok();
                assert_eq!(
                    req.as_deref()
                        .map(|addr| (addr, bytes.len() - stream.len())),
                    decode_tcp_request(&bytes).ok()
                );
                let mut stream = bytes.as_slice();
                let resp = read_tcp_response(&mut stream).await.ok();
                assert_eq!(
                    resp.map(|r| (r, bytes.len() - stream.len())),
                    decode_tcp_response(&bytes).ok()
                );
                if let Ok(msg) = UdpMessage::decode(&bytes) {
                    let _ = Defragger::default().feed(msg);
                }
            }
            bytes[i] = original;
        }
    }
}

fn message(data: &[u8]) -> UdpMessage<'_> {
    UdpMessage {
        session_id: 0x12345678,
        packet_id: 0x1234,
        frag_id: 0,
        frag_count: 1,
        addr: "example.com:443",
        data,
    }
}

#[test]
fn udp_wire_and_invalid_datagrams() {
    let mut msg = message(b"hello");
    msg.frag_id = 2;
    msg.frag_count = 3;
    let mut wire = vec![];
    msg.encode(&mut wire).unwrap();
    assert_eq!(
        wire,
        b"\x12\x34\x56\x78\x12\x34\x02\x03\x0fexample.com:443hello"
    );
    assert_eq!(UdpMessage::decode(&wire).unwrap(), msg);
    for i in 0..=wire.len() - 5 {
        assert!(UdpMessage::decode(&wire[..i]).is_err());
    }
    let mut invalid = wire.clone();
    invalid[6] = 3;
    assert_eq!(
        UdpMessage::decode(&invalid),
        Err(HysteriaError::InvalidFragment)
    );
    wire[8] = 0;
    assert_eq!(UdpMessage::decode(&wire), Err(HysteriaError::AddressLength));
    assert!(message(&[]).encode(&mut wire).is_err());
}

#[test]
fn udp_go_255_fragment_boundary_and_header_accounting() {
    let data = vec![1; 2560];
    let mtu = 8 + 1 + "example.com:443".len() + 10;
    let fragments = message(&data[..2550]).fragments(mtu).unwrap();
    assert_eq!(fragments.len(), 255);
    let last = fragments.last();
    assert_eq!(last.unwrap().frag_id, 254);
    assert!(message(&data).fragments(mtu).is_err());
    assert!(message(b"x").fragments(mtu - 10).is_err());
    let mut msg = message(b"ab");
    let long = "x".repeat(64);
    msg.addr = &long;
    msg.packet_id = 0;
    assert_eq!(msg.fragments(76).unwrap().next().unwrap().packet_id, 0);
    let parts: Vec<_> = msg.fragments(75).unwrap().collect();
    assert_eq!(parts.len(), 2);
    assert_ne!(parts[0].packet_id, 0);
    assert_eq!(parts[0].packet_id, parts[1].packet_id);
    let mut wire = Vec::new();
    parts[0].encode(&mut wire).unwrap();
    assert_eq!(&wire[4..6], &parts[0].packet_id.to_be_bytes());
    assert_eq!(parts[1].data, b"b");
}

#[test]
fn reassembly_handles_reorder_duplicates_replacement_and_bounds() {
    let mut reader = Defragger::default();
    let parts: Vec<_> = message(b"abcdef").fragments(26).unwrap().collect();
    assert_eq!(parts.len(), 3);
    assert!(reader.feed(parts[2]).is_none());
    assert!(reader.feed(parts[2]).is_none());
    assert!(reader.feed(parts[0]).is_none());
    assert!(
        reader
            .feed(UdpMessage {
                addr: "other:1",
                ..parts[1]
            })
            .is_none()
    );
    assert_eq!(&*reader.feed(parts[1]).unwrap(), b"abcdef");
    assert!(reader.feed(parts[0]).is_none());
    assert!(
        reader
            .feed(UdpMessage {
                packet_id: 42,
                ..parts[1]
            })
            .is_none()
    );
    assert!(reader.feed(parts[1]).is_none());
    assert!(reader.feed(parts[2]).is_none());
    assert_eq!(&*reader.feed(parts[0]).unwrap(), b"abcdef");
    let oversized = vec![0; MAX_UDP_PAYLOAD / 2 + 1];
    let first = UdpMessage {
        frag_count: 2,
        ..message(&oversized)
    };
    assert!(reader.feed(first).is_none());
    assert!(
        reader
            .feed(UdpMessage {
                frag_id: 1,
                ..first
            })
            .is_none()
    );
    assert_eq!(&*reader.feed(message(b"valid")).unwrap(), b"valid");
}
