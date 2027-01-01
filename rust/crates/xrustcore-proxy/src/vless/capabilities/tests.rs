use std::net::{Ipv4Addr, Ipv6Addr};

use xrustcore_net::{Address, Destination, Port};
use xrustcore_proto::Message;

use super::*;
use crate::vless::{
    Addons, RequestCommand, RequestHeader, ResponseHeader, Uuid, VlessError, XRV_FLOW,
    decode_request_header, decode_request_header_with_extension, decode_response_header,
    decode_response_header_negotiated, decode_response_header_with_extension,
    encode_request_header, encode_request_header_with_extension, encode_response_header,
    encode_response_header_with_extension,
};

const ID: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const UUID: [u8; 16] = [0x42; 16];
const OFFER_BYTES: &[u8] = b"\
    \x58\x52\x43\x21\x01\x01\x00\x00\x00\x0f\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\
    \x01\x02\x00\x20\x02\x02\x00\x08\x03\x02\x00\x10\x04\x02\x01\x00";
const ACCEPT_BYTES: &[u8] = b"\
    \x58\x52\x43\x21\x01\x02\x00\x00\x00\x09\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\
    \x01\x02\x00\x10\x04\x02\x00\x80";

fn offer() -> Offer {
    Offer(Envelope {
        kind: Kind::Offer,
        caps: Capabilities::KNOWN,
        offer_id: ID,
        params: Params {
            mux_limit: Some(32),
            xudp_limit: Some(8),
            idle_hint_s: Some(16),
            tx_debt_kib: Some(256),
        },
    })
}

fn accept() -> Envelope {
    Envelope {
        kind: Kind::Accept,
        caps: Capabilities::from_bits(0x09),
        offer_id: ID,
        params: Params {
            mux_limit: Some(16),
            tx_debt_kib: Some(128),
            ..Params::default()
        },
    }
}

fn marker(envelope: &[u8]) -> Vec<u8> {
    [&b"\x8a\xb5\x18"[..], &[envelope.len() as u8], envelope].concat()
}

fn request(command: RequestCommand, address: Address) -> RequestHeader {
    RequestHeader {
        version: 0,
        uuid: Uuid::from_bytes(UUID),
        addons: Addons::default(),
        command,
        destination: Destination::new(command.network().unwrap(), address, Port::new(443)).unwrap(),
    }
}

fn mux_request() -> RequestHeader {
    request(
        RequestCommand::Mux,
        Address::Domain("fixture.example".into()),
    )
}

fn response() -> ResponseHeader {
    ResponseHeader {
        version: 0,
        addons: Addons::default(),
    }
}

#[test]
fn design_vectors_and_body_boundaries() {
    let offer = offer();
    assert_eq!(offer.encode().unwrap(), OFFER_BYTES);
    let mut request_wire = Vec::new();
    encode_request_header_with_extension(&mux_request(), offer.as_envelope(), &mut request_wire)
        .unwrap();
    assert_eq!(
        request_wire,
        [&[0][..], &UUID, b"\x2a\x8a\xb5\x18\x26", OFFER_BYTES, &[3]].concat()
    );
    let request_len = request_wire.len();
    request_wire.extend_from_slice(b"AB");
    let (header, consumed, scan) = decode_request_header_with_extension(&request_wire).unwrap();
    assert_eq!(scan, OfferScan::Present(offer.clone()));
    assert_eq!(consumed, request_len);
    assert_eq!(&request_wire[consumed..], b"AB");
    assert_eq!(
        decode_request_header(&request_wire).unwrap(),
        (header, consumed)
    );

    let accept = accept();
    assert_eq!(accept.encode().unwrap(), ACCEPT_BYTES);
    let mut response_wire = Vec::new();
    encode_response_header_with_extension(&response(), &accept, &mut response_wire).unwrap();
    assert_eq!(
        response_wire,
        [&b"\x00\x22\x8a\xb5\x18\x1e"[..], ACCEPT_BYTES].concat()
    );
    response_wire.extend_from_slice(b"AB");
    let (header, consumed, scan) =
        decode_response_header_negotiated(&response_wire, 0, Some(&offer)).unwrap();
    assert_eq!(
        scan,
        ResponseScan::Accepted(Accepted {
            caps: accept.caps,
            params: accept.params,
        })
    );
    assert_eq!(header, response());
    assert_eq!(consumed, 36);
    assert_eq!(&response_wire[consumed..], b"AB");
    assert_eq!(
        decode_response_header_with_extension(&response_wire, 0)
            .unwrap()
            .2,
        marker(ACCEPT_BYTES)
    );
    assert_eq!(
        decode_response_header_negotiated(&response_wire, 0, None)
            .unwrap()
            .2,
        ResponseScan::Baseline
    );

    let unknown = b"\x00\x03\x1a\x01\xffAB";
    assert_eq!(
        decode_response_header_negotiated(unknown, 0, Some(&offer)).unwrap(),
        (response(), 5, ResponseScan::Baseline)
    );
    assert_eq!(&unknown[5..], b"AB");
}

#[test]
fn legacy_addons_preserved_and_length_checked_atomically() {
    let mut req = mux_request();
    let mut resp = response();
    req.addons.flow = "fixture-flow".into();
    req.addons.seed = vec![0x42; 256];
    resp.addons = req.addons.clone();

    let mut wire = Vec::new();
    encode_request_header(&req, &mut wire).unwrap();
    assert_eq!(wire, [&[0][..], &UUID, &[0, 3]].concat());
    assert_eq!(
        decode_request_header_with_extension(&wire).unwrap().2,
        OfferScan::Absent
    );
    wire.clear();
    encode_response_header(&resp, &mut wire).unwrap();
    assert_eq!(wire, b"\x00\x00");

    let offer = offer();
    let mut all_accept = offer.as_envelope().clone();
    all_accept.kind = Kind::Accept;
    wire.clear();
    encode_request_header_with_extension(&req, offer.as_envelope(), &mut wire).unwrap();
    assert_eq!(wire[17], 42);
    wire.clear();
    encode_response_header_with_extension(&resp, &all_accept, &mut wire).unwrap();
    assert_eq!(wire[1], 42);

    // Flow consumes 18 protobuf bytes; Seed uses 3 bytes before its value.
    req.addons.flow = XRV_FLOW.into();
    req.addons.seed = vec![0x42; 192];
    resp.addons = req.addons.clone();
    let legacy_addons = req.addons.encode_to_vec();
    assert_eq!(legacy_addons.len(), 213);
    wire.clear();
    encode_request_header(&req, &mut wire).unwrap();
    assert_eq!(
        wire,
        [&[0][..], &UUID, &[213], &legacy_addons, &[3]].concat()
    );
    wire.clear();
    encode_response_header(&resp, &mut wire).unwrap();
    assert_eq!(wire, [&[0, 213][..], &legacy_addons].concat());
    wire.clear();
    encode_request_header_with_extension(&req, offer.as_envelope(), &mut wire).unwrap();
    assert_eq!(
        wire,
        [
            &[0][..],
            &UUID,
            &[255],
            &legacy_addons,
            &marker(OFFER_BYTES),
            &[3]
        ]
        .concat()
    );
    assert_eq!(decode_request_header(&wire).unwrap().0.addons, req.addons);
    wire.clear();
    encode_response_header_with_extension(&resp, &all_accept, &mut wire).unwrap();
    assert_eq!(wire[1], 255);
    assert_eq!(&wire[2..215], legacy_addons);
    assert_eq!(
        decode_response_header_negotiated(&wire, 0, Some(&offer))
            .unwrap()
            .2,
        ResponseScan::UnsupportedKnownFields
    );

    req.addons.seed.push(0x42);
    resp.addons = req.addons.clone();
    let mut output = b"prefix".to_vec();
    assert_eq!(
        encode_request_header_with_extension(&req, offer.as_envelope(), &mut output),
        Err(VlessError::AddonsTooLarge(256))
    );
    assert_eq!(
        encode_response_header_with_extension(&resp, &all_accept, &mut output),
        Err(VlessError::AddonsTooLarge(256))
    );
    assert_eq!(output, b"prefix");
    req.addons.seed.resize(235, 0x42);
    assert_eq!(
        encode_request_header_with_extension(&req, offer.as_envelope(), &mut output),
        Err(VlessError::AddonsTooLarge(256))
    );
    assert_eq!(output, b"prefix");

    let tcp = request(
        RequestCommand::Tcp,
        Address::Domain("fixture.example".into()),
    );
    let mut wrong_network = tcp;
    wrong_network.command = RequestCommand::Udp;
    assert!(matches!(
        encode_request_header_with_extension(&wrong_network, offer.as_envelope(), &mut output),
        Err(VlessError::NetworkMismatch(_))
    ));
    assert_eq!(
        encode_response_header_with_extension(&response(), offer.as_envelope(), &mut output),
        Err(VlessError::Capabilities(CapabilitiesError::Kind))
    );
    assert_eq!(output, b"prefix");
}

#[test]
fn commands_addresses_and_outer_errors() {
    let offer = offer();
    for command in [
        RequestCommand::Tcp,
        RequestCommand::Udp,
        RequestCommand::Mux,
        RequestCommand::Rvs,
    ] {
        for address in [
            Address::Ipv4(Ipv4Addr::LOCALHOST),
            Address::Ipv6(Ipv6Addr::LOCALHOST),
            Address::Domain("fixture.example".into()),
        ] {
            let header = request(command, address);
            let mut legacy = Vec::new();
            let mut extended = Vec::new();
            encode_request_header(&header, &mut legacy).unwrap();
            encode_request_header_with_extension(&header, offer.as_envelope(), &mut extended)
                .unwrap();
            assert_eq!(legacy[..17], extended[..17]);
            assert_eq!(legacy[18..], extended[60..]);
            let (decoded, consumed, scan) =
                decode_request_header_with_extension(&extended).unwrap();
            assert_eq!(decoded, decode_request_header(&legacy).unwrap().0);
            assert_eq!(consumed, extended.len());
            assert_eq!(scan, OfferScan::Present(offer.clone()));
            for end in 0..extended.len() {
                assert_eq!(
                    decode_request_header_with_extension(&extended[..end]).unwrap_err(),
                    decode_request_header(&extended[..end]).unwrap_err()
                );
            }
        }
    }

    let mut req = [&[0][..], &UUID, b"\x01\x1a\x03"].concat();
    assert!(matches!(
        decode_request_header_with_extension(&req),
        Err(VlessError::Addons(_))
    ));
    req[0] = 1;
    assert_eq!(
        decode_request_header_with_extension(&req),
        Err(VlessError::InvalidVersion(1))
    );
    assert!(matches!(
        decode_response_header_negotiated(b"\x00\x01\x1a", 0, Some(&offer)),
        Err(VlessError::Addons(_))
    ));
    assert_eq!(
        decode_response_header_negotiated(b"\x01\x00", 0, Some(&offer)),
        Err(VlessError::VersionMismatch {
            expected: 0,
            actual: 1
        })
    );
    for input in [&b""[..], b"\x00", b"\x00\x01", b"\x00\x02\x1a"] {
        assert_eq!(
            decode_response_header_with_extension(input, 0),
            Err(VlessError::Truncated)
        );
    }
    assert_eq!(
        decode_response_header(b"\x00\x00", 0).unwrap(),
        (response(), 2)
    );
}

#[test]
fn envelope_lengths_and_unknown_features() {
    let mut minimal = OFFER_BYTES[..22].to_vec();
    minimal[9] = 0;
    let empty = Envelope::decode(&minimal).unwrap();
    assert_eq!(empty.encode().unwrap(), minimal);
    assert_eq!(
        parse_offer_from_addons(&marker(&minimal)),
        OfferScan::Invalid
    );
    minimal[5] = 2;
    assert_eq!(
        parse_response_from_addons(&marker(&minimal), &offer()),
        ResponseScan::Baseline
    );
    assert_eq!(
        Envelope::decode(&minimal[..21]),
        Err(CapabilitiesError::Length)
    );
    let unknown_max_len = [&minimal[..], &[255, 40], &[0x42; 40]].concat();
    assert_eq!(
        Envelope::decode(&unknown_max_len).unwrap().params,
        Params::default()
    );

    let mut extended = OFFER_BYTES[..26].to_vec();
    extended[6] = 0x80;
    extended[9] = 1;
    let mux_only = Envelope {
        caps: Capabilities::MUX_LIMIT,
        params: Params {
            mux_limit: Some(32),
            ..Params::default()
        },
        ..offer().0
    };
    assert_eq!(Envelope::decode(&extended).unwrap(), mux_only);
    extended.extend_from_slice(&[255, 36]);
    extended.extend_from_slice(&[0x42; 36]);
    assert_eq!(extended.len(), 64);
    assert_eq!(Envelope::decode(&extended).unwrap(), mux_only);
    extended.push(0);
    assert_eq!(Envelope::decode(&extended), Err(CapabilitiesError::Length));
    extended.pop();
    extended[5] = 2;
    assert_eq!(Envelope::decode(&extended), Err(CapabilitiesError::Caps));
    extended[6] = 0;
    assert!(matches!(
        parse_response_from_addons(&marker(&extended), &offer()),
        ResponseScan::Accepted(_)
    ));
}

#[test]
fn rejects_malformed_envelopes() {
    let rejects = |bytes: &[u8]| {
        assert!(Envelope::decode(bytes).is_err());
        assert_eq!(parse_offer_from_addons(&marker(bytes)), OfferScan::Invalid);
    };
    for (offset, value) in [
        (0, b'Y'),
        (4, 2),
        (5, 3),
        (9, 3),
        (22, 0),
        (23, 1),
        (23, 0),
        (26, 1),
        (30, 2),
        (29, 33),
        (25, 0),
        (33, 0),
        (37, 1),
    ] {
        let mut bytes = OFFER_BYTES.to_vec();
        bytes[offset] = value;
        rejects(&bytes);
    }
    let mut bytes = OFFER_BYTES.to_vec();
    bytes[10..22].fill(0);
    rejects(&bytes);
    for suffix in [&[5][..], &[5, 0], &[5, 41], &[5, 2, 0], &[5, 1, 0, 5, 1, 0]] {
        rejects(&[OFFER_BYTES, suffix].concat());
    }
    let unknown = [5, 1, 0, 6, 1, 0, 7, 1, 0, 8, 1, 0];
    assert!(Envelope::decode(&[OFFER_BYTES, &unknown].concat()).is_ok());
    rejects(&[OFFER_BYTES, &unknown, &[9, 1, 0]].concat());
    let mut unsorted = OFFER_BYTES.to_vec();
    unsorted[26] = 3;
    unsorted[30] = 2;
    rejects(&unsorted);
    let mut no_mux = OFFER_BYTES.to_vec();
    no_mux[9] &= !1;
    no_mux.drain(22..26);
    assert_eq!(
        Envelope::decode(&no_mux),
        Err(CapabilitiesError::MissingMuxLimit)
    );
    assert_eq!(
        parse_offer_from_addons(&marker(ACCEPT_BYTES)),
        OfferScan::Invalid
    );
}

#[test]
fn constructors_and_acceptance_bounds() {
    for limit in [1, u16::MAX] {
        let offer = Offer::new_mux_limit(limit).unwrap();
        assert_ne!(offer.as_envelope().offer_id, [0; 12]);
        assert_eq!(offer.as_envelope().params.mux_limit, Some(limit));
        let accept = Accept::for_offer(&offer, u16::MAX).unwrap();
        assert_eq!(
            accept
                .as_envelope()
                .accepted_for(&offer)
                .unwrap()
                .params
                .mux_limit,
            Some(limit)
        );
    }
    assert!(Offer::new_mux_limit(0).is_err());
    let offer = offer();
    assert!(Accept::for_offer(&offer, 0).is_none());
    let accept_mux = Accept::for_offer(&offer, 1).unwrap();
    assert_eq!(accept_mux.as_envelope().params.mux_limit, Some(1));
    assert_eq!(accept_mux.as_envelope().offer_id, ID);
    let mux_offer = Offer::new_mux_limit(32).unwrap();
    let mut subset = accept();
    subset.offer_id = mux_offer.as_envelope().offer_id;
    assert!(subset.accepted_for(&mux_offer).is_none());

    for (offset, value) in [(10, 42), (25, 33), (28, 2)] {
        let mut bytes = ACCEPT_BYTES.to_vec();
        bytes[offset] = value;
        assert_eq!(
            parse_response_from_addons(&marker(&bytes), &offer),
            ResponseScan::Baseline
        );
    }
    let mut excessive = offer.0.clone();
    excessive.kind = Kind::Accept;
    for params in [
        Params {
            xudp_limit: Some(9),
            ..excessive.params
        },
        Params {
            idle_hint_s: Some(17),
            ..excessive.params
        },
        Params {
            tx_debt_kib: Some(512),
            ..excessive.params
        },
        Params {
            mux_limit: Some(7),
            ..excessive.params
        },
    ] {
        let candidate = Envelope {
            params,
            ..excessive.clone()
        };
        assert!(candidate.accepted_for(&offer).is_none());
    }
    for (tx_debt_kib, valid) in [
        (0, false),
        (8, false),
        (16, true),
        (32, true),
        (64, true),
        (128, true),
        (256, true),
        (512, true),
        (1024, true),
        (1025, false),
        (2048, false),
    ] {
        let params = Params {
            mux_limit: Some(u16::MAX),
            xudp_limit: Some(u16::MAX),
            idle_hint_s: Some(u16::MAX),
            tx_debt_kib: Some(tx_debt_kib),
        };
        assert_eq!(Offer::from_params(params).is_ok(), valid);
    }
    for (field, value) in [(1, 0), (1, 2), (2, 0)] {
        let mut params = Params {
            mux_limit: Some(1),
            xudp_limit: Some(1),
            idle_hint_s: Some(1),
            ..Params::default()
        };
        if field == 1 {
            params.xudp_limit = Some(value);
        } else {
            params.idle_hint_s = Some(value);
        }
        assert_eq!(
            Offer::from_params(params),
            Err(CapabilitiesError::Parameter)
        );
    }
}

#[test]
fn scans_only_top_level_and_keeps_response_strict() {
    let offer = offer();
    let offer_field = marker(OFFER_BYTES);
    let accept_field = marker(ACCEPT_BYTES);
    assert_eq!(parse_offer_from_addons(b""), OfferScan::Absent);
    assert_eq!(
        parse_response_from_addons(b"", &offer),
        ResponseScan::Baseline
    );
    assert_eq!(parse_offer_from_addons(b"\x1a\x01\xff"), OfferScan::Absent);
    let only_unknown = [&b"\x1a\x2a"[..], &offer_field].concat();
    assert_eq!(parse_offer_from_addons(&only_unknown), OfferScan::Absent);
    for known in [
        &b"\x0a\x00"[..],
        b"\x12\x00",
        b"\x0a\x01x\x0a\x00",
        b"\x92\x00\x00",
    ] {
        let fields = [&accept_field[..], known].concat();
        assert!(Addons::decode(fields.as_slice()).is_ok());
        assert_eq!(
            parse_response_from_addons(&fields, &offer),
            ResponseScan::UnsupportedKnownFields
        );
    }
    // Unknown varint (u64::MAX), fixed64, groups (including marker/Flow/Seed),
    // length-delimited, fixed32, and a top-level ACCEPT.
    let foreign = [
        &b"\x18\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01\x21\x00\x00\x00\x00\x00\x00\x00\x00\x2b\x33"[..],
        &offer_field,
        b"\x0a\x00\x12\x00\x34\x2c\x1a\x01\xff\x3d\x00\x00\x00\x00",
    ].concat();
    assert!(Addons::decode(foreign.as_slice()).is_ok());
    assert_eq!(parse_offer_from_addons(&foreign), OfferScan::Absent);
    let surrounded = [&foreign[..], &accept_field, &foreign].concat();
    assert!(matches!(
        parse_response_from_addons(&surrounded, &offer),
        ResponseScan::Accepted(_)
    ));
    assert_eq!(
        parse_response_from_addons(&offer_field, &offer),
        ResponseScan::Baseline
    );
    let duplicate = [&accept_field[..], &accept_field].concat();
    assert_eq!(
        parse_response_from_addons(&duplicate, &offer),
        ResponseScan::Baseline
    );

    for wrong_marker in [
        [&b"\x8a\xb5\x98\x00\x26"[..], OFFER_BYTES].concat(),
        [&b"\x8a\xb5\x18\xa6\x00"[..], OFFER_BYTES].concat(),
        b"\x88\xb5\x18\x00".to_vec(),
        b"\x8b\xb5\x18\x8c\xb5\x18".to_vec(),
        [&offer_field[..], &offer_field].concat(),
    ] {
        assert!(Addons::decode(wrong_marker.as_slice()).is_ok());
        assert_eq!(parse_offer_from_addons(&wrong_marker), OfferScan::Invalid);
        let mixed = [&accept_field[..], &wrong_marker].concat();
        assert_eq!(
            parse_response_from_addons(&mixed, &offer),
            ResponseScan::Baseline
        );
    }
    for malformed in [
        &b"\x18\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02"[..],
        b"\x18\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00",
        b"\x1a\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
        b"\x80\x80\x80\x80\x10\x00", // Key larger than u32.
        b"\x00",
        b"\x1e",
        b"\x1c",
        b"\x1b\x24",
        b"\x1b",
        b"\x21\x00",
        b"\x1d\x00",
    ] {
        assert!(Addons::decode(malformed).is_err());
        assert_eq!(parse_offer_from_addons(malformed), OfferScan::Invalid);
    }
    let mut groups = vec![0x1b; 100];
    groups.extend_from_slice(&[0x1c; 100]);
    assert!(Addons::decode(groups.as_slice()).is_ok());
    assert_eq!(parse_offer_from_addons(&groups), OfferScan::Absent);
    groups.insert(100, 0x1b);
    groups.insert(101, 0x1c);
    assert!(Addons::decode(groups.as_slice()).is_err());
    assert_eq!(parse_offer_from_addons(&groups), OfferScan::Invalid);
}

#[test]
fn randomized_inputs_and_round_trips() {
    let mut rng = fastrand::Rng::with_seed(0x5852_4321);
    let offer = offer();
    let mut bytes = [0; 300];
    for _ in 0..10_000 {
        let len = rng.usize(..=bytes.len());
        rng.fill(&mut bytes[..len]);
        let _ = Envelope::decode(&bytes[..len]);
        let _ = parse_offer_from_addons(&bytes[..len]);
        let _ = parse_response_from_addons(&bytes[..len], &offer);
        let _ = decode_request_header_with_extension(&bytes[..len]);
        let _ = decode_response_header_negotiated(&bytes[..len], 0, Some(&offer));
    }
    for _ in 0..512 {
        let mux = rng.u16(1..=u16::MAX);
        let params = Params {
            mux_limit: Some(mux),
            xudp_limit: rng.bool().then(|| rng.u16(1..=mux)),
            idle_hint_s: rng.bool().then(|| rng.u16(1..=u16::MAX)),
            tx_debt_kib: rng.bool().then(|| 1 << rng.u32(4..=10)),
        };
        let mut envelope = offer.as_envelope().clone();
        envelope.params = params;
        envelope.caps = params.caps();
        let bytes = envelope.encode().unwrap();
        assert_eq!(Envelope::decode(&bytes).unwrap(), envelope);
    }
}
