use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use xrustcore_dns::DnsError;
use xrustcore_dns::wire::{
    Header, MAX_MESSAGE_SIZE, Message, Name, OptOption, RCode, Record, RecordClass, RecordData,
    RecordType, edns_client_subnet, edns_options,
};

const QUERY: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
                      \x03www\x07example\x03com\x00\x00\x01\x00\x01";
const RESPONSE: &[u8] = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\
                         \x03www\x07example\x03com\x00\x00\x01\x00\x01\
                         \xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";
const COMPRESSED_ALIAS: &[u8] = b"\x12\x34\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00\
                                 \x03www\x07example\x03com\x00\x00\x01\x00\x01\
                                 \xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x1e\x00\x08\x05alias\xc0\x10\
                                 \xc0\x2d\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";

fn record(data: RecordData) -> Record {
    Record {
        name: Name::new("example.com").unwrap(),
        class: RecordClass::IN,
        ttl: 60,
        data,
    }
}

fn full_message() -> Message {
    let name = Name::new("example.com.").unwrap();
    let mut msg = Message::query(name.as_str(), RecordType::AAAA).unwrap();
    msg.header = Header {
        id: 4321,
        flags: 0x9185,
    };
    msg.answers = vec![
        record(RecordData::Aaaa(Ipv6Addr::LOCALHOST)),
        record(RecordData::Ptr(name.clone())),
        record(RecordData::Mx {
            preference: 10,
            exchange: name.clone(),
        }),
        record(RecordData::Txt(vec![
            vec![],
            vec![0, 0xff],
            b"text".to_vec(),
        ])),
        record(RecordData::Https(b"\x00\x01\x00".to_vec())),
        record(RecordData::Unknown {
            rtype: RecordType(65400),
            data: vec![0xc0, 0xfe, 2],
        }),
    ];
    msg.authorities = vec![record(RecordData::Soa {
        mname: name.clone(),
        rname: name,
        serial: 123,
        refresh: 2,
        retry: 3,
        expire: 4,
        minimum: 5,
    })];
    msg.additionals = vec![Record {
        name: Name::new(".").unwrap(),
        class: RecordClass(1232),
        ttl: 0x0100_8000,
        data: RecordData::Opt(vec![OptOption {
            code: 12,
            data: vec![0; 8],
        }]),
    }];
    msg
}

#[test]
fn golden_query_and_response() {
    let mut query = Message::query("WWW.Example.COM", RecordType::A).unwrap();
    query.header.id = 0x1234;
    assert_eq!(query.to_bytes().unwrap(), QUERY);
    assert_eq!(Message::parse(QUERY).unwrap(), query);

    let response = Message::parse(RESPONSE).unwrap();
    assert_eq!(response.header.id, query.header.id);
    assert!(response.header.is_response());
    assert!(!response.header.is_truncated());
    assert_eq!(response.header.opcode(), 0);
    assert_eq!(response.rcode(), RCode::NO_ERROR);
    assert_eq!(response.counts(), [1, 1, 0, 0]);
    assert_eq!(response.questions, query.questions);
    assert_eq!(response.answers[0].name, query.questions[0].name);
    assert_eq!(response.answers[0].ttl, 60);
    assert_eq!(
        response.answers[0].data,
        RecordData::A(Ipv4Addr::new(192, 0, 2, 1))
    );
    let bytes = response.to_bytes().unwrap();
    assert_eq!(&bytes[QUERY.len()..][..17], &QUERY[12..29]);
    assert_eq!(Message::parse(&bytes).unwrap(), response);
}

#[test]
fn compressed_names_inside_and_outside_rdata() {
    let response = Message::parse(COMPRESSED_ALIAS).unwrap();
    let target = Name::new("alias.example.com").unwrap();
    assert_eq!(response.answers[0].data, RecordData::Cname(target.clone()));
    assert_eq!(response.answers[1].name, target);
    assert_eq!(
        Message::parse(&response.to_bytes().unwrap()).unwrap(),
        response
    );
}

#[test]
fn srv_priority_weight_port_and_target_roundtrip() {
    let mut response = Message::query("_proxy._tcp.example.com", RecordType::SRV).unwrap();
    response.header.flags |= Header::RESPONSE;
    response.answers.push(record(RecordData::Srv {
        priority: 10,
        weight: 5,
        port: 4321,
        target: Name::new("backend.example.com").unwrap(),
    }));
    let bytes = response.to_bytes().unwrap();
    assert_eq!(Message::parse(&bytes).unwrap(), response);
}

#[test]
fn all_sections_and_unknown_codes_roundtrip() {
    let mut message = full_message();
    message.questions[0].qtype = RecordType(65123);
    message.questions[0].class = RecordClass(65124);
    let decoded = Message::parse(&message.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, message);
    assert_eq!(decoded.counts(), [1, 6, 1, 1]);
    assert_eq!(decoded.header.opcode(), 2);
    assert_eq!(decoded.header.rcode(), RCode::REFUSED);
    assert_eq!(decoded.rcode(), RCode(21));
}

#[test]
fn every_shorter_prefix_is_rejected() {
    let full = full_message().to_bytes().unwrap();
    for data in [QUERY, RESPONSE, COMPRESSED_ALIAS, &full] {
        for n in 0..data.len() {
            assert!(Message::parse(&data[..n]).is_err(), "accepted prefix {n}");
        }
    }
}

#[test]
fn invalid_pointers_are_rejected() {
    let mut response = RESPONSE.to_vec();
    for target in [QUERY.len() as u16, QUERY.len() as u16 + 2, 0x3fff, 0] {
        response[QUERY.len()..QUERY.len() + 2].copy_from_slice(&(0xc000 | target).to_be_bytes());
        assert!(matches!(
            Message::parse(&response),
            Err(DnsError::InvalidCompression)
        ));
    }
    // A name prefix followed by a pointer back into that same name.
    let mut query = QUERY.to_vec();
    query[16..18].copy_from_slice(&[0xc0, 0x0c]);
    assert!(Message::parse(&query).is_err());
}

#[test]
fn invalid_record_lengths_cannot_use_bytes_from_the_next_record() {
    let mut response = COMPRESSED_ALIAS.to_vec();
    let rdlength = QUERY.len() + 10;
    for len in [7_u16, 9] {
        response[rdlength..rdlength + 2].copy_from_slice(&len.to_be_bytes());
        assert!(matches!(
            Message::parse(&response),
            Err(DnsError::InvalidRecordData)
        ));
    }
    let mut message = full_message();
    message.answers[3].data = RecordData::Txt(vec![vec![0; 256]]);
    assert!(matches!(
        message.to_bytes(),
        Err(DnsError::InvalidRecordData)
    ));
}

#[test]
fn edns_client_subnet_options_match_go() {
    let ipv4: IpAddr = "203.0.113.77".parse().unwrap();
    let ipv4_opt = edns_client_subnet(ipv4);
    assert_eq!(ipv4_opt.name, Name::new(".").unwrap());
    assert_eq!(ipv4_opt.class, RecordClass(1350));
    assert_eq!(ipv4_opt.ttl, 0xe000_8000);
    assert_ne!(ipv4_opt.ttl & 0x8000, 0, "DNSSEC OK bit");
    assert_eq!(
        ipv4_opt.data,
        RecordData::Opt(vec![OptOption {
            code: 8,
            data: vec![0x00, 0x01, 24, 0, 0xcb, 0x00, 0x71],
        }])
    );

    let ipv6: IpAddr = "2001:db8::1".parse().unwrap();
    let ipv6_opt = edns_client_subnet(ipv6);
    assert_eq!(ipv6_opt.name, Name::new(".").unwrap());
    assert_eq!(ipv6_opt.class, RecordClass(1350));
    assert_eq!(ipv6_opt.ttl, 0xe000_8000);
    assert_eq!(
        ipv6_opt.data,
        RecordData::Opt(vec![OptOption {
            code: 8,
            data: vec![
                0x00, 0x02, 96, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        }])
    );

    // A plain query carries no OPT record; ECS is only added when configured.
    let mut plain = Message::query("example.test", RecordType::A).unwrap();
    assert!(plain.additionals.is_empty());
    let plain_bytes = plain.to_bytes().unwrap();
    assert!(Message::parse(&plain_bytes).unwrap().additionals.is_empty());

    plain.header.id = 0x1234;
    plain.additionals.push(ipv4_opt);
    let bytes = plain.to_bytes().unwrap();
    let parsed = Message::parse(&bytes).unwrap();
    assert_eq!(parsed, plain);
    assert_eq!(parsed.additionals.len(), 1);
    assert_eq!(parsed.additionals[0].class, RecordClass(1350));
}

#[test]
fn edns_padding_options_match_go() {
    const PADDING: usize = 128;
    let ipv4: IpAddr = "203.0.113.77".parse().unwrap();
    let ipv6: IpAddr = "2001:db8::1".parse().unwrap();
    let ipv4_ecs = vec![0x00, 0x01, 24, 0, 0xcb, 0x00, 0x71];
    let ipv6_ecs = vec![
        0x00, 0x02, 96, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    assert_eq!(edns_options(None, 0), None);
    assert_eq!(edns_options(Some(ipv4), 0), Some(edns_client_subnet(ipv4)));
    assert_eq!(edns_options(Some(ipv6), 0), Some(edns_client_subnet(ipv6)));

    let cases = [
        (
            None,
            vec![OptOption {
                code: 12,
                data: vec![0; PADDING],
            }],
        ),
        (
            Some(ipv4),
            vec![
                OptOption {
                    code: 8,
                    data: ipv4_ecs.clone(),
                },
                OptOption {
                    code: 12,
                    data: vec![0; PADDING],
                },
            ],
        ),
        (
            Some(ipv6),
            vec![
                OptOption {
                    code: 8,
                    data: ipv6_ecs,
                },
                OptOption {
                    code: 12,
                    data: vec![0; PADDING],
                },
            ],
        ),
    ];
    for (client_ip, expected_options) in cases {
        let opt = edns_options(client_ip, PADDING).unwrap();
        assert_eq!(opt.name, Name::new(".").unwrap());
        assert_eq!(opt.class, RecordClass(1350));
        assert_eq!(opt.ttl, 0xe000_8000);
        assert_eq!(opt.data, RecordData::Opt(expected_options));
        if let Some(IpAddr::V4(_)) | Some(IpAddr::V6(_)) = client_ip {
            let RecordData::Opt(options) = &opt.data else {
                unreachable!();
            };
            assert_eq!(options[0].code, 8);
            assert_eq!(options[1].code, 12);
            assert_eq!(options[1].data.len(), PADDING);
            assert!(options[1].data.iter().all(|&byte| byte == 0));
        }
    }

    // Serialize a padded query and verify the option code and length on the wire.
    let mut query = Message::query("example.test", RecordType::A).unwrap();
    query.header.id = 0x1234;
    query
        .additionals
        .push(edns_options(Some(ipv4), PADDING).unwrap());
    let bytes = query.to_bytes().unwrap();
    let parsed = Message::parse(&bytes).unwrap();
    assert_eq!(parsed, query);
    let mut ecs_option = vec![0x00, 0x08, 0x00, 0x07];
    ecs_option.extend_from_slice(&ipv4_ecs);
    assert!(
        bytes
            .windows(ecs_option.len())
            .any(|window| window == ecs_option)
    );
    let mut padding_option = vec![0x00, 0x0c];
    padding_option.extend_from_slice(&(PADDING as u16).to_be_bytes());
    padding_option.resize(padding_option.len() + PADDING, 0);
    assert!(bytes.ends_with(&padding_option));
}

#[test]
fn name_normalization_and_limits() {
    assert_eq!(
        Name::new("Café.Example.").unwrap().as_str(),
        "café.example."
    );
    assert_eq!(
        Name::new("ExAmPlE").unwrap(),
        Name::new("example.").unwrap()
    );
    let max = [
        "x".repeat(63),
        "x".repeat(63),
        "x".repeat(63),
        "x".repeat(61),
    ]
    .join(".");
    let query = Message::query(&max, RecordType::A).unwrap();
    let bytes = query.to_bytes().unwrap();
    assert_eq!(bytes.len(), 12 + 255 + 4);
    assert_eq!(Message::parse(&bytes).unwrap(), query);
    for invalid in [
        "",
        "a..",
        ".a",
        "foo..bar",
        "a b",
        "a\0b",
        &"x".repeat(64),
        &(max + "x"),
    ] {
        assert!(
            matches!(Name::new(invalid), Err(DnsError::InvalidName)),
            "{invalid:?}"
        );
    }
    let mut query = QUERY.to_vec();
    query[13] = 0xff;
    assert!(matches!(Message::parse(&query), Err(DnsError::InvalidName)));
}

#[test]
fn message_size_and_trailing_bytes() {
    let mut message = Message::default();
    message.answers.push(Record {
        name: Name::new(".").unwrap(),
        ..record(RecordData::Unknown {
            rtype: RecordType(65400),
            data: vec![0; MAX_MESSAGE_SIZE - 23],
        })
    });
    let mut bytes = message.to_bytes().unwrap();
    assert_eq!(bytes.len(), MAX_MESSAGE_SIZE);
    assert_eq!(Message::parse(&bytes).unwrap(), message);
    bytes.push(0);
    assert!(matches!(
        Message::parse(&bytes),
        Err(DnsError::MessageTooLarge)
    ));
    message
        .authorities
        .push(record(RecordData::A(Ipv4Addr::LOCALHOST)));
    assert!(matches!(message.to_bytes(), Err(DnsError::MessageTooLarge)));

    let mut query = QUERY.to_vec();
    query.push(0);
    assert!(matches!(
        Message::parse(&query),
        Err(DnsError::TrailingBytes)
    ));
}

#[test]
fn mutate_each_byte_of_valid_packets() {
    for data in [QUERY, RESPONSE, COMPRESSED_ALIAS] {
        let mut bytes = data.to_vec();
        for (index, &original) in data.iter().enumerate() {
            for value in u8::MIN..=u8::MAX {
                bytes[index] = value;
                let _ = Message::parse(&bytes);
            }
            bytes[index] = original;
        }
    }
}
