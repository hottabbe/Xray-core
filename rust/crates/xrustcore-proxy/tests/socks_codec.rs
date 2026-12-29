use std::net::{Ipv4Addr, Ipv6Addr};

use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proxy::socks::{
    AUTH_METHOD_NO_ACCEPTABLE, AUTH_METHOD_NO_AUTH, AUTH_METHOD_PASSWORD, AUTH_VERSION,
    MAX_CREDENTIAL_LEN, MAX_DOMAIN_LEN, MAX_SOCKS4_USER_ID_LEN, MAX_UDP_PACKET_SIZE,
    SOCKS4_VERSION, SOCKS5_VERSION, Socks4Command, Socks4Reply, Socks4ReplyCode, Socks4Request,
    Socks5ReplyCode, SocksAuth, SocksAuthMethod, SocksAuthStatus, SocksCommand, SocksError,
    SocksReply, SocksRequest, decode_auth, decode_auth_reply, decode_greeting,
    decode_method_selection, decode_reply, decode_request, decode_socks4_reply,
    decode_socks4_request, decode_udp_header, decode_udp_packet, encode_auth, encode_auth_reply,
    encode_greeting, encode_method_selection, encode_reply, encode_request, encode_socks4_reply,
    encode_socks4_request, encode_udp_header, encode_udp_packet,
};

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> Address {
    Address::Ipv4(Ipv4Addr::new(a, b, c, d))
}

fn ipv6(text: &str) -> Address {
    Address::Ipv6(text.parse::<Ipv6Addr>().unwrap())
}

fn tcp(address: Address, port: u16) -> Destination {
    Destination::new(Network::Tcp, address, Port::new(port)).unwrap()
}

fn udp(address: Address, port: u16) -> Destination {
    Destination::new(Network::Udp, address, Port::new(port)).unwrap()
}

fn domain(text: &str) -> Address {
    Address::Domain(text.to_owned())
}

#[test]
fn auth_method_and_status_enums_match_rfc_wire_values() {
    assert_eq!(AUTH_METHOD_NO_AUTH, 0x00);
    assert_eq!(AUTH_METHOD_PASSWORD, 0x02);
    assert_eq!(AUTH_METHOD_NO_ACCEPTABLE, 0xff);
    assert_eq!(AUTH_VERSION, 0x01);

    assert_eq!(SocksAuthMethod::NoAuth.as_u8(), 0x00);
    assert_eq!(SocksAuthMethod::UsernamePassword.as_u8(), 0x02);
    assert_eq!(SocksAuthMethod::NoAuth.name(), "NO AUTHENTICATION REQUIRED");
    assert_eq!(
        SocksAuthMethod::UsernamePassword.name(),
        "USERNAME/PASSWORD"
    );
    assert_eq!(SocksAuthMethod::try_from(0x00), Ok(SocksAuthMethod::NoAuth));
    assert_eq!(
        SocksAuthMethod::try_from(0x02),
        Ok(SocksAuthMethod::UsernamePassword)
    );
    assert_eq!(
        SocksAuthMethod::try_from(0x01),
        Err(SocksError::InvalidAuthMethod(0x01))
    );
    assert_eq!(
        SocksAuthMethod::try_from(0xff),
        Err(SocksError::InvalidAuthMethod(0xff))
    );

    assert_eq!(SocksAuthStatus::Success.as_u8(), 0x00);
    assert_eq!(SocksAuthStatus::Failure.as_u8(), 0xff);
    assert!(SocksAuthStatus::Success.is_success());
    assert!(!SocksAuthStatus::Failure.is_success());
    assert_eq!(
        SocksAuthStatus::try_from(0x00),
        Ok(SocksAuthStatus::Success)
    );
    assert_eq!(
        SocksAuthStatus::try_from(0xff),
        Ok(SocksAuthStatus::Failure)
    );
    assert_eq!(
        SocksAuthStatus::try_from(0x01),
        Err(SocksError::InvalidAuthStatus(0x01))
    );
}

#[test]
fn command_and_reply_code_enums_match_rfc_wire_values() {
    assert_eq!(SOCKS5_VERSION, 0x05);
    assert_eq!(SOCKS4_VERSION, 0x04);

    assert_eq!(SocksCommand::Connect.as_u8(), 0x01);
    assert_eq!(SocksCommand::Bind.as_u8(), 0x02);
    assert_eq!(SocksCommand::UdpAssociate.as_u8(), 0x03);
    assert_eq!(SocksCommand::Connect.name(), "CONNECT");
    assert_eq!(SocksCommand::Bind.name(), "BIND");
    assert_eq!(SocksCommand::UdpAssociate.name(), "UDP ASSOCIATE");
    assert_eq!(SocksCommand::Connect.network(), Network::Tcp);
    assert_eq!(SocksCommand::Bind.network(), Network::Tcp);
    assert_eq!(SocksCommand::UdpAssociate.network(), Network::Udp);
    for (byte, command) in [
        (0x01, SocksCommand::Connect),
        (0x02, SocksCommand::Bind),
        (0x03, SocksCommand::UdpAssociate),
    ] {
        assert_eq!(SocksCommand::try_from(byte), Ok(command));
    }
    assert_eq!(
        SocksCommand::try_from(0x04),
        Err(SocksError::UnknownCommand(0x04))
    );
    assert_eq!(
        SocksCommand::try_from(0xf0),
        Err(SocksError::UnknownCommand(0xf0))
    );

    let reply_codes = [
        (0x00, Socks5ReplyCode::Success, "succeeded"),
        (
            0x01,
            Socks5ReplyCode::GeneralFailure,
            "general SOCKS server failure",
        ),
        (
            0x02,
            Socks5ReplyCode::ConnectionNotAllowed,
            "connection not allowed by ruleset",
        ),
        (
            0x03,
            Socks5ReplyCode::NetworkUnreachable,
            "network unreachable",
        ),
        (0x04, Socks5ReplyCode::HostUnreachable, "host unreachable"),
        (
            0x05,
            Socks5ReplyCode::ConnectionRefused,
            "connection refused",
        ),
        (0x06, Socks5ReplyCode::TtlExpired, "TTL expired"),
        (
            0x07,
            Socks5ReplyCode::CommandNotSupported,
            "command not supported",
        ),
        (
            0x08,
            Socks5ReplyCode::AddressTypeNotSupported,
            "address type not supported",
        ),
    ];
    for (byte, code, name) in reply_codes {
        assert_eq!(code.as_u8(), byte);
        assert_eq!(code.name(), name);
        assert_eq!(Socks5ReplyCode::try_from(byte), Ok(code));
        assert_eq!(code.is_success(), byte == 0x00);
    }
    assert_eq!(
        Socks5ReplyCode::try_from(0x09),
        Err(SocksError::InvalidReplyCode(0x09))
    );

    assert_eq!(Socks4Command::Connect.as_u8(), 0x01);
    assert_eq!(Socks4Command::Bind.as_u8(), 0x02);
    assert_eq!(Socks4Command::Connect.name(), "CONNECT");
    assert_eq!(Socks4Command::Bind.name(), "BIND");
    assert_eq!(Socks4Command::try_from(0x01), Ok(Socks4Command::Connect));
    assert_eq!(Socks4Command::try_from(0x02), Ok(Socks4Command::Bind));
    assert_eq!(
        Socks4Command::try_from(0x03),
        Err(SocksError::UnknownCommand(0x03))
    );

    let socks4_codes = [
        (0x5a, Socks4ReplyCode::Granted, "request granted"),
        (
            0x5b,
            Socks4ReplyCode::Rejected,
            "request rejected or failed",
        ),
        (
            0x5c,
            Socks4ReplyCode::IdentdUnreachable,
            "request rejected: identd unreachable",
        ),
        (
            0x5d,
            Socks4ReplyCode::IdentdMismatch,
            "request rejected: identd user mismatch",
        ),
    ];
    for (byte, code, name) in socks4_codes {
        assert_eq!(code.as_u8(), byte);
        assert_eq!(code.name(), name);
        assert_eq!(Socks4ReplyCode::try_from(byte), Ok(code));
        assert_eq!(code.is_granted(), byte == 0x5a);
    }
    assert_eq!(
        Socks4ReplyCode::try_from(0x5e),
        Err(SocksError::InvalidReplyCode(0x5e))
    );
}

#[test]
fn socks5_greeting_roundtrip_and_limits() {
    let mut output = Vec::new();
    encode_greeting(&[0x00], &mut output).unwrap();
    assert_eq!(output, [0x05, 0x01, 0x00]);
    assert_eq!(decode_greeting(&output).unwrap(), (vec![0x00], 3));

    let mut with_trailing = output.clone();
    with_trailing.extend_from_slice(b"rest");
    assert_eq!(decode_greeting(&with_trailing).unwrap(), (vec![0x00], 3));

    let mut output = Vec::new();
    encode_greeting(&[0x00, 0x02, 0x80], &mut output).unwrap();
    assert_eq!(output, [0x05, 0x03, 0x00, 0x02, 0x80]);
    assert_eq!(
        decode_greeting(&output).unwrap(),
        (vec![0x00, 0x02, 0x80], 5)
    );

    let mut output = vec![0xaa];
    assert_eq!(
        encode_greeting(&[], &mut output),
        Err(SocksError::EmptyAuthMethods)
    );
    assert_eq!(output, [0xaa]);

    let too_many = vec![0x00; 256];
    let mut output = vec![0xbb];
    assert_eq!(
        encode_greeting(&too_many, &mut output),
        Err(SocksError::AuthMethodsTooLong(256))
    );
    assert_eq!(output, [0xbb]);

    assert_eq!(decode_greeting(&[]), Err(SocksError::Truncated));
    assert_eq!(decode_greeting(&[0x05]), Err(SocksError::Truncated));
    assert_eq!(
        decode_greeting(&[0x04, 0x01, 0x00]),
        Err(SocksError::InvalidVersion(0x04))
    );
    assert_eq!(
        decode_greeting(&[0x05, 0x00]),
        Err(SocksError::EmptyAuthMethods)
    );
    assert_eq!(
        decode_greeting(&[0x05, 0x02, 0x00]),
        Err(SocksError::Truncated)
    );
}

#[test]
fn socks5_method_selection_roundtrip_and_errors() {
    let mut output = Vec::new();
    encode_method_selection(Some(SocksAuthMethod::NoAuth), &mut output).unwrap();
    assert_eq!(output, [0x05, 0x00]);
    assert_eq!(
        decode_method_selection(&output).unwrap(),
        (Some(SocksAuthMethod::NoAuth), 2)
    );

    let mut output = Vec::new();
    encode_method_selection(Some(SocksAuthMethod::UsernamePassword), &mut output).unwrap();
    assert_eq!(output, [0x05, 0x02]);
    assert_eq!(
        decode_method_selection(&output).unwrap(),
        (Some(SocksAuthMethod::UsernamePassword), 2)
    );

    let mut output = Vec::new();
    encode_method_selection(None, &mut output).unwrap();
    assert_eq!(output, [0x05, 0xff]);
    let mut with_trailing = output.clone();
    with_trailing.push(0x42);
    assert_eq!(decode_method_selection(&with_trailing).unwrap(), (None, 2));

    assert_eq!(decode_method_selection(&[]), Err(SocksError::Truncated));
    assert_eq!(decode_method_selection(&[0x05]), Err(SocksError::Truncated));
    assert_eq!(
        decode_method_selection(&[0x04, 0x00]),
        Err(SocksError::InvalidVersion(0x04))
    );
    assert_eq!(
        decode_method_selection(&[0x05, 0x01]),
        Err(SocksError::InvalidAuthMethod(0x01))
    );
    assert_eq!(
        decode_method_selection(&[0x05, 0x03]),
        Err(SocksError::InvalidAuthMethod(0x03))
    );
}

#[test]
fn socks5_auth_encoding_roundtrip_and_limits() {
    let auth = SocksAuth {
        username: "alice".to_owned(),
        password: "s3cret".to_owned(),
    };
    let mut expected = vec![0x01, 5];
    expected.extend_from_slice(b"alice");
    expected.push(6);
    expected.extend_from_slice(b"s3cret");
    let mut output = vec![0x55];
    encode_auth(&auth, &mut output).unwrap();
    assert_eq!(&output[1..], expected.as_slice());
    let (decoded, consumed) = decode_auth(&output[1..]).unwrap();
    assert_eq!(decoded, auth);
    assert_eq!(consumed, expected.len());

    let mut with_trailing = expected.clone();
    with_trailing.extend_from_slice(b"tail");
    let (decoded, consumed) = decode_auth(&with_trailing).unwrap();
    assert_eq!(decoded, auth);
    assert_eq!(consumed, expected.len());

    let empty = SocksAuth {
        username: String::new(),
        password: String::new(),
    };
    let mut output = Vec::new();
    encode_auth(&empty, &mut output).unwrap();
    assert_eq!(output, [0x01, 0x00, 0x00]);
    assert_eq!(decode_auth(&output).unwrap(), (empty, 3));

    let unicode = SocksAuth {
        username: "юзер".to_owned(),
        password: "пароль".to_owned(),
    };
    let mut output = Vec::new();
    encode_auth(&unicode, &mut output).unwrap();
    assert_eq!(output[1], "юзер".len() as u8);
    assert_eq!(decode_auth(&output).unwrap(), (unicode, output.len()));

    let max_auth = SocksAuth {
        username: "u".repeat(MAX_CREDENTIAL_LEN),
        password: "p".repeat(MAX_CREDENTIAL_LEN),
    };
    let mut output = Vec::new();
    encode_auth(&max_auth, &mut output).unwrap();
    assert_eq!(output.len(), 1 + 1 + 255 + 1 + 255);
    assert_eq!(decode_auth(&output).unwrap(), (max_auth, output.len()));

    let mut output = vec![0x77];
    let long_username = SocksAuth {
        username: "u".repeat(MAX_CREDENTIAL_LEN + 1),
        password: "p".to_owned(),
    };
    assert_eq!(
        encode_auth(&long_username, &mut output),
        Err(SocksError::UsernameTooLong(256))
    );
    assert_eq!(output, [0x77]);

    let long_password = SocksAuth {
        username: "u".to_owned(),
        password: "p".repeat(MAX_CREDENTIAL_LEN + 1),
    };
    assert_eq!(
        encode_auth(&long_password, &mut output),
        Err(SocksError::PasswordTooLong(256))
    );
    assert_eq!(output, [0x77]);
}

#[test]
fn socks5_auth_decoding_rejects_invalid_and_truncated() {
    assert_eq!(decode_auth(&[]), Err(SocksError::Truncated));
    assert_eq!(
        decode_auth(&[0x05, 0x00, 0x00]),
        Err(SocksError::InvalidVersion(0x05))
    );
    assert_eq!(decode_auth(&[0x01]), Err(SocksError::Truncated));
    assert_eq!(decode_auth(&[0x01, 0x00]), Err(SocksError::Truncated));
    let valid = [0x01, 1, b'a', 0x01, b'b'];
    for prefix in 0..valid.len() {
        assert!(decode_auth(&valid[..prefix]).is_err());
    }
    assert_eq!(
        decode_auth(&[0x01, 1, 0xff, 0x00]),
        Err(SocksError::InvalidUtf8("username"))
    );
    assert_eq!(
        decode_auth(&[0x01, 0x00, 0x01, 0xff]),
        Err(SocksError::InvalidUtf8("password"))
    );
    assert_eq!(
        decode_auth(&[0x01, 3, b'a', b'b', 0x00]),
        Err(SocksError::Truncated)
    );
    assert_eq!(
        decode_auth(&[0x01, 0x00, 0x02, b'p']),
        Err(SocksError::Truncated)
    );
}

#[test]
fn socks5_auth_reply_roundtrip_and_errors() {
    for (status, wire) in [
        (SocksAuthStatus::Success, [0x01, 0x00]),
        (SocksAuthStatus::Failure, [0x01, 0xff]),
    ] {
        let mut output = Vec::new();
        encode_auth_reply(status, &mut output).unwrap();
        assert_eq!(output, wire);
        let mut with_trailing = output.clone();
        with_trailing.extend_from_slice(b"xyz");
        assert_eq!(decode_auth_reply(&with_trailing).unwrap(), (status, 2));
    }

    assert_eq!(decode_auth_reply(&[]), Err(SocksError::Truncated));
    assert_eq!(decode_auth_reply(&[0x01]), Err(SocksError::Truncated));
    assert_eq!(
        decode_auth_reply(&[0x02, 0x00]),
        Err(SocksError::InvalidVersion(0x02))
    );
    assert_eq!(
        decode_auth_reply(&[0x01, 0x01]),
        Err(SocksError::InvalidAuthStatus(0x01))
    );
}

#[test]
fn socks5_connect_requests_for_all_address_types() {
    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: tcp(ipv4(192, 0, 2, 1), 80),
    };
    let mut output = vec![0xff];
    encode_request(&request, &mut output).unwrap();
    assert_eq!(
        &output[1..],
        [0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x00, 0x50]
    );
    let mut with_trailing = output[1..].to_vec();
    with_trailing.extend_from_slice(b"body");
    let (decoded, consumed) = decode_request(&with_trailing).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(consumed, 10);

    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: tcp(ipv6("2001:db8::1"), 443),
    };
    let mut output = Vec::new();
    encode_request(&request, &mut output).unwrap();
    let mut expected = vec![0x05, 0x01, 0x00, 0x04];
    expected.extend_from_slice(&[
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ]);
    expected.extend_from_slice(&[0x01, 0xbb]);
    assert_eq!(output, expected);
    assert_eq!(decode_request(&output).unwrap(), (request, output.len()));

    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: tcp(domain("example.com"), 80),
    };
    let mut output = Vec::new();
    encode_request(&request, &mut output).unwrap();
    let mut expected = vec![0x05, 0x01, 0x00, 0x03, 11];
    expected.extend_from_slice(b"example.com");
    expected.extend_from_slice(&[0x00, 0x50]);
    assert_eq!(output, expected);
    assert_eq!(decode_request(&output).unwrap(), (request, output.len()));
}

#[test]
fn socks5_bind_and_udp_associate_requests() {
    let bind = SocksRequest {
        command: SocksCommand::Bind,
        destination: tcp(ipv4(198, 51, 100, 7), 1080),
    };
    let mut output = Vec::new();
    encode_request(&bind, &mut output).unwrap();
    assert_eq!(
        output,
        [0x05, 0x02, 0x00, 0x01, 198, 51, 100, 7, 0x04, 0x38]
    );
    assert_eq!(decode_request(&output).unwrap(), (bind, output.len()));

    let associate = SocksRequest {
        command: SocksCommand::UdpAssociate,
        destination: udp(ipv4(0, 0, 0, 0), 0),
    };
    let mut output = Vec::new();
    encode_request(&associate, &mut output).unwrap();
    assert_eq!(output, [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x00]);
    let mut with_trailing = output.clone();
    with_trailing.extend_from_slice(b"udp-data");
    let (decoded, consumed) = decode_request(&with_trailing).unwrap();
    assert_eq!(decoded, associate);
    assert_eq!(consumed, output.len());

    let associate_domain = SocksRequest {
        command: SocksCommand::UdpAssociate,
        destination: udp(domain("relay.example"), 5353),
    };
    let mut output = Vec::new();
    encode_request(&associate_domain, &mut output).unwrap();
    assert_eq!(
        decode_request(&output).unwrap(),
        (associate_domain, output.len())
    );

    let mismatched = SocksRequest {
        command: SocksCommand::Connect,
        destination: udp(ipv4(192, 0, 2, 1), 80),
    };
    let mut output = vec![0x11];
    assert_eq!(
        encode_request(&mismatched, &mut output),
        Err(SocksError::NetworkMismatch(Network::Udp))
    );
    assert_eq!(output, [0x11]);

    let mismatched = SocksRequest {
        command: SocksCommand::UdpAssociate,
        destination: tcp(ipv4(192, 0, 2, 1), 80),
    };
    assert_eq!(
        encode_request(&mismatched, &mut output),
        Err(SocksError::NetworkMismatch(Network::Tcp))
    );
    assert_eq!(output, [0x11]);

    let unix_destination = Destination {
        network: Network::Tcp,
        address: Address::Unix("socket".to_owned()),
        port: Port::new(80),
    };
    let unix_request = SocksRequest {
        command: SocksCommand::Connect,
        destination: unix_destination,
    };
    assert_eq!(
        encode_request(&unix_request, &mut output),
        Err(SocksError::Address(AddressError::Family))
    );
    assert_eq!(output, [0x11]);
}

#[test]
fn socks5_request_decode_errors() {
    let valid = {
        let mut data = Vec::new();
        encode_request(
            &SocksRequest {
                command: SocksCommand::Connect,
                destination: tcp(domain("example.com"), 80),
            },
            &mut data,
        )
        .unwrap();
        data
    };
    for prefix in 0..valid.len() {
        assert!(
            decode_request(&valid[..prefix]).is_err(),
            "prefix {prefix} unexpectedly decoded"
        );
    }

    let mut bad = valid.clone();
    bad[0] = 0x04;
    assert_eq!(decode_request(&bad), Err(SocksError::InvalidVersion(0x04)));

    let mut bad = valid.clone();
    bad[1] = 0x09;
    assert_eq!(decode_request(&bad), Err(SocksError::UnknownCommand(0x09)));

    let mut bad = valid.clone();
    bad[2] = 0x01;
    assert_eq!(decode_request(&bad), Err(SocksError::InvalidReserved(0x01)));

    let mut bad = valid.clone();
    bad[3] = 0x05;
    assert_eq!(
        decode_request(&bad),
        Err(SocksError::Address(AddressError::Type(0x05)))
    );

    assert_eq!(
        decode_request(&[0x05, 0x01, 0x00, 0x03, 0x03, b'a', b' ', b'b', 0, 80]),
        Err(SocksError::Address(AddressError::Address))
    );
    assert_eq!(
        decode_request(&[0x05, 0x01, 0x00, 0x03, 0x0b, b'e', b'x', b'a']),
        Err(SocksError::Address(AddressError::Truncated))
    );
    assert_eq!(
        decode_request(&[0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x00]),
        Err(SocksError::Address(AddressError::Truncated))
    );

    let mapped = [
        0x05, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1, 0x00, 0x50,
    ];
    let (decoded, consumed) = decode_request(&mapped).unwrap();
    assert_eq!(consumed, mapped.len());
    assert_eq!(decoded.destination.address, ipv4(192, 0, 2, 1));

    let long_domain = tcp(domain(&"a".repeat(MAX_DOMAIN_LEN + 1)), 80);
    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: long_domain,
    };
    let mut output = vec![0x22];
    assert_eq!(
        encode_request(&request, &mut output),
        Err(SocksError::Address(AddressError::DomainLength))
    );
    assert_eq!(output, [0x22]);
}

#[test]
fn socks5_reply_roundtrip_for_all_codes_and_addresses() {
    for byte in 0x00..=0x08u8 {
        let code = Socks5ReplyCode::try_from(byte).unwrap();
        let reply = SocksReply {
            code,
            address: ipv4(203, 0, 113, 5),
            port: Port::new(8080),
        };
        let mut output = Vec::new();
        encode_reply(&reply, &mut output).unwrap();
        assert_eq!(output[0], 0x05);
        assert_eq!(output[1], byte);
        assert_eq!(output[2], 0x00);
        let mut with_trailing = output.clone();
        with_trailing.extend_from_slice(b"tail");
        let (decoded, consumed) = decode_reply(&with_trailing).unwrap();
        assert_eq!(decoded, reply);
        assert_eq!(consumed, output.len());
    }

    let success = SocksReply {
        code: Socks5ReplyCode::Success,
        address: ipv4(0, 0, 0, 0),
        port: Port::new(0),
    };
    let mut output = Vec::new();
    encode_reply(&success, &mut output).unwrap();
    assert_eq!(output, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x00]);

    let ipv6_reply = SocksReply {
        code: Socks5ReplyCode::GeneralFailure,
        address: ipv6("2001:db8::2"),
        port: Port::new(443),
    };
    let mut output = Vec::new();
    encode_reply(&ipv6_reply, &mut output).unwrap();
    assert_eq!(decode_reply(&output).unwrap(), (ipv6_reply, output.len()));

    let domain_reply = SocksReply {
        code: Socks5ReplyCode::HostUnreachable,
        address: domain("proxy.example"),
        port: Port::new(1080),
    };
    let mut output = Vec::new();
    encode_reply(&domain_reply, &mut output).unwrap();
    assert_eq!(
        decode_reply(&output).unwrap(),
        (domain_reply.clone(), output.len())
    );

    let valid = {
        let mut data = Vec::new();
        encode_reply(&domain_reply, &mut data).unwrap();
        data
    };
    for prefix in 0..valid.len() {
        assert!(decode_reply(&valid[..prefix]).is_err());
    }

    let mut bad = valid.clone();
    bad[0] = 0x04;
    assert_eq!(decode_reply(&bad), Err(SocksError::InvalidVersion(0x04)));

    let mut bad = valid.clone();
    bad[1] = 0x09;
    assert_eq!(decode_reply(&bad), Err(SocksError::InvalidReplyCode(0x09)));

    let mut bad = valid.clone();
    bad[2] = 0x02;
    assert_eq!(decode_reply(&bad), Err(SocksError::InvalidReserved(0x02)));

    let mut bad = valid.clone();
    bad[3] = 0x07;
    assert_eq!(
        decode_reply(&bad),
        Err(SocksError::Address(AddressError::Type(0x07)))
    );
    assert_eq!(
        decode_reply(&[0x05, 0x00, 0x00, 0x03, 0x02, b'a', b' ']),
        Err(SocksError::Address(AddressError::Address))
    );

    let mut output = vec![0x33];
    let unix_reply = SocksReply {
        code: Socks5ReplyCode::Success,
        address: Address::Unix("socket".to_owned()),
        port: Port::new(0),
    };
    assert_eq!(
        encode_reply(&unix_reply, &mut output),
        Err(SocksError::Address(AddressError::Family))
    );
    assert_eq!(output, [0x33]);

    let long_reply = SocksReply {
        code: Socks5ReplyCode::Success,
        address: domain(&"a".repeat(MAX_DOMAIN_LEN + 1)),
        port: Port::new(0),
    };
    assert_eq!(
        encode_reply(&long_reply, &mut output),
        Err(SocksError::Address(AddressError::DomainLength))
    );
    assert_eq!(output, [0x33]);
}

#[test]
fn socks5_udp_packets_roundtrip_and_limits() {
    let destination = udp(ipv4(192, 0, 2, 53), 53);
    let mut header = Vec::new();
    encode_udp_header(&destination, &mut header).unwrap();
    assert_eq!(header, [0x00, 0x00, 0x00, 0x01, 192, 0, 2, 53, 0x00, 0x35]);
    assert_eq!(
        decode_udp_header(&header).unwrap(),
        (destination.clone(), 10)
    );

    let mut packet = Vec::new();
    encode_udp_packet(&destination, b"hello", &mut packet).unwrap();
    let mut expected = header.clone();
    expected.extend_from_slice(b"hello");
    assert_eq!(packet, expected);
    let (decoded_destination, payload) = decode_udp_packet(&packet).unwrap();
    assert_eq!(decoded_destination, destination);
    assert_eq!(payload, b"hello");

    let domain_destination = udp(domain("example.com"), 53);
    let mut packet = Vec::new();
    encode_udp_packet(&domain_destination, b"dns", &mut packet).unwrap();
    let mut expected = vec![0x00, 0x00, 0x00, 0x03, 11];
    expected.extend_from_slice(b"example.com");
    expected.extend_from_slice(&[0x00, 0x35]);
    expected.extend_from_slice(b"dns");
    assert_eq!(packet, expected);
    let (decoded_destination, payload) = decode_udp_packet(&packet).unwrap();
    assert_eq!(decoded_destination, domain_destination);
    assert_eq!(payload, b"dns");

    let ipv6_destination = udp(ipv6("2001:db8::5"), 53);
    let mut packet = Vec::new();
    encode_udp_packet(&ipv6_destination, b"", &mut packet).unwrap();
    assert_eq!(packet.len(), 3 + 1 + 16 + 2);
    let (decoded_destination, payload) = decode_udp_packet(&packet).unwrap();
    assert_eq!(decoded_destination, ipv6_destination);
    assert!(payload.is_empty());

    let header_len = header.len();
    for prefix in 0..header_len {
        assert!(decode_udp_header(&header[..prefix]).is_err());
        assert!(decode_udp_packet(&header[..prefix]).is_err());
    }
    let (decoded_destination, payload) = decode_udp_packet(&header).unwrap();
    assert_eq!(decoded_destination, destination);
    assert!(payload.is_empty());

    let mut fragmented = header.clone();
    fragmented[2] = 0x01;
    assert_eq!(
        decode_udp_header(&fragmented),
        Err(SocksError::UdpFragmentUnsupported(0x01))
    );
    assert_eq!(
        decode_udp_header(&[0x00, 0x00, 0x7f]),
        Err(SocksError::UdpFragmentUnsupported(0x7f))
    );
    assert_eq!(decode_udp_header(&[]), Err(SocksError::Truncated));
    assert_eq!(
        decode_udp_header(&[0x00, 0x00, 0x00, 0x05]),
        Err(SocksError::Address(AddressError::Type(0x05)))
    );
    assert_eq!(
        decode_udp_header(&[0x00, 0x00, 0x00, 0x01, 192, 0, 2, 53]),
        Err(SocksError::Address(AddressError::Truncated))
    );

    let max_payload = vec![0xab; MAX_UDP_PACKET_SIZE - header_len];
    let mut packet = Vec::new();
    encode_udp_packet(&destination, &max_payload, &mut packet).unwrap();
    assert_eq!(packet.len(), MAX_UDP_PACKET_SIZE);
    let (decoded_destination, payload) = decode_udp_packet(&packet).unwrap();
    assert_eq!(decoded_destination, destination);
    assert_eq!(payload, max_payload);

    let oversized = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
    let mut output = vec![0x44];
    assert_eq!(
        encode_udp_packet(&destination, &oversized, &mut output),
        Err(SocksError::UdpPacketTooLarge(
            header_len + MAX_UDP_PACKET_SIZE + 1
        ))
    );
    assert_eq!(output, [0x44]);
    assert_eq!(
        decode_udp_packet(&oversized),
        Err(SocksError::UdpPacketTooLarge(MAX_UDP_PACKET_SIZE + 1))
    );

    let mut output = vec![0x55];
    let unix_destination = Destination {
        network: Network::Udp,
        address: Address::Unix("socket".to_owned()),
        port: Port::new(0),
    };
    assert_eq!(
        encode_udp_header(&unix_destination, &mut output),
        Err(SocksError::Address(AddressError::Family))
    );
    assert_eq!(
        encode_udp_packet(&unix_destination, b"x", &mut output),
        Err(SocksError::Address(AddressError::Family))
    );
    assert_eq!(output, [0x55]);
}

#[test]
fn socks4_ipv4_request_roundtrip_and_bind() {
    let request = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(ipv4(192, 0, 2, 1), 80),
        user_id: "alice".to_owned(),
    };
    let mut output = vec![0xaa];
    encode_socks4_request(&request, &mut output).unwrap();
    let mut expected = vec![0x04, 0x01, 0x00, 0x50, 192, 0, 2, 1];
    expected.extend_from_slice(b"alice");
    expected.push(0x00);
    assert_eq!(&output[1..], expected.as_slice());
    let mut with_trailing = expected.clone();
    with_trailing.extend_from_slice(b"payload");
    let (decoded, consumed) = decode_socks4_request(&with_trailing).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(consumed, expected.len());

    let bind = Socks4Request {
        command: Socks4Command::Bind,
        destination: tcp(ipv4(127, 0, 0, 1), 1080),
        user_id: String::new(),
    };
    let mut output = Vec::new();
    encode_socks4_request(&bind, &mut output).unwrap();
    assert_eq!(output, [0x04, 0x02, 0x04, 0x38, 127, 0, 0, 1, 0x00]);
    assert_eq!(
        decode_socks4_request(&output).unwrap(),
        (bind, output.len())
    );

    let max_user = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(ipv4(203, 0, 113, 1), 443),
        user_id: "u".repeat(MAX_SOCKS4_USER_ID_LEN),
    };
    let mut output = Vec::new();
    encode_socks4_request(&max_user, &mut output).unwrap();
    assert_eq!(output.len(), 2 + 2 + 4 + MAX_SOCKS4_USER_ID_LEN + 1);
    assert_eq!(
        decode_socks4_request(&output).unwrap(),
        (max_user, output.len())
    );
}

#[test]
fn socks4a_domain_request_roundtrip() {
    let request = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(domain("example.com"), 443),
        user_id: "alice".to_owned(),
    };
    let mut output = Vec::new();
    encode_socks4_request(&request, &mut output).unwrap();
    let mut expected = vec![0x04, 0x01, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01];
    expected.extend_from_slice(b"alice\0example.com\0");
    assert_eq!(output, expected);
    assert_eq!(
        decode_socks4_request(&output).unwrap(),
        (request, output.len())
    );

    let empty_user = Socks4Request {
        command: Socks4Command::Bind,
        destination: tcp(domain("host.test"), 80),
        user_id: String::new(),
    };
    let mut output = Vec::new();
    encode_socks4_request(&empty_user, &mut output).unwrap();
    let mut expected = vec![0x04, 0x02, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00];
    expected.extend_from_slice(b"host.test\0");
    assert_eq!(output, expected);
    assert_eq!(
        decode_socks4_request(&output).unwrap(),
        (empty_user, output.len())
    );

    let max_domain = "a".repeat(MAX_DOMAIN_LEN);
    let request = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(domain(&max_domain), 80),
        user_id: "u".to_owned(),
    };
    let mut output = Vec::new();
    encode_socks4_request(&request, &mut output).unwrap();
    let (decoded, consumed) = decode_socks4_request(&output).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(consumed, output.len());

    let numeric_domain = [
        0x04, 0x01, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, b'1', b'.', b'2', b'.', b'3', b'.',
        b'4', 0x00,
    ];
    let (decoded, consumed) = decode_socks4_request(&numeric_domain).unwrap();
    assert_eq!(consumed, numeric_domain.len());
    assert_eq!(decoded.destination, tcp(ipv4(1, 2, 3, 4), 80));
    assert_eq!(decoded.user_id, "");
}

#[test]
fn socks4_encode_rejects_invalid_requests() {
    for ip in [Ipv4Addr::new(0, 1, 2, 3), Ipv4Addr::UNSPECIFIED] {
        let request = Socks4Request {
            command: Socks4Command::Connect,
            destination: tcp(Address::Ipv4(ip), 80),
            user_id: String::new(),
        };
        let mut output = vec![0x66];
        assert_eq!(
            encode_socks4_request(&request, &mut output),
            Err(SocksError::ReservedSocks4Address(ip))
        );
        assert_eq!(output, [0x66]);
    }

    let mut output = vec![0x66];
    let ipv6_request = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(ipv6("2001:db8::1"), 80),
        user_id: String::new(),
    };
    assert_eq!(
        encode_socks4_request(&ipv6_request, &mut output),
        Err(SocksError::Address(AddressError::Family))
    );
    assert_eq!(output, [0x66]);

    let unix_destination = Destination {
        network: Network::Tcp,
        address: Address::Unix("socket".to_owned()),
        port: Port::new(80),
    };
    let unix_request = Socks4Request {
        command: Socks4Command::Connect,
        destination: unix_destination,
        user_id: String::new(),
    };
    assert_eq!(
        encode_socks4_request(&unix_request, &mut output),
        Err(SocksError::Address(AddressError::Family))
    );
    assert_eq!(output, [0x66]);

    let udp_request = Socks4Request {
        command: Socks4Command::Connect,
        destination: udp(ipv4(192, 0, 2, 1), 80),
        user_id: String::new(),
    };
    assert_eq!(
        encode_socks4_request(&udp_request, &mut output),
        Err(SocksError::NetworkMismatch(Network::Udp))
    );
    assert_eq!(output, [0x66]);

    let nul_user = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(ipv4(192, 0, 2, 1), 80),
        user_id: "a\0b".to_owned(),
    };
    assert_eq!(
        encode_socks4_request(&nul_user, &mut output),
        Err(SocksError::InvalidUserId)
    );
    assert_eq!(output, [0x66]);

    let long_user = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(ipv4(192, 0, 2, 1), 80),
        user_id: "u".repeat(MAX_SOCKS4_USER_ID_LEN + 1),
    };
    assert_eq!(
        encode_socks4_request(&long_user, &mut output),
        Err(SocksError::UserIdTooLong(256))
    );
    assert_eq!(output, [0x66]);

    let long_domain = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(domain(&"a".repeat(MAX_DOMAIN_LEN + 1)), 80),
        user_id: String::new(),
    };
    assert_eq!(
        encode_socks4_request(&long_domain, &mut output),
        Err(SocksError::Address(AddressError::DomainLength))
    );
    assert_eq!(output, [0x66]);

    let invalid_domain = Socks4Request {
        command: Socks4Command::Connect,
        destination: tcp(domain("bad host"), 80),
        user_id: String::new(),
    };
    assert_eq!(
        encode_socks4_request(&invalid_domain, &mut output),
        Err(SocksError::Address(AddressError::Address))
    );
    assert_eq!(output, [0x66]);
}

#[test]
fn socks4_decode_rejects_invalid_and_truncated_requests() {
    let valid = {
        let mut data = Vec::new();
        encode_socks4_request(
            &Socks4Request {
                command: Socks4Command::Connect,
                destination: tcp(domain("example.com"), 443),
                user_id: "alice".to_owned(),
            },
            &mut data,
        )
        .unwrap();
        data
    };
    for prefix in 0..valid.len() {
        assert!(decode_socks4_request(&valid[..prefix]).is_err());
    }

    let mut bad = valid.clone();
    bad[0] = 0x05;
    assert_eq!(
        decode_socks4_request(&bad),
        Err(SocksError::InvalidVersion(0x05))
    );

    let mut bad = valid.clone();
    bad[1] = 0x03;
    assert_eq!(
        decode_socks4_request(&bad),
        Err(SocksError::UnknownCommand(0x03))
    );

    assert_eq!(
        decode_socks4_request(&[0x04, 0x01, 0x00, 0x50, 192, 0, 2, 1]),
        Err(SocksError::Truncated)
    );
    assert_eq!(
        decode_socks4_request(&[0x04, 0x01, 0x00, 0x50, 192, 0, 2, 1, b'a']),
        Err(SocksError::Truncated)
    );

    let mut long_user = vec![0x04, 0x01, 0x00, 0x50, 192, 0, 2, 1];
    long_user.extend(std::iter::repeat_n(b'a', MAX_SOCKS4_USER_ID_LEN + 1));
    assert_eq!(
        decode_socks4_request(&long_user),
        Err(SocksError::UserIdTooLong(256))
    );

    assert_eq!(
        decode_socks4_request(&[0x04, 0x01, 0x00, 0x50, 192, 0, 2, 1, 0xff, 0x00]),
        Err(SocksError::InvalidUtf8("user id"))
    );

    let mut missing_domain = vec![0x04, 0x01, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00];
    missing_domain.extend_from_slice(b"example");
    assert_eq!(
        decode_socks4_request(&missing_domain),
        Err(SocksError::Truncated)
    );

    let mut long_domain = vec![0x04, 0x01, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00];
    long_domain.extend(std::iter::repeat_n(b'a', MAX_DOMAIN_LEN + 1));
    assert_eq!(
        decode_socks4_request(&long_domain),
        Err(SocksError::Address(AddressError::DomainLength))
    );

    assert_eq!(
        decode_socks4_request(&[0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0, 0xff, 0]),
        Err(SocksError::InvalidUtf8("SOCKS4a domain"))
    );
    assert_eq!(
        decode_socks4_request(&[0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0, 0]),
        Err(SocksError::Address(AddressError::Address))
    );
    assert_eq!(
        decode_socks4_request(&[
            0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0, b'b', b'a', b'd', b' ', b'h', b'o', b's', b't',
            0,
        ]),
        Err(SocksError::Address(AddressError::Address))
    );
}

#[test]
fn socks4_reply_roundtrip_and_errors() {
    for byte in [0x5a, 0x5b, 0x5c, 0x5d] {
        let code = Socks4ReplyCode::try_from(byte).unwrap();
        let reply = Socks4Reply {
            code,
            address: Ipv4Addr::new(127, 0, 0, 1),
            port: Port::new(1080),
        };
        let mut output = Vec::new();
        encode_socks4_reply(&reply, &mut output).unwrap();
        assert_eq!(output[0], 0x00);
        assert_eq!(output[1], byte);
        let mut with_trailing = output.clone();
        with_trailing.extend_from_slice(b"trailing");
        let (decoded, consumed) = decode_socks4_reply(&with_trailing).unwrap();
        assert_eq!(decoded, reply);
        assert_eq!(consumed, 8);
    }

    let reply = Socks4Reply {
        code: Socks4ReplyCode::Granted,
        address: Ipv4Addr::new(127, 0, 0, 1),
        port: Port::new(1080),
    };
    let mut output = Vec::new();
    encode_socks4_reply(&reply, &mut output).unwrap();
    assert_eq!(output, [0x00, 0x5a, 0x04, 0x38, 127, 0, 0, 1]);

    for prefix in 0..output.len() {
        assert!(decode_socks4_reply(&output[..prefix]).is_err());
    }
    assert_eq!(
        decode_socks4_reply(&[0x01, 0x5a, 0x04, 0x38, 127, 0, 0, 1]),
        Err(SocksError::InvalidVersion(0x01))
    );
    assert_eq!(
        decode_socks4_reply(&[0x00, 0x5e, 0x04, 0x38, 127, 0, 0, 1]),
        Err(SocksError::InvalidReplyCode(0x5e))
    );
}

fn next_byte(state: &mut u64) -> u8 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 24) as u8
}

fn exercise_decoders(input: &[u8]) {
    let _ = decode_greeting(input);
    let _ = decode_method_selection(input);
    let _ = decode_auth(input);
    let _ = decode_auth_reply(input);
    let _ = decode_request(input);
    let _ = decode_reply(input);
    let _ = decode_udp_header(input);
    let _ = decode_udp_packet(input);
    let _ = decode_socks4_request(input);
    let _ = decode_socks4_reply(input);
}

#[test]
fn socks_decoders_never_panic_on_untrusted_input() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for length in [
        0usize, 1, 2, 3, 4, 5, 7, 8, 10, 16, 32, 64, 127, 255, 256, 257, 512,
    ] {
        for version in [0x00u8, 0x01, 0x04, 0x05, 0xff] {
            let mut buffer = vec![0u8; length];
            for byte in &mut buffer {
                *byte = next_byte(&mut state);
            }
            if let Some(first) = buffer.first_mut() {
                *first = version;
            }
            exercise_decoders(&buffer);
        }
    }

    for iteration in 0..256u32 {
        let length = usize::try_from((iteration * 37) % 1024).unwrap();
        let mut buffer = vec![0u8; length];
        for byte in &mut buffer {
            *byte = next_byte(&mut state);
        }
        if buffer.len() > 2 {
            buffer[2] = 0;
        }
        exercise_decoders(&buffer);
    }

    let huge = vec![0x05u8; 100_000];
    exercise_decoders(&huge);
    let mut huge_zero = vec![0u8; 100_000];
    huge_zero[0] = 0x05;
    exercise_decoders(&huge_zero);

    let valid_messages: Vec<Vec<u8>> = {
        let mut messages = Vec::new();
        let mut greetings = Vec::new();
        encode_greeting(&[0x00, 0x02], &mut greetings).unwrap();
        messages.push(greetings);

        let mut auth = Vec::new();
        encode_auth(
            &SocksAuth {
                username: "user".to_owned(),
                password: "pass".to_owned(),
            },
            &mut auth,
        )
        .unwrap();
        messages.push(auth);

        let mut request = Vec::new();
        encode_request(
            &SocksRequest {
                command: SocksCommand::UdpAssociate,
                destination: udp(domain("example.com"), 53),
            },
            &mut request,
        )
        .unwrap();
        messages.push(request);

        let mut reply = Vec::new();
        encode_reply(
            &SocksReply {
                code: Socks5ReplyCode::HostUnreachable,
                address: ipv6("2001:db8::1"),
                port: Port::new(443),
            },
            &mut reply,
        )
        .unwrap();
        messages.push(reply);

        let mut udp_packet = Vec::new();
        encode_udp_packet(&udp(domain("example.com"), 53), b"payload", &mut udp_packet).unwrap();
        messages.push(udp_packet);

        let mut socks4 = Vec::new();
        encode_socks4_request(
            &Socks4Request {
                command: Socks4Command::Connect,
                destination: tcp(domain("example.com"), 443),
                user_id: "user".to_owned(),
            },
            &mut socks4,
        )
        .unwrap();
        messages.push(socks4);

        let mut socks4_reply = Vec::new();
        encode_socks4_reply(
            &Socks4Reply {
                code: Socks4ReplyCode::Rejected,
                address: Ipv4Addr::new(192, 0, 2, 1),
                port: Port::new(1080),
            },
            &mut socks4_reply,
        )
        .unwrap();
        messages.push(socks4_reply);
        messages
    };
    for message in valid_messages {
        for byte in 0..=u8::MAX {
            let mut mutated = message.clone();
            if let Some(first) = mutated.first_mut() {
                *first = byte;
            }
            exercise_decoders(&mutated);
        }
    }
}
