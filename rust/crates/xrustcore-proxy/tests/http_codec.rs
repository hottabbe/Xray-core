use std::net::{Ipv4Addr, Ipv6Addr};

use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proxy::http::{
    BasicAuth, HTTP_DEFAULT_PORT, Header, Headers, HttpError, HttpRequest, HttpResponse,
    HttpVersion, MAX_HEADER_BYTES, MAX_HEADER_COUNT, MAX_REQUEST_LINE_LEN, MAX_STATUS_LINE_LEN,
    RequestTarget, decode_request, decode_response, encode_absolute_request,
    encode_basic_authorization, encode_connect_request, encode_request, encode_response,
    parse_basic_authorization, verify_basic_authorization,
};

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> Address {
    Address::Ipv4(Ipv4Addr::new(a, b, c, d))
}

fn ipv6(text: &str) -> Address {
    Address::Ipv6(text.parse::<Ipv6Addr>().unwrap())
}

fn domain(text: &str) -> Address {
    Address::Domain(text.to_owned())
}

fn tcp(address: Address, port: u16) -> Destination {
    Destination::new(Network::Tcp, address, Port::new(port)).unwrap()
}

fn decode_request_err(input: &[u8]) -> HttpError {
    decode_request(input).unwrap_err()
}

fn decode_response_err(input: &[u8]) -> HttpError {
    decode_response(input).unwrap_err()
}

#[test]
fn http_version_parse_and_display() {
    assert_eq!(HttpVersion::Http10.as_str(), "HTTP/1.0");
    assert_eq!(HttpVersion::Http11.as_str(), "HTTP/1.1");
    assert_eq!(HttpVersion::Http11.to_string(), "HTTP/1.1");
    assert_eq!(HttpVersion::Http10.to_string(), "HTTP/1.0");
    assert_eq!(HttpVersion::parse("HTTP/1.0"), Ok(HttpVersion::Http10));
    assert_eq!(HttpVersion::parse("HTTP/1.1"), Ok(HttpVersion::Http11));
    for value in ["", "HTTP/1.2", "HTTP/2.0", "http/1.1", "HTTP/1.1 "] {
        assert_eq!(
            HttpVersion::parse(value),
            Err(HttpError::UnsupportedHttpVersion),
            "{value:?}"
        );
    }
    assert_eq!(HTTP_DEFAULT_PORT, Port::new(80));
}

#[test]
fn basic_auth_roundtrip_and_verification() {
    let auth = BasicAuth::new("user", "pass");
    assert_eq!(auth.to_header_value(), "Basic dXNlcjpwYXNz");
    assert_eq!(encode_basic_authorization(&auth), "Basic dXNlcjpwYXNz");
    assert_eq!(
        parse_basic_authorization("Basic dXNlcjpwYXNz").unwrap(),
        auth
    );
    assert!(auth.matches("user", "pass"));
    assert!(!auth.matches("user", "wrong"));
    assert!(!auth.matches("wrong", "pass"));
    assert!(!auth.matches("user", "pa"));
    assert!(!auth.matches("us", "pass"));
    assert_eq!(
        verify_basic_authorization("Basic dXNlcjpwYXNz", "user", "pass"),
        Ok(true)
    );
    assert_eq!(
        verify_basic_authorization("Basic dXNlcjpwYXNz", "user", "nope"),
        Ok(false)
    );

    let colon_password = BasicAuth::new("user", "pa:ss");
    assert_eq!(colon_password.to_header_value(), "Basic dXNlcjpwYTpzcw==");
    assert_eq!(
        parse_basic_authorization(&colon_password.to_header_value()).unwrap(),
        colon_password
    );

    for auth in [
        BasicAuth::new("", ""),
        BasicAuth::new("user", ""),
        BasicAuth::new("", "pass"),
        BasicAuth::new("пользователь", "пароль"),
    ] {
        let header = auth.to_header_value();
        assert_eq!(parse_basic_authorization(&header).unwrap(), auth);
    }
    assert_eq!(BasicAuth::new("", "").to_header_value(), "Basic Og==");
    assert_eq!(
        BasicAuth::new("", "pass").to_header_value(),
        "Basic OnBhc3M="
    );
    assert_eq!(
        BasicAuth::new("user", "").to_header_value(),
        "Basic dXNlcjo="
    );
}

#[test]
fn basic_auth_rejects_malformed_values() {
    for value in ["", "Basic", "basic dXNlcjpwYXNz", "Bearer dXNlcjpwYXNz"] {
        assert_eq!(
            parse_basic_authorization(value),
            Err(HttpError::UnsupportedAuthScheme),
            "{value:?}"
        );
    }
    assert!(matches!(
        parse_basic_authorization("Basic !!!"),
        Err(HttpError::InvalidBase64(_))
    ));
    assert_eq!(
        parse_basic_authorization("Basic bm9jb2xvbg=="),
        Err(HttpError::MissingAuthSeparator)
    );
    assert_eq!(
        parse_basic_authorization("Basic "),
        Err(HttpError::MissingAuthSeparator)
    );
    assert_eq!(
        parse_basic_authorization("Basic /zpwYXNz"),
        Err(HttpError::InvalidUtf8("Basic username"))
    );
    assert_eq!(
        parse_basic_authorization("Basic dXNlcjr/"),
        Err(HttpError::InvalidUtf8("Basic password"))
    );
    assert!(matches!(
        verify_basic_authorization("Basic !!!", "user", "pass"),
        Err(HttpError::InvalidBase64(_))
    ));
    assert_eq!(
        parse_basic_authorization("Basic dXNl\ncjpwYXNz").unwrap(),
        BasicAuth::new("user", "pass")
    );
}

#[test]
fn headers_collection_preserves_order_and_lookup() {
    let mut headers = Headers::new();
    assert!(headers.is_empty());
    assert_eq!(headers.len(), 0);
    assert!(headers.entries().is_empty());
    assert_eq!(headers.get("Host"), None);
    assert!(!headers.contains("host"));

    headers.append("X-One", "a");
    headers.append("x-one", "b");
    headers.append("Host", "example.com");
    assert_eq!(headers.len(), 3);
    assert!(!headers.is_empty());
    assert_eq!(headers.get("x-one"), Some("a"));
    assert_eq!(headers.get_all("X-ONE"), vec!["a", "b"]);
    assert!(headers.contains("hOsT"));
    assert_eq!(
        headers.entries(),
        [
            Header {
                name: "X-One".to_owned(),
                value: "a".to_owned(),
            },
            Header {
                name: "x-one".to_owned(),
                value: "b".to_owned(),
            },
            Header {
                name: "Host".to_owned(),
                value: "example.com".to_owned(),
            },
        ]
    );

    headers.set("X-ONE", "c");
    assert_eq!(headers.len(), 2);
    assert_eq!(headers.get_all("x-one"), vec!["c"]);
    assert_eq!(
        headers.entries().last().map(|header| header.name.as_str()),
        Some("X-ONE")
    );
    assert_eq!(headers.get("Host"), Some("example.com"));

    headers.remove("host");
    assert_eq!(headers.len(), 1);
    assert_eq!(headers.get("Host"), None);
    headers.remove("missing");
    assert_eq!(headers.len(), 1);

    headers.set("Host", "example.org");
    assert_eq!(headers.get("host"), Some("example.org"));
    assert_eq!(headers.len(), 2);
}

#[test]
fn http_request_connect_and_absolute_encoding() {
    let destination = tcp(domain("example.com"), 443);
    let request = HttpRequest::connect(&destination, HttpVersion::Http11).unwrap();
    assert_eq!(request.method, "CONNECT");
    assert_eq!(
        request.target,
        RequestTarget::Connect {
            address: domain("example.com"),
            port: Port::new(443),
        }
    );
    assert_eq!(request.version, HttpVersion::Http11);
    assert_eq!(request.headers.get("Host"), Some("example.com:443"));
    assert!(request.is_connect());

    let mut output = Vec::new();
    encode_connect_request(&destination, None, &mut output).unwrap();
    assert_eq!(
        output,
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    );
    let (decoded, consumed) = decode_request(&output).unwrap();
    assert_eq!(consumed, output.len());
    assert!(decoded.is_connect());
    assert_eq!(decoded.destination(HTTP_DEFAULT_PORT).unwrap(), destination);
    assert_eq!(decoded.headers.get("Proxy-Connection"), Some("Keep-Alive"));
    assert_eq!(decoded.basic_auth().unwrap(), None);

    let auth = BasicAuth::new("user", "pass");
    let mut output = Vec::new();
    encode_connect_request(&destination, Some(&auth), &mut output).unwrap();
    assert_eq!(
        output,
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: Keep-Alive\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
    );
    let (decoded, consumed) = decode_request(&output).unwrap();
    assert_eq!(consumed, output.len());
    assert_eq!(decoded.basic_auth().unwrap(), Some(auth.clone()));

    let ipv6_destination = tcp(ipv6("2001:db8::1"), 443);
    let mut output = Vec::new();
    encode_connect_request(&ipv6_destination, None, &mut output).unwrap();
    assert_eq!(
        output,
        b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    );

    let destination = tcp(domain("example.com"), 443);
    let request =
        HttpRequest::absolute("GET", &destination, "/path?q=1", HttpVersion::Http11).unwrap();
    assert_eq!(
        request.target,
        RequestTarget::Absolute {
            scheme: "http".to_owned(),
            address: domain("example.com"),
            port: Some(Port::new(443)),
            path: "/path?q=1".to_owned(),
        }
    );
    assert_eq!(request.headers.get("Host"), Some("example.com:443"));
    let mut output = Vec::new();
    encode_absolute_request("GET", &destination, "/path?q=1", None, &mut output).unwrap();
    assert_eq!(
        output,
        b"GET http://example.com:443/path?q=1 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
    );
    let (decoded, consumed) = decode_request(&output).unwrap();
    assert_eq!(consumed, output.len());
    assert_eq!(decoded, request);

    let mut output = Vec::new();
    encode_absolute_request("GET", &destination, "/path?q=1", Some(&auth), &mut output).unwrap();
    assert_eq!(
        output,
        b"GET http://example.com:443/path?q=1 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
    );
    let (decoded, _) = decode_request(&output).unwrap();
    assert_eq!(decoded.basic_auth().unwrap(), Some(auth));

    let mut output = vec![0xaa];
    assert_eq!(
        HttpRequest::absolute("BAD METHOD", &destination, "/", HttpVersion::Http11),
        Err(HttpError::InvalidMethod)
    );
    for path in ["", "relative", "/bad path", "/bad#fragment", "*"] {
        assert_eq!(
            HttpRequest::absolute("GET", &destination, path, HttpVersion::Http11),
            Err(HttpError::InvalidPath),
            "{path:?}"
        );
    }

    let unix_destination = Destination {
        network: Network::Tcp,
        address: Address::Unix("socket".to_owned()),
        port: Port::new(80),
    };
    assert_eq!(
        HttpRequest::connect(&unix_destination, HttpVersion::Http11),
        Err(HttpError::InvalidRequestTarget)
    );
    assert_eq!(
        HttpRequest::absolute("GET", &unix_destination, "/", HttpVersion::Http11),
        Err(HttpError::InvalidRequestTarget)
    );

    let mut invalid_request = HttpRequest::connect(&destination, HttpVersion::Http11).unwrap();
    invalid_request.headers.set("Bad Name", "value");
    assert_eq!(
        encode_request(&invalid_request, &mut output),
        Err(HttpError::InvalidHeaderName)
    );
    assert_eq!(output, [0xaa]);

    invalid_request.headers.remove("Bad Name");
    invalid_request.headers.set("X-Test", "ok\r\nInjected: yes");
    assert_eq!(
        encode_request(&invalid_request, &mut output),
        Err(HttpError::InvalidHeaderValue)
    );
    assert_eq!(output, [0xaa]);
}

#[test]
fn http_request_auth_and_keep_alive_helpers() {
    let destination = tcp(domain("example.com"), 443);
    let mut request = HttpRequest::connect(&destination, HttpVersion::Http11).unwrap();
    assert_eq!(request.proxy_authorization(), None);
    assert_eq!(request.basic_auth().unwrap(), None);
    assert!(!request.proxy_connection_keep_alive());

    request.set_basic_auth(&BasicAuth::new("user", "pass"));
    assert_eq!(request.proxy_authorization(), Some("Basic dXNlcjpwYXNz"));
    assert_eq!(
        request.basic_auth().unwrap(),
        Some(BasicAuth::new("user", "pass"))
    );

    request.headers.set("Proxy-Connection", "  Keep-Alive  ");
    assert!(request.proxy_connection_keep_alive());
    request.headers.set("Proxy-Connection", "close");
    assert!(!request.proxy_connection_keep_alive());

    request.headers.set("Proxy-Authorization", "Bearer token");
    assert_eq!(request.basic_auth(), Err(HttpError::UnsupportedAuthScheme));
    request.headers.remove("Proxy-Authorization");
    assert_eq!(request.basic_auth().unwrap(), None);
}

#[test]
fn http_decode_connect_request_and_destination() {
    let input =
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive\r\n\r\nearly";
    let (request, consumed) = decode_request(input).unwrap();
    assert_eq!(consumed, input.len() - 5);
    assert_eq!(&input[consumed..], b"early");
    assert_eq!(request.method, "CONNECT");
    assert_eq!(
        request.target,
        RequestTarget::Connect {
            address: domain("example.com"),
            port: Port::new(443),
        }
    );
    assert_eq!(request.version, HttpVersion::Http11);
    assert!(request.is_connect());
    assert!(request.proxy_connection_keep_alive());
    assert_eq!(
        request.destination(Port::new(3128)).unwrap(),
        tcp(domain("example.com"), 443)
    );

    let input = b"CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n";
    let (request, consumed) = decode_request(input).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(
        request.target,
        RequestTarget::Connect {
            address: ipv6("2001:db8::1"),
            port: Port::new(8443),
        }
    );
    assert_eq!(request.headers.len(), 0);
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(ipv6("2001:db8::1"), 8443)
    );

    let input = b"connect example.com:443 HTTP/1.1\r\n\r\n";
    let (request, _) = decode_request(input).unwrap();
    assert!(request.is_connect());

    for (input, error) in [
        (
            &b"CONNECT example.com HTTP/1.1\r\n\r\n"[..],
            HttpError::MissingPort,
        ),
        (
            &b"CONNECT example.com: HTTP/1.1\r\n\r\n"[..],
            HttpError::MissingPort,
        ),
        (
            &b"CONNECT [::1] HTTP/1.1\r\n\r\n"[..],
            HttpError::MissingPort,
        ),
        (
            &b"CONNECT user@example.com:443 HTTP/1.1\r\n\r\n"[..],
            HttpError::InvalidRequestTarget,
        ),
        (
            &b"CONNECT /path:443 HTTP/1.1\r\n\r\n"[..],
            HttpError::InvalidRequestTarget,
        ),
        (
            &b"CONNECT [::1 HTTP/1.1\r\n\r\n"[..],
            HttpError::InvalidRequestTarget,
        ),
        (
            &b"CONNECT [bad]:443 HTTP/1.1\r\n\r\n"[..],
            HttpError::InvalidRequestTarget,
        ),
        (
            &b"CONNECT [::1]extra:443 HTTP/1.1\r\n\r\n"[..],
            HttpError::InvalidRequestTarget,
        ),
        (
            &b"CONNECT example.com:abc HTTP/1.1\r\n\r\n"[..],
            HttpError::Address(AddressError::Port),
        ),
        (
            &b"CONNECT example.com:99999 HTTP/1.1\r\n\r\n"[..],
            HttpError::Address(AddressError::Port),
        ),
    ] {
        assert_eq!(decode_request_err(input), error, "{:?}", input);
    }
}

#[test]
fn http_decode_absolute_and_origin_requests() {
    let input = b"GET http://example.com:8080/a/b?c=1 HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: test\r\n\r\n";
    let (request, consumed) = decode_request(input).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(request.method, "GET");
    assert_eq!(
        request.target,
        RequestTarget::Absolute {
            scheme: "http".to_owned(),
            address: domain("example.com"),
            port: Some(Port::new(8080)),
            path: "/a/b?c=1".to_owned(),
        }
    );
    assert_eq!(request.version, HttpVersion::Http11);
    assert_eq!(request.headers.get("user-agent"), Some("test"));
    assert!(!request.is_connect());
    assert!(!request.proxy_connection_keep_alive());
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(domain("example.com"), 8080)
    );

    let input = b"GET http://example.com/path HTTP/1.0\r\n\r\n";
    let (request, consumed) = decode_request(input).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(
        request.target,
        RequestTarget::Absolute {
            scheme: "http".to_owned(),
            address: domain("example.com"),
            port: None,
            path: "/path".to_owned(),
        }
    );
    assert_eq!(request.version, HttpVersion::Http10);
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(domain("example.com"), 80)
    );

    let (request, _) = decode_request(b"GET http://example.com HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(
        request.target,
        RequestTarget::Absolute {
            scheme: "http".to_owned(),
            address: domain("example.com"),
            port: None,
            path: "/".to_owned(),
        }
    );
    let (request, _) = decode_request(b"GET http://example.com?x=1 HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(
        request.target,
        RequestTarget::Absolute {
            scheme: "http".to_owned(),
            address: domain("example.com"),
            port: None,
            path: "/?x=1".to_owned(),
        }
    );
    let (request, _) = decode_request(b"GET http://[2001:db8::1]:8080/ HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(
        request.target,
        RequestTarget::Absolute {
            scheme: "http".to_owned(),
            address: ipv6("2001:db8::1"),
            port: Some(Port::new(8080)),
            path: "/".to_owned(),
        }
    );
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(ipv6("2001:db8::1"), 8080)
    );

    let (request, _) = decode_request(b"GET HTTP://example.com/ HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(domain("example.com"), 80)
    );

    let (request, _) = decode_request(b"GET https://example.com/secure HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT),
        Err(HttpError::UnsupportedScheme("https".to_owned()))
    );

    let input = b"GET /path?q=1 HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
    let (request, consumed) = decode_request(input).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(
        request.target,
        RequestTarget::Origin("/path?q=1".to_owned())
    );
    assert_eq!(
        request.destination(Port::new(3128)).unwrap(),
        tcp(domain("example.com"), 8080)
    );

    let (request, _) = decode_request(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(Port::new(3128)).unwrap(),
        tcp(domain("example.com"), 3128)
    );
    let (request, _) = decode_request(b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(ipv4(192, 0, 2, 1), 80)
    );
    let (request, _) =
        decode_request(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(ipv6("2001:db8::1"), 8080)
    );
    let (request, _) = decode_request(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(ipv6("2001:db8::1"), 80)
    );

    let input = b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let (request, consumed) = decode_request(input).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(request.target, RequestTarget::Origin("*".to_owned()));
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT).unwrap(),
        tcp(domain("example.com"), 80)
    );
    let mut encoded = Vec::new();
    encode_request(&request, &mut encoded).unwrap();
    assert_eq!(encoded, input);

    let (request, _) = decode_request(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT),
        Err(HttpError::MissingHost)
    );

    let (request, _) = decode_request(b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT),
        Err(HttpError::InvalidRequestTarget)
    );
    let (request, _) = decode_request(b"GET / HTTP/1.1\r\nHost: example.com:abc\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT),
        Err(HttpError::Address(AddressError::Port))
    );
    let (request, _) = decode_request(b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n").unwrap();
    assert_eq!(
        request.destination(HTTP_DEFAULT_PORT),
        Err(HttpError::InvalidRequestTarget)
    );
}

#[test]
fn http_request_decode_rejects_malformed_requests() {
    assert_eq!(decode_request_err(b""), HttpError::Truncated);
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\n"),
        HttpError::Truncated
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: x\r\n"),
        HttpError::Truncated
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r"),
        HttpError::Truncated
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\nHost: x\r\n\r\n"),
        HttpError::InvalidLineEnding
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\rXHost: x\r\n\r\n"),
        HttpError::InvalidLineEnding
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: x\n\r\n"),
        HttpError::InvalidLineEnding
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1 extra\r\n\r\n"),
        HttpError::InvalidRequestLine
    );
    assert_eq!(
        decode_request_err(b"GET\r\n\r\n"),
        HttpError::InvalidRequestLine
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1 \r\n\r\n"),
        HttpError::InvalidRequestLine
    );
    assert_eq!(
        decode_request_err(b"G@T / HTTP/1.1\r\n\r\n"),
        HttpError::InvalidMethod
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/2.0\r\n\r\n"),
        HttpError::UnsupportedHttpVersion
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: x\r\nBadHeader\r\n\r\n"),
        HttpError::InvalidHeaderLine
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: x\r\nBad Name: y\r\n\r\n"),
        HttpError::InvalidHeaderName
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: x\r\n X: y\r\n\r\n"),
        HttpError::InvalidHeaderName
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: x\r\nX: a\x00b\r\n\r\n"),
        HttpError::InvalidHeaderValue
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: x\r\nX: \xff\r\n\r\n"),
        HttpError::InvalidHeaderValue
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: x\r\n\xff: y\r\n\r\n"),
        HttpError::InvalidHeaderName
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
        HttpError::DuplicateHost
    );
    assert_eq!(
        decode_request_err(b"GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n"),
        HttpError::DuplicateHost
    );
    assert_eq!(
        decode_request_err(b"GET foo HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
    assert_eq!(
        decode_request_err(b"GET /a#b HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
    assert_eq!(
        decode_request_err(b"GET http:// HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
    assert_eq!(
        decode_request_err(b"GET 1http://example.com/ HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
    assert_eq!(
        decode_request_err(b"GET http://user@example.com/ HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
    assert_eq!(
        decode_request_err(b"GET http://example.com:bad/ HTTP/1.1\r\n\r\n"),
        HttpError::Address(AddressError::Port)
    );
    assert_eq!(
        decode_request_err(b"GET http://[::1/ HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
    assert_eq!(
        decode_request_err(b"GET http://[::1]x/ HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
    assert_eq!(
        decode_request_err(b"GET http://[bad]/ HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
    assert_eq!(
        decode_request_err(b"GET /a\x01b HTTP/1.1\r\n\r\n"),
        HttpError::InvalidRequestTarget
    );
}

#[test]
fn http_request_line_and_header_limits() {
    let target = format!("/{}", "a".repeat(MAX_REQUEST_LINE_LEN - 14));
    let line_len = 4 + target.len() + 9;
    assert_eq!(line_len, MAX_REQUEST_LINE_LEN);
    let input = format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n");
    let (request, consumed) = decode_request(input.as_bytes()).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(request.target, RequestTarget::Origin(target));

    let target = format!("/{}", "a".repeat(MAX_REQUEST_LINE_LEN - 13));
    let input = format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(
        decode_request_err(input.as_bytes()),
        HttpError::RequestLineTooLong
    );

    let value = "a".repeat(MAX_HEADER_BYTES - 7);
    let input = format!("GET / HTTP/1.1\r\nX: {value}\r\n\r\n");
    let (request, consumed) = decode_request(input.as_bytes()).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(request.headers.len(), 1);
    assert_eq!(request.headers.get("X"), Some(value.as_str()));

    let value = "a".repeat(MAX_HEADER_BYTES - 6);
    let input = format!("GET / HTTP/1.1\r\nX: {value}\r\n\r\n");
    assert_eq!(
        decode_request_err(input.as_bytes()),
        HttpError::HeadersTooLarge
    );
    let value = "a".repeat(70_000);
    let input = format!("GET / HTTP/1.1\r\nX: {value}\r\n\r\n");
    assert_eq!(
        decode_request_err(input.as_bytes()),
        HttpError::HeadersTooLarge
    );

    let headers = "A: b\r\n".repeat(MAX_HEADER_COUNT);
    let input = format!("GET http://example.com/ HTTP/1.1\r\n{headers}\r\n");
    let (request, consumed) = decode_request(input.as_bytes()).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(request.headers.len(), MAX_HEADER_COUNT);

    let headers = "A: b\r\n".repeat(MAX_HEADER_COUNT + 1);
    let input = format!("GET http://example.com/ HTTP/1.1\r\n{headers}\r\n");
    assert_eq!(
        decode_request_err(input.as_bytes()),
        HttpError::TooManyHeaders
    );
}

#[test]
fn http_response_builders_and_encoding() {
    let response = HttpResponse::connect_established();
    assert_eq!(response.version, HttpVersion::Http11);
    assert_eq!(response.status, 200);
    assert_eq!(response.reason, "Connection established");
    assert!(response.headers.is_empty());
    assert!(response.is_success());
    let mut output = Vec::new();
    encode_response(&response, &mut output).unwrap();
    assert_eq!(output, b"HTTP/1.1 200 Connection established\r\n\r\n");

    let response = HttpResponse::bad_request();
    assert_eq!(response.status, 400);
    assert_eq!(response.reason, "Bad Request");
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert_eq!(response.headers.get("Proxy-Connection"), Some("close"));
    assert_eq!(response.headers.get("Content-Length"), Some("0"));
    assert!(!response.is_success());
    let mut output = Vec::new();
    encode_response(&response, &mut output).unwrap();
    assert_eq!(
        output,
        b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n"
    );

    let response = HttpResponse::proxy_auth_required();
    assert_eq!(response.status, 407);
    assert_eq!(response.reason, "Proxy Authentication Required");
    assert_eq!(
        response.headers.get("Proxy-Authenticate"),
        Some("Basic realm=\"proxy\"")
    );
    let mut output = Vec::new();
    encode_response(&response, &mut output).unwrap();
    assert_eq!(
        output,
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n"
    );

    let response = HttpResponse::method_not_allowed("GET, POST");
    assert_eq!(response.status, 405);
    assert_eq!(response.reason, "Method Not Allowed");
    assert_eq!(response.headers.get("Allow"), Some("GET, POST"));
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert_eq!(response.headers.get("Content-Length"), Some("0"));
    let mut output = Vec::new();
    encode_response(&response, &mut output).unwrap();
    assert_eq!(
        output,
        b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, POST\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    let (decoded, consumed) = decode_response(&output).unwrap();
    assert_eq!(consumed, output.len());
    assert_eq!(decoded, response);

    let response = HttpResponse::not_implemented();
    assert_eq!(response.status, 501);
    assert_eq!(response.reason, "Not Implemented");
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert_eq!(response.headers.get("Content-Length"), Some("0"));
    let mut output = Vec::new();
    encode_response(&response, &mut output).unwrap();
    assert_eq!(
        output,
        b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );

    let response = HttpResponse::service_unavailable();
    assert_eq!(response.status, 503);
    assert_eq!(response.reason, "Service Unavailable");
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert_eq!(response.headers.get("Proxy-Connection"), Some("close"));
    assert_eq!(response.headers.get("Content-Length"), Some("0"));
    let mut output = Vec::new();
    encode_response(&response, &mut output).unwrap();
    assert_eq!(
        output,
        b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n"
    );

    for (status, expected) in [
        (199u16, false),
        (200, true),
        (204, true),
        (299, true),
        (300, false),
        (407, false),
        (501, false),
    ] {
        assert_eq!(
            HttpResponse::new(HttpVersion::Http11, status, "Status").is_success(),
            expected,
            "status {status}"
        );
    }
}

#[test]
fn http_response_encoding_validation_and_atomicity() {
    let mut output = vec![0xcc];
    for status in [0u16, 99, 600, 1000, u16::MAX] {
        let response = HttpResponse::new(HttpVersion::Http11, status, "Status");
        assert_eq!(
            encode_response(&response, &mut output),
            Err(HttpError::InvalidStatusCode(status))
        );
        assert_eq!(output, [0xcc]);
    }

    for reason in [
        "bad\r\nreason",
        "bad\nreason",
        "bad\rreason",
        "bad\x01reason",
        "bad\x7freason",
    ] {
        let response = HttpResponse::new(HttpVersion::Http11, 200, reason);
        assert_eq!(
            encode_response(&response, &mut output),
            Err(HttpError::InvalidReason)
        );
        assert_eq!(output, [0xcc]);
    }

    let mut response = HttpResponse::new(HttpVersion::Http11, 200, "OK");
    response.headers.set("Bad Name", "value");
    assert_eq!(
        encode_response(&response, &mut output),
        Err(HttpError::InvalidHeaderName)
    );
    assert_eq!(output, [0xcc]);

    response.headers.remove("Bad Name");
    response.headers.set("X-Test", "value\r\nInjected: 1");
    assert_eq!(
        encode_response(&response, &mut output),
        Err(HttpError::InvalidHeaderValue)
    );
    assert_eq!(output, [0xcc]);

    let response = HttpResponse::new(HttpVersion::Http11, 100, "Continue");
    let mut output = Vec::new();
    encode_response(&response, &mut output).unwrap();
    assert_eq!(output, b"HTTP/1.1 100 Continue\r\n\r\n");

    let response = HttpResponse::new(HttpVersion::Http10, 599, "");
    let mut output = Vec::new();
    encode_response(&response, &mut output).unwrap();
    assert_eq!(output, b"HTTP/1.0 599 \r\n\r\n");
}

#[test]
fn http_response_decoding_and_edges() {
    let input = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test:  hello world  \r\n\r\nhello";
    let (response, consumed) = decode_response(input).unwrap();
    assert_eq!(consumed, input.len() - 5);
    assert_eq!(&input[consumed..], b"hello");
    assert_eq!(response.version, HttpVersion::Http11);
    assert_eq!(response.status, 200);
    assert_eq!(response.reason, "OK");
    assert_eq!(response.headers.get("content-length"), Some("5"));
    assert_eq!(response.headers.get("x-test"), Some("hello world"));
    assert_eq!(response.headers.get("X-Test"), Some("hello world"));
    assert_eq!(response.headers.get_all("X-Test"), vec!["hello world"]);
    assert!(response.is_success());
    let mut encoded = Vec::new();
    encode_response(&response, &mut encoded).unwrap();
    let (roundtrip, consumed) = decode_response(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(roundtrip, response);

    let input = b"HTTP/1.1 200 Connection established\r\n\r\nTLS";
    let (response, consumed) = decode_response(input).unwrap();
    assert_eq!(consumed, input.len() - 3);
    assert_eq!(&input[consumed..], b"TLS");
    assert_eq!(response, HttpResponse::connect_established());

    for input in [&b"HTTP/1.1 200\r\n\r\n"[..], &b"HTTP/1.1 200 \r\n\r\n"[..]] {
        let (response, consumed) = decode_response(input).unwrap();
        assert_eq!(consumed, input.len());
        assert_eq!(response.status, 200);
        assert_eq!(response.reason, "");
    }

    let (response, _) = decode_response(b"HTTP/1.0 204 No Content\r\n\r\n").unwrap();
    assert_eq!(response.version, HttpVersion::Http10);
    assert_eq!(response.status, 204);
    assert_eq!(response.reason, "No Content");
    assert!(response.is_success());

    let (response, _) = decode_response(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
    assert_eq!(response.status, 100);
    assert_eq!(response.reason, "Continue");
    assert!(!response.is_success());

    let (response, _) = decode_response(b"HTTP/1.1 599 Custom\r\n\r\n").unwrap();
    assert_eq!(response.status, 599);
    assert_eq!(response.reason, "Custom");
    assert!(!response.is_success());

    let (response, _) =
        decode_response(b"HTTP/1.1 404 Not Found\r\nX-A: 1\r\nx-a: 2\r\n\r\n").unwrap();
    assert_eq!(response.headers.get_all("X-A"), vec!["1", "2"]);
    assert_eq!(response.reason, "Not Found");

    assert_eq!(decode_response_err(b""), HttpError::Truncated);
    assert_eq!(
        decode_response_err(b"HTTP/1.1 200 OK\r\n"),
        HttpError::Truncated
    );
    assert_eq!(
        decode_response_err(b"HTTP/1.1 200 OK\r"),
        HttpError::Truncated
    );
    assert_eq!(
        decode_response_err(b"HTTP/1.1 200 OK\n\n"),
        HttpError::InvalidLineEnding
    );
    assert_eq!(
        decode_response_err(b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n"),
        HttpError::InvalidHeaderLine
    );
    for input in [
        &b"HTTP/2.0 200 OK\r\n\r\n"[..],
        &b"http/1.1 200 OK\r\n\r\n"[..],
        &b"HTTP/1.1\r\n\r\n"[..],
        &b"HTTP/1.1 \r\n\r\n"[..],
        &b"HTTP/1.1 20 OK\r\n\r\n"[..],
        &b"HTTP/1.1 200OK\r\n\r\n"[..],
        &b"HTTP/1.1 2x0 OK\r\n\r\n"[..],
        &b"HTTP/1.1 200 O\x01K\r\n\r\n"[..],
        &b"HTTP/1.1 200 \xff\r\n\r\n"[..],
    ] {
        let error = decode_response_err(input);
        assert!(
            matches!(
                error,
                HttpError::UnsupportedHttpVersion | HttpError::InvalidStatusLine
            ),
            "{:?} -> {error:?}",
            input
        );
    }
    assert_eq!(
        decode_response_err(b"HTTP/1.1 099 Bad\r\n\r\n"),
        HttpError::InvalidStatusCode(99)
    );
    assert_eq!(
        decode_response_err(b"HTTP/1.1 600 Bad\r\n\r\n"),
        HttpError::InvalidStatusCode(600)
    );
    assert_eq!(
        decode_response_err(b"HTTP/1.1 2000 Bad\r\n\r\n"),
        HttpError::InvalidStatusLine
    );
    for prefix in 0..b"HTTP/1.1 200 OK\r\n\r\n".len() {
        assert!(decode_response(&b"HTTP/1.1 200 OK\r\n\r\n"[..prefix]).is_err());
    }
}

#[test]
fn http_response_line_and_header_limits() {
    let reason = "a".repeat(MAX_STATUS_LINE_LEN - 13);
    let input = format!("HTTP/1.1 200 {reason}\r\n\r\n");
    let (response, consumed) = decode_response(input.as_bytes()).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(response.status, 200);
    assert_eq!(response.reason, reason);

    let reason = "a".repeat(MAX_STATUS_LINE_LEN - 12);
    let input = format!("HTTP/1.1 200 {reason}\r\n\r\n");
    assert_eq!(
        decode_response_err(input.as_bytes()),
        HttpError::StatusLineTooLong
    );

    let headers = "A: b\r\n".repeat(MAX_HEADER_COUNT);
    let input = format!("HTTP/1.1 200 OK\r\n{headers}\r\n");
    let (response, consumed) = decode_response(input.as_bytes()).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(response.headers.len(), MAX_HEADER_COUNT);

    let headers = "A: b\r\n".repeat(MAX_HEADER_COUNT + 1);
    let input = format!("HTTP/1.1 200 OK\r\n{headers}\r\n");
    assert_eq!(
        decode_response_err(input.as_bytes()),
        HttpError::TooManyHeaders
    );

    let value = "a".repeat(MAX_HEADER_BYTES - 7);
    let input = format!("HTTP/1.1 200 OK\r\nX: {value}\r\n\r\n");
    let (response, consumed) = decode_response(input.as_bytes()).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(response.headers.get("X"), Some(value.as_str()));

    let value = "a".repeat(MAX_HEADER_BYTES - 6);
    let input = format!("HTTP/1.1 200 OK\r\nX: {value}\r\n\r\n");
    assert_eq!(
        decode_response_err(input.as_bytes()),
        HttpError::HeadersTooLarge
    );
}

fn next_byte(state: &mut u64) -> u8 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 24) as u8
}

fn exercise_http_decoders(input: &[u8]) {
    if let Ok((request, _)) = decode_request(input) {
        let _ = request.is_connect();
        let _ = request.proxy_connection_keep_alive();
        let _ = request.basic_auth();
        let _ = request.destination(HTTP_DEFAULT_PORT);
        let mut encoded = Vec::new();
        let _ = encode_request(&request, &mut encoded);
    }
    if let Ok((response, _)) = decode_response(input) {
        let _ = response.is_success();
        let mut encoded = Vec::new();
        let _ = encode_response(&response, &mut encoded);
    }
    if let Ok(text) = std::str::from_utf8(input)
        && let Ok(auth) = parse_basic_authorization(text)
    {
        let _ = auth.matches(&auth.username, &auth.password);
    }
}

#[test]
fn http_decoders_and_basic_auth_never_panic_on_untrusted_input() {
    let mut state = 0x1234_5678_9abc_def1u64;
    let alphabet = b"GETPOSTCONNECTHTTP/1.1 \r\n:.@[]%?#+0123456789abcdefABCDEF\x00\x01\x7f\xff";
    for iteration in 0..512u32 {
        let length = usize::try_from((iteration * 53) % 400).unwrap();
        let mut buffer = vec![0u8; length];
        for byte in &mut buffer {
            let index = usize::from(next_byte(&mut state)) % alphabet.len();
            *byte = alphabet[index];
        }
        exercise_http_decoders(&buffer);
    }

    let valid_requests: [&[u8]; 4] = [
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
        b"GET http://example.com:8080/path?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n",
        b"GET /path HTTP/1.0\r\nHost: [2001:db8::1]:8080\r\n\r\n",
        b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n",
    ];
    for request in valid_requests {
        for prefix in 0..=request.len() {
            exercise_http_decoders(&request[..prefix]);
        }
        for byte in 0..=u8::MAX {
            let mut mutated = request.to_vec();
            mutated[0] = byte;
            exercise_http_decoders(&mutated);
        }
    }

    let valid_responses: [&[u8]; 3] = [
        b"HTTP/1.1 200 Connection established\r\n\r\n",
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n",
        b"HTTP/1.0 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\nbody",
    ];
    for response in valid_responses {
        for prefix in 0..=response.len() {
            exercise_http_decoders(&response[..prefix]);
        }
        for byte in 0..=u8::MAX {
            let mut mutated = response.to_vec();
            mutated[0] = byte;
            exercise_http_decoders(&mutated);
        }
    }

    let huge = vec![b'a'; 100_000];
    exercise_http_decoders(&huge);
    assert_eq!(decode_request_err(&huge), HttpError::RequestLineTooLong);
    assert_eq!(decode_response_err(&huge), HttpError::StatusLineTooLong);

    let huge_header = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(100_000));
    assert_eq!(
        decode_request_err(huge_header.as_bytes()),
        HttpError::HeadersTooLarge
    );
    let huge_auth = format!("Basic {}", "A".repeat(100_003));
    exercise_http_decoders(huge_auth.as_bytes());

    let mut auth_state = 0xdead_beef_cafe_f00du64;
    for _ in 0..128 {
        let length = usize::from(next_byte(&mut auth_state) % 128);
        let mut text = String::from("Basic ");
        for _ in 0..length {
            let byte = next_byte(&mut auth_state);
            if byte.is_ascii() {
                text.push(char::from(byte));
            }
        }
        let _ = parse_basic_authorization(&text);
        let _ = verify_basic_authorization(&text, "user", "pass");
    }
}
