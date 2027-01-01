use super::*;
use crate::{TransportError, tls::reality::connect_with_verifier};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, duplex},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;

const NAME: &str = "site.test";
const CHROME: ClientHelloSpec = ClientHelloSpec::Chrome155;

fn client() -> RealityClientConfig {
    let mut cfg = RealityClientConfig::new(NAME.to_owned(), [7; 32], [1; 8]);
    cfg.fingerprint = "yandex".into();
    cfg.spider_x = "/start?q=1".into();
    cfg.spider_y = [4, 4, 2, 2, 2, 2, 5, 5, 0, 0];
    cfg
}

#[test]
fn navigation_stays_on_site_and_selects_browser_by_fingerprint() {
    let site = Site::new(&client(), CHROME).unwrap();
    site.discover(br#"href="//foreign" href="https://site.test.evil/take" href="https://other/out" href="/a.js" href="https://site.test/ok" href="/ok""#);
    assert_eq!(site.paths.lock().unwrap().len(), 2);
    assert_eq!(site.paths.lock().unwrap()[1], "https://site.test/ok");
    for (spec, ua) in [
        (ClientHelloSpec::Firefox148, "Firefox/"),
        (ClientHelloSpec::Safari26_3, "Safari/"),
    ] {
        let (_, headers) = navigation_headers(spec);
        assert!(headers["user-agent"].to_str().unwrap().contains(ua));
        assert!(!headers.contains_key("sec-ch-ua"));
        assert_eq!(headers.contains_key("sec-fetch-user"), ua == "Firefox/");
    }
}

#[tokio::test]
async fn firefox_follows_only_same_origin_redirects_within_one_visit() {
    let mut cfg = client();
    cfg.spider_y[2..].fill(0);
    let site = Site::new(&cfg, ClientHelloSpec::Firefox148).unwrap();
    let (a, b) = duplex(4096);
    let target = async {
        let mut h2 = h2::server::handshake(b).await.unwrap();
        for (stream, path, location) in [
            (3, "/start?q=1", "more#fragment"),
            (5, "/more", "https://other.test/foreign"),
        ] {
            let (req, mut send) = h2.accept().await.unwrap().unwrap();
            assert_eq!(send.stream_id().as_u32(), stream);
            assert_eq!(req.uri().path_and_query().unwrap(), path);
            assert_eq!(req.uri().authority().unwrap(), NAME);
            if stream == 5 {
                assert_eq!(
                    req.headers()[header::REFERER],
                    "https://site.test/start?q=1"
                );
            }
            send.send_response(
                http::Response::builder()
                    .status(302)
                    .header(header::LOCATION, location)
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        }
        assert!(h2.accept().await.is_none());
    };
    timeout(REQUEST, async {
        let (response, ()) = tokio::join!(site.run(a), target);
        assert!(response.unwrap_err().to_string().contains("off-site"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn trusted_site_gets_navigation_on_original_socket_but_never_a_proxy_session() {
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        for trusted in [true, false] {
            let pair = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            if trusted {
                roots.add(pair.cert.der().clone()).unwrap();
            } else {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()
            .unwrap();
            let mut tls = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![pair.cert.der().clone()],
                    rustls_pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der())
                        .into(),
                )
                .unwrap();
            if version == &rustls::version::TLS13 {
                tls.alpn_protocols = vec![b"h2".to_vec()];
            }
            let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let io = TcpStream::connect(sink.local_addr().unwrap())
                .await
                .unwrap();
            let site = async {
                let accepted = TlsAcceptor::from(Arc::new(tls))
                    .accept(sink.accept().await.unwrap().0)
                    .await;
                if !trusted {
                    assert!(accepted.is_err());
                    return;
                }
                let mut h2 = h2::server::handshake(accepted.unwrap()).await.unwrap();
                let mut requests = Vec::new();
                while let Some(Ok((req, mut respond))) = h2.accept().await {
                    assert_eq!(req.method(), "GET");
                    assert_eq!(req.uri().authority().unwrap(), NAME);
                    let headers = req.headers();
                    assert_eq!(headers["sec-fetch-mode"], "navigate");
                    assert_eq!(headers["sec-fetch-dest"], "document");
                    assert_eq!(headers["sec-ch-ua-platform"], "\"Windows\"");
                    assert!(headers["user-agent"].to_str().unwrap().contains("Chrome/"));
                    let cookies = headers
                        .get_all("cookie")
                        .iter()
                        .map(|h| h.to_str().unwrap())
                        .collect::<Vec<_>>()
                        .join("; ");
                    requests.push((
                        req.uri().to_string(),
                        headers.get("referer").cloned(),
                        cookies,
                    ));
                    let mut stream = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    stream
                        .send_data(Bytes::from_static(br#"<a href="/news">News</a>"#), true)
                        .unwrap();
                }
                assert_eq!(requests.len(), 5);
                let first = "https://site.test/start?q=1";
                assert_eq!(requests[0], (first.into(), None, "padding=0000".into()));
                // The two workers can interleave and revisit the same link.
                // Each second GET must refer to its worker's first URL.
                let mut initial = Vec::new();
                let mut previous = Vec::new();
                for (url, referer, cookie) in &requests[1..] {
                    assert!(url == first || url == "https://site.test/news");
                    let referer = referer.as_ref().unwrap().to_str().unwrap();
                    match cookie.as_str() {
                        "padding=0000" => {
                            assert_eq!(referer, first);
                            initial.push(url.as_str());
                        }
                        "padding=0000; padding=0000" => previous.push(referer),
                        _ => panic!("wrong Spider padding"),
                    }
                }
                initial.sort_unstable();
                previous.sort_unstable();
                assert_eq!(initial, previous);
            };
            let dial = async {
                let result = connect_with_verifier(
                    Box::new(io),
                    &client(),
                    false,
                    &CancellationToken::new(),
                    verifier,
                )
                .await;
                let Err(TransportError::TlsHandshake(err)) = result else {
                    panic!("site passed REALITY")
                };
                assert_eq!(err.kind() == io::ErrorKind::PermissionDenied, trusted);
            };
            timeout(Duration::from_secs(8), async {
                tokio::join!(site, dial);
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn return_delay_is_independent_of_stalled_site_and_background_is_cancellable() {
    for cancel in [true, false] {
        let (io, mut site) = duplex(4096);
        let mut cfg = client();
        cfg.spider_y[8..].fill(42);
        let token = CancellationToken::new();
        let start = Instant::now();
        navigate(io, &cfg, CHROME, &token).await;
        assert_eq!(start.elapsed(), Duration::from_millis(42));
        if cancel {
            token.cancel();
        }
        let mut wire = vec![];
        site.read_to_end(&mut wire).await.unwrap();
        assert!(wire.starts_with(b"PRI * HTTP/2.0"));
        if cancel {
            assert_eq!(start.elapsed(), Duration::from_millis(42));
        } else {
            assert!(start.elapsed() >= REQUEST && start.elapsed() <= LIFETIME);
        }
    }

    let (io, mut site) = duplex(4096);
    let mut cfg = client();
    cfg.spider_y[8..].fill(1000);
    let token = CancellationToken::new();
    assert!(
        timeout(Duration::from_millis(1), navigate(io, &cfg, CHROME, &token))
            .await
            .is_err()
    );
    timeout(Duration::from_millis(1), site.read_to_end(&mut vec![]))
        .await
        .unwrap()
        .unwrap();
}
