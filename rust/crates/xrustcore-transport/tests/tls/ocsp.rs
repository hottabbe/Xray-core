use super::*;

use std::sync::Mutex;

use rcgen::CustomExtension;
use ring::digest::SHA1_FOR_LEGACY_USE_ONLY;
use rustls::{
    DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName as RustlsServerName, UnixTime},
};
use x509_parser::parse_x509_certificate;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let significant = &bytes[first..];
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    tlv(0x30, &out)
}

fn aia_extension(ocsp_url: &str, ca_issuers_url: Option<&str>) -> CustomExtension {
    let oid_ocsp = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    let oid_ca_issuers = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];
    let mut descriptions = vec![sequence(&[
        tlv(0x06, &oid_ocsp),
        tlv(0x86, ocsp_url.as_bytes()),
    ])];
    if let Some(url) = ca_issuers_url {
        descriptions.push(sequence(&[
            tlv(0x06, &oid_ca_issuers),
            tlv(0x86, url.as_bytes()),
        ]));
    }
    CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], sequence(&descriptions))
}

fn ocsp_identity(
    ocsp_url: &str,
    ca_issuers_url: Option<&str>,
    include_ca: bool,
) -> (Certificate, Certificate, Vec<u8>) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let mut leaf_params = CertificateParams::new(vec![NAME.into()]).unwrap();
    leaf_params
        .custom_extensions
        .push(aia_extension(ocsp_url, ca_issuers_url));
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params
        .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
        .unwrap();
    let certificate = if include_ca {
        (leaf.pem() + &ca.pem()).into_bytes()
    } else {
        leaf.pem().into_bytes()
    };
    let identity = Certificate {
        certificate,
        key: leaf_key.serialize_der(),
        ..Default::default()
    };
    let ca_der = ca.der().to_vec();
    (identity, trust(&ca_der), ca_der)
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: String,
    body: Vec<u8>,
}

type HttpHandler = dyn Fn(&RecordedRequest) -> (u16, Vec<u8>) + Send + Sync;

fn spawn_http(
    listener: TcpListener,
    handler: Arc<HttpHandler>,
) -> Arc<Mutex<Vec<RecordedRequest>>> {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let recorded = recorded.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let header_end = loop {
                    if let Some(end) = buffer
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .map(|index| index + 4)
                    {
                        break end;
                    }
                    let mut chunk = [0u8; 4096];
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 || buffer.len() > 64 * 1024 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                };
                let headers = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
                let mut lines = headers.split("\r\n");
                let mut request_line = lines.next().unwrap_or_default().split_whitespace();
                let method = request_line.next().unwrap_or_default().to_owned();
                let path = request_line.next().unwrap_or_default().to_owned();
                let content_length = lines
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while buffer.len() < header_end + content_length {
                    let mut chunk = [0u8; 4096];
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                let body = buffer
                    .get(header_end..header_end + content_length)
                    .unwrap_or_default()
                    .to_vec();
                let request = RecordedRequest {
                    method,
                    path,
                    headers,
                    body,
                };
                if let Ok(mut guard) = recorded.lock() {
                    guard.push(request.clone());
                }
                let (status, body) = handler(&request);
                let status_text = if status == 200 { "OK" } else { "Error" };
                let redirect = if status == 307 {
                    "Location: /redirected\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 {status} {status_text}\r\n{redirect}Content-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.flush().await;
                let _ = socket.shutdown().await;
            });
        }
    });
    requests
}

struct CapturingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    response: Arc<Mutex<Vec<u8>>>,
}

impl std::fmt::Debug for CapturingVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapturingVerifier").finish()
    }
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &RustlsServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Ok(mut slot) = self.response.lock() {
            *slot = ocsp_response.to_vec();
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

async fn handshake_capture(
    listener: &mut dyn Listener,
    root_der: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Vec<u8> {
    capture(listener, root_der, versions, None).await
}

async fn capture(
    listener: &mut dyn Listener,
    root_der: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
    ech: Option<&str>,
) -> Vec<u8> {
    let addr = tcp(listener.local_addr());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(root_der.to_vec())).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = match ech {
        Some(encoded) => {
            let list = data_encoding::BASE64.decode(encoded.as_bytes()).unwrap();
            builder
                .with_ech(xrustcore_tls::ech::client_config(&list).unwrap().into())
                .unwrap()
        }
        None => builder.with_protocol_versions(versions).unwrap(),
    };
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CapturingVerifier {
            inner: verifier,
            response: captured.clone(),
        }))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(addr).await.unwrap();
    let name = RustlsServerName::try_from(NAME.to_owned()).unwrap();
    let (client, server) = tokio::join!(
        timeout(LIMIT, connector.connect(name, stream)),
        timeout(LIMIT, listener.accept()),
    );
    let client = client.unwrap().unwrap();
    let server = server.unwrap().unwrap();
    assert!(client.get_ref().1.alpn_protocol().is_some());
    if ech.is_some() {
        assert_eq!(
            client.get_ref().1.ech_status(),
            rustls::client::EchStatus::Accepted
        );
    }
    assert!(server.tls_info().is_some());
    captured.lock().unwrap().clone()
}

// The first fetch runs asynchronously, just like Go's setupOcspTicker.
async fn wait_for_staple(listener: &mut dyn Listener, root: &Certificate, expected: &[u8]) {
    timeout(LIMIT, async {
        loop {
            if handshake_capture(listener, &root.certificate, &[&rustls::version::TLS13]).await
                == expected
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ocsp_stapling_fetches_from_bundled_issuer_for_tls12_and_tls13() {
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    let (identity, root, _ca_der) = ocsp_identity(&format!("http://{fake_addr}/ocsp"), None, true);
    let response = b"bundled-issuer-ocsp-response-der".to_vec();
    let responder = response.clone();
    let requests = spawn_http(fake, Arc::new(move |_| (200, responder.clone())));

    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    fs::write(&cert_path, &identity.certificate).unwrap();
    fs::write(&key_path, &identity.key).unwrap();
    let entry = Certificate {
        certificate_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        ocsp_stapling: 60,
        ..Default::default()
    };
    let mut listener = listen(&server(entry)).await;
    wait_for_staple(&mut *listener, &root, &response).await;

    {
        let recorded = requests.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, "POST");
        assert_eq!(recorded[0].path, "/ocsp");
        assert!(
            recorded[0]
                .headers
                .to_ascii_lowercase()
                .contains("content-type: application/ocsp-request")
        );
        assert_eq!(recorded[0].body.first(), Some(&0x30));
    }

    for versions in [
        &[&rustls::version::TLS12][..],
        &[&rustls::version::TLS13][..],
    ] {
        let captured = handshake_capture(&mut *listener, &root.certificate, versions).await;
        assert_eq!(captured, response, "TLS version {:?}", versions[0].version);
    }
}

#[tokio::test]
async fn ocsp_stapling_fetches_aia_issuer_and_hashes_it_in_cert_id() {
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    let (identity, root, ca_der) = ocsp_identity(
        &format!("http://{fake_addr}/ocsp"),
        Some(&format!("http://{fake_addr}/ca.der")),
        false,
    );
    let response = b"fetched-issuer-ocsp-response-der".to_vec();
    let ca_body = ca_der.clone();
    let responder = response.clone();
    let requests = spawn_http(
        fake,
        Arc::new(move |request| match request.path.as_str() {
            // Go uses both bodies regardless of HTTP status.
            "/ca.der" => (404, ca_body.clone()),
            "/ocsp" => (503, responder.clone()),
            _ => (404, Vec::new()),
        }),
    );

    let entry = Certificate {
        ocsp_stapling: 60,
        ..identity
    };
    let mut listener = listen(&server(entry)).await;
    wait_for_staple(&mut *listener, &root, &response).await;

    {
        let recorded = requests.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(recorded[0].path, "/ca.der");
        assert_eq!(recorded[1].method, "POST");
        assert_eq!(recorded[1].path, "/ocsp");
        let (_, ca) = parse_x509_certificate(&ca_der).unwrap();
        let name_hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, ca.subject().as_raw());
        let key_hash = digest(
            &SHA1_FOR_LEGACY_USE_ONLY,
            ca.public_key().subject_public_key.data.as_ref(),
        );
        assert!(
            recorded[1]
                .body
                .windows(name_hash.as_ref().len())
                .any(|window| window == name_hash.as_ref())
        );
        assert!(
            recorded[1]
                .body
                .windows(key_hash.as_ref().len())
                .any(|window| window == key_hash.as_ref())
        );
    }

    let captured = handshake_capture(
        &mut *listener,
        &root.certificate,
        &[&rustls::version::TLS13],
    )
    .await;
    assert_eq!(captured, response);
}

#[tokio::test]
async fn aia_issuer_is_retrieved_before_invalid_ocsp_url_fails() {
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/issuer", fake.local_addr().unwrap());
    let (mut identity, root, ca) = ocsp_identity("http://%", Some(&url), false);
    identity.ocsp_stapling = 60;
    let requests = spawn_http(fake, Arc::new(move |_| (200, ca.clone())));
    let mut listener = listen(&server(identity)).await;
    timeout(LIMIT, async {
        while requests.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let staple = handshake_capture(
        &mut *listener,
        &root.certificate,
        &[&rustls::version::TLS13],
    )
    .await;
    assert!(staple.is_empty());
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/issuer");
}

#[tokio::test]
async fn ech_staples_the_leaf_after_authenticated_redirect() {
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://u:p%40ss@{}/ocsp", fake.local_addr().unwrap());
    let (mut identity, root, _) = ocsp_identity(&url, None, true);
    identity.ocsp_stapling = 60;
    // OCSPResponseStatus.tryLater is a valid, opaque DER error response.
    const RESPONSE: &[u8] = &[0x30, 3, 10, 1, 3];
    let requests = spawn_http(
        fake,
        Arc::new(|r| match r.path.as_str() {
            "/ocsp" => (307, vec![]),
            "/redirected" => (200, RESPONSE.to_vec()),
            _ => (404, vec![]),
        }),
    );
    let (client, mut config) = ech::configs(1);
    config.certificate = vec![identity];
    let mut listener = listen(&config).await;
    wait_for_staple(&mut *listener, &root, RESPONSE).await;
    let observed = capture(
        &mut *listener,
        &root.certificate,
        &[],
        Some(&client.ech_config_list),
    )
    .await;
    assert_eq!(observed, RESPONSE);
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0]
            .headers
            .contains("Authorization: Basic dTpwQHNz")
    );
    assert_eq!(requests[1].method, "POST");
    assert_eq!(requests[1].body, requests[0].body);
    assert!(!requests[1].headers.contains("u:p"));
}

#[tokio::test]
async fn ticker_refreshes_retains_on_failure_and_stops_with_listener() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ocsp", fake.local_addr().unwrap());
    let (mut identity, root, _) = ocsp_identity(&url, None, true);
    identity.ocsp_stapling = 1;
    let count = AtomicUsize::new(0);
    let requests = spawn_http(
        fake,
        Arc::new(move |_| {
            (
                200,
                match count.fetch_add(1, Ordering::SeqCst) {
                    0 => b"first".to_vec(),
                    1 => vec![1; 65536], // too large for CertificateEntry
                    _ => b"second".to_vec(),
                },
            )
        }),
    );
    let mut listener = listen(&server(identity)).await;
    wait_for_staple(&mut *listener, &root, b"first").await;
    timeout(LIMIT, async {
        while requests.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        handshake_capture(
            &mut *listener,
            &root.certificate,
            &[&rustls::version::TLS12]
        )
        .await,
        b"first"
    );
    wait_for_staple(&mut *listener, &root, b"second").await;
    let active = handshake(&mut *listener, &client(vec![root])).await;
    listener.close().await;
    let count = requests.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert_eq!(requests.lock().unwrap().len(), count);
    exchange(active.0, active.1).await;
}

#[tokio::test]
async fn ocsp_stapling_respects_one_time_loading_and_disabled_stapling() {
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    let (identity, root, _ca_der) = ocsp_identity(&format!("http://{fake_addr}/ocsp"), None, true);
    let requests = spawn_http(fake, Arc::new(|_| (200, b"should-not-be-used".to_vec())));

    for (ocsp_stapling, one_time_loading) in [(1, true), (0, false)] {
        let entry = Certificate {
            ocsp_stapling,
            one_time_loading,
            ..identity.clone()
        };
        let mut listener = listen(&server(entry)).await;
        let captured = handshake_capture(
            &mut *listener,
            &root.certificate,
            &[&rustls::version::TLS13],
        )
        .await;
        assert!(captured.is_empty(), "OCSP should not be fetched or stapled");
    }
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_ocsp_request_matches_on_the_wire() {
    use rustls_pki_types::{PrivatePkcs8KeyDer, pem::PemObject};
    use std::process::Stdio;
    use tokio::process::Command;

    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = fake.local_addr().unwrap();
    let (identity, root, ca) = ocsp_identity(
        &format!("http://u:p%40ss@{addr}/ocsp"),
        Some(&format!("http://{addr}/issuer")),
        false,
    );
    const RESPONSE: &[u8] = &[0x30, 3, 10, 1, 3];
    let requests = spawn_http(
        fake,
        Arc::new(move |r| match r.path.as_str() {
            "/issuer" => (200, ca.clone()),
            "/ocsp" => (307, vec![]),
            "/redirected" => (200, RESPONSE.to_vec()),
            _ => (404, vec![]),
        }),
    );
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert");
    let key = dir.path().join("key");
    fs::write(&cert, &identity.certificate).unwrap();
    let der = PrivatePkcs8KeyDer::from(identity.key);
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        data_encoding::BASE64.encode(der.secret_pkcs8_der())
    );
    assert!(PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes()).is_ok());
    fs::write(&key, pem).unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = serde_json::json!({
        "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks",
            "streamSettings":{"security":"tls","tlsSettings":{"certificates":[{
                "certificateFile":cert, "keyFile":key, "ocspStapling":60
            }]}}
        }],
        "outbounds":[{"protocol":"blackhole"}]
    });
    let mut go = Command::new(std::env::var_os("XRUSTCORE_GO_XRAY").unwrap())
        .args(["run", "-c", "stdin:"])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    go.stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .await
        .unwrap();
    timeout(LIMIT, async {
        while requests.lock().unwrap().len() < 3 {
            assert!(go.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    go.kill().await.unwrap();
    let mut listener = listen(&server(Certificate {
        certificate_path: cert.to_string_lossy().into_owned(),
        key_path: key.to_string_lossy().into_owned(),
        ocsp_stapling: 60,
        ..Default::default()
    }))
    .await;
    wait_for_staple(&mut *listener, &root, RESPONSE).await;
    let recorded = requests.lock().unwrap();
    assert_eq!(recorded.len(), 6);
    for (go, rust) in recorded[..3].iter().zip(&recorded[3..]) {
        assert_eq!(go.method, rust.method);
        assert_eq!(go.path, rust.path);
        assert_eq!(go.body, rust.body);
        for header in [
            "Authorization: Basic dTpwQHNz",
            "Content-Type: application/ocsp-request",
        ] {
            assert_eq!(go.headers.contains(header), rust.headers.contains(header));
        }
    }
}

#[tokio::test]
async fn ocsp_fetch_failure_keeps_listener_running_without_staple() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);
    let (identity, root, _ca_der) =
        ocsp_identity(&format!("http://{closed_addr}/ocsp"), None, true);
    let entry = Certificate {
        ocsp_stapling: 1,
        ..identity
    };
    let mut listener = listen(&server(entry)).await;
    let captured = handshake_capture(
        &mut *listener,
        &root.certificate,
        &[&rustls::version::TLS13],
    )
    .await;
    assert!(captured.is_empty());
}

#[tokio::test]
async fn cancellation_interrupts_an_in_flight_fetch_before_listener_drop() {
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ocsp", fake.local_addr().unwrap());
    let (mut identity, root, _) = ocsp_identity(&url, None, true);
    identity.ocsp_stapling = 3600;
    let ctx = listen_ctx(memory(&server(identity)));
    let cancel = ctx.cancel.clone();
    let mut listener = TransportRegistry::new().listen(ctx).await.unwrap();
    let (mut socket, _) = timeout(LIMIT, fake.accept()).await.unwrap().unwrap();
    let mut request = vec![socket.read_u8().await.unwrap()];
    let active = handshake(&mut *listener, &client(vec![root])).await;
    cancel.cancel();
    timeout(LIMIT, socket.read_to_end(&mut request))
        .await
        .unwrap()
        .unwrap();
    assert!(request.starts_with(b"POST /ocsp "));
    exchange(active.0, active.1).await;
}

#[tokio::test]
async fn live_reload_swaps_the_chain_key_and_staple_together() {
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", fake.local_addr().unwrap());
    let (a, first, _) = ocsp_identity(&format!("{url}/first"), None, true);
    let (b, second, _) = ocsp_identity(&format!("{url}/second"), None, true);
    let requests = spawn_http(fake, Arc::new(|r| (200, r.path.as_bytes().to_vec())));
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert");
    let key = dir.path().join("key");
    fs::write(&cert, &a.certificate).unwrap();
    fs::write(&key, &a.key).unwrap();
    let entry = Certificate {
        certificate_path: cert.to_string_lossy().into_owned(),
        key_path: key.to_string_lossy().into_owned(),
        ocsp_stapling: 1,
        ..Default::default()
    };
    let mut fixed = listen(&server(Certificate {
        one_time_loading: true,
        ..entry.clone()
    }))
    .await;
    let mut live = listen(&server(entry)).await;
    wait_for_staple(&mut *live, &first, b"/first").await;
    // A non-atomic deployment: the second key doesn't match the old leaf.
    fs::write(&key, &b.key).unwrap();
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert_eq!(
        handshake_capture(&mut *live, &first.certificate, &[&rustls::version::TLS13]).await,
        b"/first"
    );
    let tmp = dir.path().join("new");
    fs::write(&tmp, &b.certificate).unwrap();
    fs::rename(tmp, cert).unwrap();
    timeout(LIMIT, async {
        while !requests.lock().unwrap().iter().any(|r| r.path == "/second") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let config = Arc::new(memory(&client(vec![second.clone()])));
    timeout(LIMIT, async {
        while pair(&mut *live, config.clone()).await.0.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        handshake_capture(&mut *live, &second.certificate, &[&rustls::version::TLS12]).await,
        b"/second"
    );
    assert!(
        handshake_capture(&mut *fixed, &first.certificate, &[&rustls::version::TLS12])
            .await
            .is_empty()
    );
}
