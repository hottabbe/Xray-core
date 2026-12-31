//! External helper, built in the Xray Go module. Its `server` command
//! prints one loopback address, then serves exactly three connections.

use super::{LOCAL, NAME, bounded, configs, exchange, standard_tls, tls_echo};
use std::process::Stdio;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
};
use xrustcore_tls::{
    CipherSuite, ClientHelloParams, Error, RealityServer, ServerOptions, X25519, X25519_MLKEM768,
    client_with_params,
};

fn helper() -> Command {
    let mut cmd =
        Command::new(std::env::var_os("XRUSTCORE_GO_REALITY").expect("path to Go helper"));
    cmd.kill_on_drop(true);
    cmd
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_REALITY (xtls/reality.Server + local Go TLS target)"]
async fn rust_client_go_server() {
    for (name, pq, group) in [(NAME, "plain", "x25519"), ("pq.test", "pq", "hybrid")] {
        bounded(async {
            let mut child = helper()
                .args(["server", name, pq, group])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let mut addr = String::new();
            stdout.read_line(&mut addr).await.unwrap();
            let (mut client, config) = configs(name, pq == "pq");
            client.mldsa65_verify = RealityServer::new(config).unwrap().mldsa65_public_key();
            for (fp, alpn) in [
                ("yandex", None),
                ("firefox", Some(&["http/1.1"][..])),
                ("safari", Some(&[][..])),
            ] {
                client.fingerprint = fp.into();
                let mut params = ClientHelloParams::new(client.spec().unwrap(), name).unwrap();
                params.alpn = alpn;
                let tcp = TcpStream::connect(addr.trim()).await.unwrap();
                let mut stream = client_with_params(tcp, &client, params).await.unwrap();
                let expected = if group == "hybrid" {
                    X25519_MLKEM768
                } else {
                    X25519
                };
                assert_eq!(stream.negotiated().group, expected);
                assert_eq!(stream.server_name(), Some(name));
                assert_eq!(stream.alpn_protocol(), None);
                if fp == "firefox" {
                    // This xtls/reality version pads all outgoing handshake
                    // messages like the Target, including KeyUpdate replies
                    // for which it has no recorded length. Rotate one way.
                    stream.key_update(false).await.unwrap();
                }
                exchange(&mut stream, true).await;
                stream.shutdown().await.unwrap();
            }
            assert!(child.wait().await.unwrap().success());
        })
        .await;
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_REALITY (Xray reality.UClient)"]
async fn go_client_rust_server() {
    for (name, pq, group) in [(NAME, "plain", X25519), ("pq.test", "pq", X25519_MLKEM768)] {
        for (suite, (fp, protocol)) in CipherSuite::ALL.into_iter().zip([
            ("yandex", "h2"),
            ("firefox", "http/1.1"),
            ("safari", ""),
        ]) {
            bounded(async {
                let (_, mut config) = configs(name, pq == "pq");
                let dest = super::target::bind(&mut config).await;
                let alpn = (!protocol.is_empty()).then(|| protocol.as_bytes().to_vec());
                let server = RealityServer::with_options(
                    config,
                    ServerOptions {
                        suites: vec![suite],
                        groups: vec![group],
                        alpn: alpn.clone().into_iter().collect(),
                        client_cert_verifier: None,
                    },
                )
                .unwrap();
                let listener = TcpListener::bind(LOCAL).await.unwrap();
                let addr = listener.local_addr().unwrap().to_string();
                let mut child = helper()
                    .args(["client", name, pq, &addr, fp, protocol])
                    .spawn()
                    .unwrap();
                let (tcp, _) = listener.accept().await.unwrap();
                let (stream, ()) = tokio::join!(
                    server.accept_tcp(tcp),
                    super::target::serve(&dest, suite, group),
                );
                let mut stream = stream.unwrap();
                assert_eq!(stream.negotiated().group, group);
                assert_eq!(stream.negotiated().suite, suite);
                assert_eq!(stream.server_name(), Some(name));
                assert_eq!(stream.alpn_protocol(), alpn.as_deref());
                stream.key_update(true).await.unwrap();
                exchange(&mut stream, false).await;
                // uTLS answers KeyUpdate before writing this last byte.
                assert_eq!(stream.read_u8().await.unwrap(), b'!');
                assert!(child.wait().await.unwrap().success());
            })
            .await;
        }
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_REALITY (Xray uTLS client, h2 ALPS)"]
async fn go_utls_application_settings_and_retry() {
    for (group, pq) in [
        (X25519, "pq"),
        (xrustcore_tls::P256, "plain"),
        (xrustcore_tls::P256, "pq"),
    ] {
        bounded(async {
            let (_, config) = configs(NAME, pq == "pq");
            let server = RealityServer::with_options(
                config,
                ServerOptions {
                    suites: vec![CipherSuite::Aes128GcmSha256],
                    groups: vec![group],
                    alpn: vec![b"h2".to_vec()],
                    client_cert_verifier: None,
                },
            )
            .unwrap()
            .with_local_handshake()
            .with_certificate_compression()
            .with_application_settings(vec![0, 0, 0, 4, 0, 0, 0, 0, 0])
            .unwrap();
            let listener = TcpListener::bind(LOCAL).await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let mut child = helper()
                .args(["client", NAME, pq, &addr, "yandex", "h2", "alps"])
                .spawn()
                .unwrap();
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = server.accept_tcp(tcp).await.unwrap();
            assert_eq!(stream.negotiated().group, group);
            exchange(&mut stream, false).await;
            assert_eq!(stream.read_u8().await.unwrap(), b'!');
            assert!(child.wait().await.unwrap().success());
        })
        .await;
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_REALITY (Go crypto/tls client)"]
async fn go_tls_via_fallback() {
    bounded(async {
        let (_, config) = configs(NAME, false);
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let dest = TcpListener::bind(LOCAL).await.unwrap();
        let server = RealityServer::new(xrustcore_tls::RealityServerConfig {
            dest: dest.local_addr().unwrap().to_string(),
            ..config
        })
        .unwrap();
        let mut child = helper()
            .args(["fallback", NAME, "plain", &addr])
            .spawn()
            .unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let (_, result, status) = tokio::join!(
            tls_echo(dest, standard_tls().1),
            server.accept_tcp(tcp),
            child.wait()
        );
        assert!(status.unwrap().success());
        assert!(matches!(result, Err(Error::Fallback(_))));
    })
    .await;
}
