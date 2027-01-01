//! Local WARP peers with independent endpoint and client identities.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use rcgen::{CertificateParams, DistinguishedName, KeyPair, PublicKeyData};
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio::{net::TcpListener, time::timeout};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{masque, tls},
};
use xrustcore_session::CancellationToken;

use crate::{
    DialContext, MemoryStreamConfig, SecurityType, TransportError, TransportSettings,
    masque::MasqueClient,
};

pub(in crate::masque) struct Peer {
    pub server: ServerConfig,
    pub client: masque::Warp,
    pub tls: tls::Config,
    pin: Vec<u8>,
}

impl Peer {
    pub(in crate::masque) fn new(h3: bool) -> Self {
        let client = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let endpoint = KeyPair::generate().unwrap();
        let mut trust = CertificateParams::default();
        trust.distinguished_name = DistinguishedName::new();
        let anchor = trust.self_signed(&client).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(anchor.der().clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let cert = CertificateParams::new(vec!["different.test".into()])
            .unwrap()
            .self_signed(&endpoint)
            .unwrap();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(endpoint.serialize_der()).into(),
            )
            .unwrap();
        if h3 {
            server.alpn_protocols = vec![b"h3".to_vec()];
        }
        Self {
            server,
            pin: ring::digest::digest(&ring::digest::SHA256, cert.der())
                .as_ref()
                .to_vec(),
            client: masque::Warp {
                private_key: client.serialize_der(),
                public_key: endpoint.subject_public_key_info(),
                address: vec!["172.16.0.2/24".into(), "2001:db8::7/64".into()],
            },
            tls: tls::Config {
                next_protocol: vec![if h3 { "h3" } else { "h2" }.into()],
                server_name: "warp.test".into(),
                disable_system_root: true,
                ..Default::default()
            },
        }
    }

    pub(in crate::masque) fn dial(&self, addr: SocketAddr) -> DialContext {
        let config = masque::Config {
            warp: Some(self.client.clone()),
            ..Default::default()
        };
        let memory = MemoryStreamConfig {
            protocol_name: "masque".into(),
            transport_settings: Some(TransportSettings::Typed(TypedMessage::pack(&config))),
            security_type: SecurityType::Tls,
            security_settings: Some(TypedMessage::pack(&self.tls)),
            ..Default::default()
        };
        DialContext::new(
            addr.to_string().parse().unwrap(),
            Arc::new(memory),
            CancellationToken::new(),
        )
    }
}

#[tokio::test]
async fn classic_connect_without_alpn_requires_registered_client_and_obeys_tls_pin() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut peer = Peer::new(false);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(peer.server.clone()));
        let task = tokio::spawn(async move {
            for attempt in 0..4 {
                let (tcp, _) = listener.accept().await.unwrap();
                let result = acceptor.accept(tcp).await;
                if attempt >= 2 {
                    assert!(
                        result.is_err(),
                        "unexpected TLS success for attempt {attempt}"
                    );
                    continue;
                }
                let tls = result.unwrap();
                assert!(tls.get_ref().1.alpn_protocol().is_none());
                let chain = tls.get_ref().1.peer_certificates().unwrap();
                assert_eq!(chain.len(), 1);
                let (_, cert) = x509_parser::parse_x509_certificate(&chain[0]).unwrap();
                assert_eq!(cert.subject().iter().count(), 0);
                assert_eq!(
                    cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp(),
                    25 * 3600
                );
                let mut h2 = h2::server::handshake(tls).await.unwrap();
                let (req, mut respond) = h2.accept().await.unwrap().unwrap();
                assert_eq!(req.method(), "CONNECT");
                assert_eq!(req.uri().authority().unwrap(), "cloudflareaccess.com:443");
                assert!(req.extensions().get::<h2::ext::Protocol>().is_none());
                assert!(!req.headers().contains_key("capsule-protocol"));
                assert_eq!(req.headers()["cf-connect-proto"], "cf-connect-ip");
                assert_eq!(req.headers()["pq-enabled"], "false");
                let status = if attempt == 0 { 200 } else { 404 };
                let _stream = respond
                    .send_response(
                        http::Response::builder().status(status).body(()).unwrap(),
                        false,
                    )
                    .unwrap();
                let _ = h2.accept().await;
            }
        });
        let conn = MasqueClient::connect(&peer.dial(addr)).await.unwrap();
        assert_eq!(
            conn.local_addrs(),
            vec![
                "172.16.0.2".parse::<std::net::IpAddr>().unwrap(),
                "2001:db8::7".parse().unwrap()
            ]
        );
        conn.close().await;
        // Go useWarp retains the explicit TLS pin verifier in preference to
        // the WARP SPKI verifier; the HTTP 404 proves the handshake succeeded.
        let original = peer.client.public_key.clone();
        peer.client.public_key = KeyPair::generate().unwrap().subject_public_key_info();
        peer.tls.pinned_peer_cert_sha256 = vec![peer.pin.clone()];
        assert!(matches!(
            MasqueClient::connect(&peer.dial(addr)).await,
            Err(TransportError::HttpStatus(404))
        ));
        peer.client.public_key = original;
        peer.tls.pinned_peer_cert_sha256 = vec![vec![0; 32]];
        assert!(MasqueClient::connect(&peer.dial(addr)).await.is_err());
        peer.tls.pinned_peer_cert_sha256.clear();
        peer.client.private_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .serialize_der();
        assert!(MasqueClient::connect(&peer.dial(addr)).await.is_err());
        task.await.unwrap();
    })
    .await
    .unwrap();
}
