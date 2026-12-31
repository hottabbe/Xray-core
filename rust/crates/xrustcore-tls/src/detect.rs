//! REALITY Target detection. Observe only a dedicated PKIX connection:
//! neither relay bytes nor inner application TLS participate in detection.

use std::{collections::HashMap, sync::Arc, time::Duration};

use rustls::{client::WebPkiServerVerifier, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::OnceCell,
    time::timeout,
};
use xrustcore_utls::{ClientHello, ClientHelloSpec, build_client_hello};

use crate::{
    ClientHelloParams, Error, RealityServer, Result, browser, fallback, messages,
    record::{APP, MAX_PLAIN, MIN_WIRE},
};

const MAX_RECORDS: usize = 32;
const MAX_BYTES: usize = 128 * 1024;
const OFFERS: [&[&str]; 3] = [&[], &["http/1.1"], &["h2", "http/1.1"]];

// Dest is immutable within a listener. Cache successes and failures once
// per (server_name, first ALPN); a reload drops the entire table.
pub(crate) type Profiles = HashMap<String, [OnceCell<Vec<usize>>; 3]>;

pub(crate) fn profiles(names: &[String]) -> Profiles {
    names
        .iter()
        .filter(|name| !name.is_empty() && name.len() <= 254)
        .take(128)
        .map(|name| (name.clone(), Default::default()))
        .collect()
}

impl RealityServer {
    /// Run once in the listener's cancellation scope. At most three active
    /// sockets, regardless of the number of names. The per-connection
    /// handshake mirror does not wait for these independent probes.
    pub async fn detect_post_handshake_records(&self, verifier: Arc<WebPkiServerVerifier>) {
        for (name, profiles) in &self.profiles {
            let detect = |i: usize| {
                let verifier = verifier.clone();
                profiles[i].get_or_init(move || async move {
                    let probe = self.probe(name, OFFERS[i], verifier);
                    match timeout(Duration::from_secs(10), probe).await {
                        Ok(Ok(lengths)) => {
                            tracing::debug!(
                                alpn_class = i,
                                ?lengths,
                                "REALITY Target record lengths"
                            );
                            lengths
                        }
                        _ => {
                            tracing::debug!(alpn_class = i, "REALITY Target detection unavailable");
                            Vec::new()
                        }
                    }
                })
            };
            tokio::join!(detect(0), detect(1), detect(2));
        }
    }

    async fn probe(
        &self,
        name: &str,
        offer: &[&str],
        verifier: Arc<WebPkiServerVerifier>,
    ) -> Result<Vec<usize>> {
        let sni = ServerName::try_from(name.to_owned())
            .map_err(|_| Error::Protocol("invalid Target SNI"))?;
        let mut io = TcpStream::connect(&self.config.dest).await?;
        if self.config.xver != 0 {
            let header =
                fallback::proxy_header(self.config.xver, io.local_addr()?, io.peer_addr()?)?;
            io.write_all(&header).await?;
        }
        let spec = ClientHelloSpec::Chrome155;
        let mut params = ClientHelloParams::new(spec, name)?;
        params.alpn = Some(offer);
        let raw = build_client_hello(spec, &params)?;
        let (site, _) = browser::Client::new(sni, verifier)
            .connect(io, &raw, Some(params.keys), None)
            .await?;
        if !site.negotiated().is_tls13() {
            return Ok(vec![]);
        }
        // The TLS reader never reads ahead past Finished. Capture complete
        // ciphertext lengths (including tickets), not decrypted payloads.
        Ok(measure(site.into_inner()).await)
    }

    pub(crate) fn record_lengths(&self, hello: &ClientHello<'_>) -> Result<&[usize]> {
        let index = match hello.extension(16) {
            None => 0,
            Some(data) if messages::protocols(data)?.first() == Some(&b"h2".as_slice()) => 2,
            Some(_) => 1,
        };
        Ok(self
            .profiles
            .get(hello.server_name.unwrap_or_default())
            .and_then(|profiles| profiles[index].get())
            .map_or(&[], Vec::as_slice))
    }
}

async fn measure(mut io: impl AsyncRead + Unpin) -> Vec<usize> {
    let mut lengths = Vec::new();
    let mut remaining = MAX_BYTES;
    let mut body = Vec::new();
    let _ = timeout(Duration::from_secs(5), async {
        while lengths.len() < MAX_RECORDS {
            let mut header = [0; 5];
            if io.read_exact(&mut header).await.is_err() {
                break;
            }
            let [APP, 3, 3, hi, lo] = header else { break };
            let length = usize::from(u16::from_be_bytes([hi, lo])) + header.len();
            if !(MIN_WIRE..=MIN_WIRE + MAX_PLAIN).contains(&length) || length > remaining {
                break;
            }
            body.resize(length - header.len(), 0);
            if io.read_exact(&mut body).await.is_err() {
                break;
            }
            lengths.push(length);
            remaining -= length;
        }
    })
    .await;
    lengths
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RealityClientConfig, RealityServerConfig};
    use tokio::io::duplex;

    fn wire(n: usize) -> Vec<u8> {
        let mut record = vec![APP, 3, 3];
        record.extend(((n - 5) as u16).to_be_bytes());
        record.resize(n, 1);
        record
    }

    #[tokio::test(start_paused = true)]
    async fn only_complete_consecutive_target_records_before_deadline() {
        for end in [
            vec![21, 3, 3, 0, 2, 1, 0],
            wire(21),
            wire(16407),
            vec![23, 3, 3, 0, 33],
        ] {
            let bytes = [wire(22), wire(1234), end, wire(22)].concat();
            assert_eq!(measure(bytes.as_slice()).await, [22, 1234]);
        }
        assert_eq!(
            measure(wire(22).repeat(100).as_slice()).await.len(),
            MAX_RECORDS
        );
        let (mut io, target) = duplex(1024);
        io.write_all(&wire(51)).await.unwrap();
        io.write_all(&wire(97)[..16]).await.unwrap();
        let now = tokio::time::Instant::now();
        assert_eq!(measure(target).await, [51]);
        assert_eq!(now.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test]
    async fn verified_target_profiles_are_cached_and_replayed_before_inner_tls() {
        let name = "target.test";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Keep the combined rustls flight above the 512-byte cutoff even
        // when there is no ALPN response.
        let pair = rcgen::generate_simple_self_signed(vec![
            name.into(),
            format!("{}.test", "a".repeat(60)),
        ])
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pair.cert.der().clone()).unwrap();
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        let provider = Arc::new(provider);
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pair.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls.send_tls13_tickets = 0;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let config = RealityServerConfig::new(
            listener.local_addr().unwrap().to_string(),
            vec![name.into()],
            [4; 32],
            vec![[2; 8]],
        );
        let client = RealityClientConfig::new(name.into(), config.public_key(), [2; 8]);
        let server = RealityServer::new(config).unwrap();
        let target = async {
            for _ in 0..3 {
                let mut tls = acceptor
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                let n = match tls.get_ref().1.alpn_protocol() {
                    None => 1,
                    Some(b"http/1.1") => 2,
                    Some(b"h2") => 3,
                    _ => unreachable!(),
                };
                tls.write_all(&vec![1; n]).await.unwrap();
                tls.flush().await.unwrap();
            }
        };
        tokio::join!(
            server.detect_post_handshake_records(verifier.clone()),
            target
        );
        server.detect_post_handshake_records(verifier).await;
        for (i, offer) in OFFERS.iter().enumerate() {
            let mut params = ClientHelloParams::new(client.spec().unwrap(), name).unwrap();
            params.alpn = Some(offer);
            assert_eq!(server.profiles[name][i].get().unwrap(), &[23 + i]);
            let a = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (b, _) = listener.accept().await.unwrap();
            let (dial, accept, target) = tokio::join!(
                crate::client_with_params(a, &client, params),
                server.accept_tcp(b),
                async { acceptor.accept(listener.accept().await.unwrap().0).await },
            );
            assert!(target.is_err()); // Mirror never sends client Finished.
            let (mut client, mut server) = (dial.unwrap(), accept.unwrap());
            let mut header = [0; 5];
            assert_eq!(
                client.get_ref().peek(&mut header).await.unwrap(),
                header.len()
            );
            assert_eq!(header, [23, 3, 3, 0, (18 + i) as u8]);
            let inner = wire(101);
            server.write_all(&inner).await.unwrap();
            server.shutdown().await.unwrap();
            let mut data = vec![];
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, inner);
        }
    }
}
