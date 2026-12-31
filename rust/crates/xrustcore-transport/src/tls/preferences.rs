//! Per-profile TLS allowlists. Go leaves the list nil when no names parse,
//! but a recognized, unavailable algorithm must not enable other algorithms.

use rustls::{
    Error, NamedGroup, ProtocolVersion,
    crypto::{
        ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
        ring::{cipher_suite::*, kx_group},
    },
};
use xrustcore_proto::xray::transport::internet::tls::Config;
use xrustcore_utls::{ClientKeys, X25519_MLKEM768, server_key_share};

use crate::TransportError;

pub(super) fn apply(crypto: &mut CryptoProvider, config: &Config) -> Result<(), TransportError> {
    let mut suites = Vec::new();
    let mut recognized = false;
    for name in config.cipher_suites.split(':').map(str::trim) {
        let suite = match name {
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
                TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            }
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
                TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            }
            // Go recognizes these names but they cannot enable any ring TLS 1.2 suite.
            "TLS_AES_128_GCM_SHA256"
            | "TLS_AES_256_GCM_SHA384"
            | "TLS_CHACHA20_POLY1305_SHA256"
            | "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"
            | "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"
            | "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
            | "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
            | "TLS_RSA_WITH_RC4_128_SHA"
            | "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
            | "TLS_RSA_WITH_AES_128_CBC_SHA"
            | "TLS_RSA_WITH_AES_256_CBC_SHA"
            | "TLS_RSA_WITH_AES_128_CBC_SHA256"
            | "TLS_RSA_WITH_AES_128_GCM_SHA256"
            | "TLS_RSA_WITH_AES_256_GCM_SHA384"
            | "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"
            | "TLS_ECDHE_RSA_WITH_RC4_128_SHA"
            | "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
            | "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"
            | "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256" => {
                recognized = true;
                continue;
            }
            _ => continue,
        };
        recognized = true;
        if !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    if recognized {
        // crypto/tls applies CipherSuites only to versions before TLS 1.3.
        crypto.cipher_suites.retain(|suite| suite.tls13().is_some());
        crypto.cipher_suites.extend(suites);
    }
    if let Some(groups) = groups(&config.curve_preferences)? {
        if !groups
            .iter()
            .any(|g| g.usable_for_version(ProtocolVersion::TLSv1_2))
        {
            crypto.cipher_suites.retain(|suite| suite.tls13().is_some());
        }
        crypto.kx_groups = groups;
    }
    if config.max_version == "1.2" && crypto.cipher_suites.iter().all(|s| s.tls13().is_some()) {
        return Err(TransportError::InvalidConfig(
            "no supported TLS 1.2 suites or groups",
        ));
    }
    Ok(())
}

pub(super) fn groups(
    names: &[String],
) -> Result<Option<Vec<&'static dyn SupportedKxGroup>>, TransportError> {
    let mut groups: Vec<&dyn SupportedKxGroup> = Vec::new();
    let mut unsupported = false;
    for name in names {
        let group: &dyn SupportedKxGroup = match name.to_ascii_lowercase().as_str() {
            "x25519" => kx_group::X25519,
            "curvep256" => kx_group::SECP256R1,
            "curvep384" => kx_group::SECP384R1,
            "x25519mlkem768" => &Hybrid,
            other => {
                unsupported |= matches!(
                    other,
                    "curvep521" | "secp256r1mlkem768" | "secp384r1mlkem1024" | "mlkem1024"
                );
                tracing::warn!(?name, "unsupported TLS curve");
                continue;
            }
        };
        if !groups.iter().any(|g| g.name() == group.name()) {
            groups.push(group);
        }
    }
    if groups.is_empty() && unsupported {
        return Err(TransportError::InvalidConfig(
            "no supported TLS curvePreferences",
        ));
    }
    Ok((!groups.is_empty()).then_some(groups))
}

// Reuse the browser/ECH implementation for the opt-in TLS 1.3 hybrid group.
#[derive(Debug)]
struct Hybrid;

pub(crate) fn chrome_quic(client: &mut rustls::ClientConfig) -> Result<(), TransportError> {
    let (anchors, grease) = xrustcore_utls::chrome_quic_extensions()
        .map_err(|_| TransportError::InvalidConfig("cannot generate QUIC ECH GREASE"))?;
    // rustls' PostQuantumAndClassical starts the first two independently,
    // retaining P-256 and P-384 for a possible HelloRetryRequest.
    client.cert_decompressors = vec![&xrustcore_tls::Brotli];
    client
        .enable_chrome_quic(
            vec![
                &Hybrid,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ],
            anchors,
            &grease,
        )
        .map_err(|_| TransportError::InvalidConfig("invalid Chrome QUIC offer"))
}

struct Offer {
    keys: ClientKeys,
    public: Vec<u8>,
}

impl SupportedKxGroup for Hybrid {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (keys, public) =
            ClientKeys::x25519_mlkem768().map_err(|_| Error::FailedToGetRandomBytes)?;
        Ok(Box::new(Offer { keys, public }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let share = server_key_share(X25519_MLKEM768, peer)
            .map_err(|_| Error::General("invalid hybrid key exchange".into()))?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: share.data,
            secret: SharedSecret::from(share.secret.as_slice()),
        })
    }
}

impl ActiveKeyExchange for Offer {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.keys
            .complete(X25519_MLKEM768, peer)
            .map(|secret| SharedSecret::from(secret.as_slice()))
            .map_err(|_| Error::General("invalid hybrid key exchange".into()))
    }
}
