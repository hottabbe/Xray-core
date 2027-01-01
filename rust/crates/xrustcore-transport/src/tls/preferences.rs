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
use xrustcore_utls::{ClientKeys, server_key_share};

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

pub(super) fn has_preferences(names: &[String]) -> bool {
    names
        .iter()
        .any(|name| REGISTRY.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)))
}

/// The inner ECH handshake and the ordinary server have different backends.
/// Give both the same explicit Go defaults when no configured name parses.
pub(super) fn resolve_ech_defaults(tls: &mut Config) {
    if !tls.ech_server_keys.is_empty() && !has_preferences(&tls.curve_preferences) {
        tls.curve_preferences
            .extend(default_registry().map(|(name, _)| name.to_owned()));
    }
}

pub(super) fn groups(
    names: &[String],
) -> Result<Option<Vec<&'static dyn SupportedKxGroup>>, TransportError> {
    // crypto/tls.Config.curvePreferences filters curvePreferenceOrder;
    // it does not use caller order, even for an explicit list.
    let mut groups = Vec::new();
    for name in names {
        if !REGISTRY.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            tracing::warn!(?name, "unsupported TLS curve");
        }
    }
    for &(name, group) in REGISTRY {
        if names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            groups.push(group);
        }
    }
    Ok((!groups.is_empty()).then_some(groups))
}

const REGISTRY: &[(&str, &dyn SupportedKxGroup)] = &[
    (
        "X25519MLKEM768",
        &Exchange(NamedGroup::X25519MLKEM768, true),
    ),
    (
        "SecP256r1MLKEM768",
        &Exchange(NamedGroup::secp256r1MLKEM768, true),
    ),
    (
        "SecP384r1MLKEM1024",
        &Exchange(NamedGroup::secp384r1MLKEM1024, true),
    ),
    ("MLKEM1024", &Exchange(NamedGroup::MLKEM1024, false)),
    ("X25519", kx_group::X25519),
    ("CurveP256", kx_group::SECP256R1),
    ("CurveP384", kx_group::SECP384R1),
    ("CurveP521", &Exchange(NamedGroup::secp521r1, false)),
];

fn default_registry() -> impl Iterator<Item = (&'static str, &'static dyn SupportedKxGroup)> {
    REGISTRY
        .iter()
        .copied()
        .filter(|(_, g)| g.name() != NamedGroup::MLKEM1024)
}

pub(super) fn defaults() -> Vec<&'static dyn SupportedKxGroup> {
    default_registry().map(|(_, g)| g).collect()
}

fn component(group: NamedGroup) -> Option<NamedGroup> {
    match group {
        NamedGroup::X25519MLKEM768 => Some(NamedGroup::X25519),
        NamedGroup::secp256r1MLKEM768 => Some(NamedGroup::secp256r1),
        NamedGroup::secp384r1MLKEM1024 => Some(NamedGroup::secp384r1),
        _ => None,
    }
}

pub(super) fn initial_groups(groups: &[u16]) -> Vec<u16> {
    let Some(&first) = groups.first() else {
        return vec![];
    };
    let mut ids = vec![first];
    if let Some(other) = component(first.into()).map(u16::from)
        && groups.contains(&other)
    {
        ids.push(other);
    }
    ids
}

/// Go only offers a fallback when the leading hybrid's own component is enabled.
#[derive(Debug)]
pub(super) struct GoShares;
impl rustls::client::KeyShareSelector for GoShares {
    fn select_key_shares(
        &self,
        _: Option<usize>,
        groups: &[&'static dyn SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        let mut shares = rustls::client::KeyShareSelection::new().with(0);
        if let Some(name) = groups.first().and_then(|g| component(g.name()))
            && let Some(index) = groups.iter().position(|g| g.name() == name)
        {
            shares.insert(index);
        }
        shares
    }
}

// Reuse the browser/ECH implementation; Chrome uses independent X25519 keys.
#[derive(Debug)]
struct Exchange(NamedGroup, bool);
pub(super) const CHROME_HYBRID: &dyn SupportedKxGroup =
    &Exchange(NamedGroup::X25519MLKEM768, false);

pub(super) fn preset_groups(
    spec: xrustcore_utls::ClientHelloSpec,
) -> Vec<&'static dyn SupportedKxGroup> {
    const KYBER: &dyn SupportedKxGroup =
        &Exchange(NamedGroup::Unknown(xrustcore_utls::X25519_KYBER), false);
    spec.groups()
        .into_iter()
        .filter_map(|id| match id {
            xrustcore_utls::X25519_MLKEM768 if !spec.firefox() => Some(CHROME_HYBRID),
            xrustcore_utls::X25519_KYBER => Some(KYBER),
            _ => REGISTRY
                .iter()
                .find_map(|&(_, g)| (u16::from(g.name()) == id).then_some(g)),
        })
        .collect()
}

pub(crate) fn chrome_quic(client: &mut rustls::ClientConfig) -> Result<(), TransportError> {
    let (anchors, grease) = xrustcore_utls::chrome_quic_extensions()
        .map_err(|_| TransportError::InvalidConfig("cannot generate QUIC ECH GREASE"))?;
    // rustls' PostQuantumAndClassical starts the first two independently,
    // retaining P-256 and P-384 for a possible HelloRetryRequest.
    client.cert_decompressors = vec![&xrustcore_tls::Brotli];
    client
        .enable_chrome_quic(
            vec![
                CHROME_HYBRID,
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
    group: NamedGroup,
    reuse: bool,
    keys: ClientKeys,
    public: Vec<u8>,
}

impl SupportedKxGroup for Exchange {
    fn name(&self) -> NamedGroup {
        self.0
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.0 == NamedGroup::secp521r1 || version == ProtocolVersion::TLSv1_3
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (keys, public) =
            ClientKeys::retry(self.0.into()).map_err(|_| Error::FailedToGetRandomBytes)?;
        Ok(Box::new(Offer {
            group: self.0,
            reuse: self.1,
            keys,
            public,
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let share = server_key_share(self.0.into(), peer)
            .map_err(|_| Error::General("invalid key exchange".into()))?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: share.data,
            secret: SharedSecret::from(share.secret.as_slice()),
        })
    }
}

impl ActiveKeyExchange for Offer {
    fn group(&self) -> NamedGroup {
        self.group
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.keys
            .complete(self.group.into(), peer)
            .map(|secret| SharedSecret::from(secret.as_slice()))
            .map_err(|_| Error::General("invalid key exchange".into()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        if !self.reuse {
            return None;
        }
        let name = component(self.group)?;
        let point = match name {
            NamedGroup::X25519 => self.public.last_chunk::<32>()?.as_slice(),
            NamedGroup::secp256r1 => self.public.get(..65)?,
            NamedGroup::secp384r1 => self.public.get(..97)?,
            _ => return None,
        };
        Some((name, point))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let name =
            component(self.group).ok_or_else(|| Error::General("missing component".into()))?;
        self.keys
            .complete_component(name.into(), peer)
            .map(|secret| SharedSecret::from(secret.as_slice()))
            .map_err(|_| Error::General("invalid hybrid component".into()))
    }
}
