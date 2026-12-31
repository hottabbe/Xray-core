use std::{net::Ipv6Addr, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion,
    client::Resumption,
    crypto::{CryptoProvider, ring},
    server::{NoServerSessionStorage, WebPkiClientVerifier, danger::ClientCertVerifier},
    version::{TLS12, TLS13},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use xrustcore_proto::xray::transport::internet::tls::Config;
use xrustcore_session::{CancellationToken, Mitm};

use super::{
    PeerVerification,
    certificates::{self, ServerKeys, invalid},
    keylog, preferences,
    verify::{PeerVerifier, WarpSpkiVerifier},
};
use crate::{SecurityType, TransportError};

pub(super) fn provider() -> Arc<CryptoProvider> {
    // Explicit provider: no process-global defaults or provider ambiguity.
    #[allow(
        deprecated,
        reason = "classic ring defaults; preferences adds the opt-in hybrid group"
    )]
    Arc::new(ring::default_provider())
}

fn is_from_mitm(name: &str) -> bool {
    name.eq_ignore_ascii_case("fromMitm")
}

pub(super) fn validate(
    config: &Config,
) -> Result<&'static [&'static SupportedProtocolVersion], TransportError> {
    const BOTH: &[&SupportedProtocolVersion] = &[&TLS13, &TLS12];
    const ONLY_12: &[&SupportedProtocolVersion] = &[&TLS12];
    const ONLY_13: &[&SupportedProtocolVersion] = &[&TLS13];
    if !config.ech_config_list.is_empty()
        || !config.ech_server_keys.is_empty()
        || config.ech_socket_settings.is_some()
    {
        return Err(TransportError::UnsupportedSecurity(SecurityType::Ech));
    }
    match (config.min_version.as_str(), config.max_version.as_str()) {
        ("" | "1.2", "" | "1.3") => Ok(BOTH),
        ("" | "1.2", "1.2") => Ok(ONLY_12),
        ("1.3", "" | "1.3") => Ok(ONLY_13),
        _ => Err(TransportError::InvalidConfig(
            "expected a TLS version range within 1.2..=1.3",
        )),
    }
}

pub(super) fn alpn(config: &Config) -> Result<Vec<Vec<u8>>, TransportError> {
    if config.next_protocol.is_empty() {
        return Ok(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }
    if config.next_protocol.len() > 1 && config.next_protocol.iter().any(|name| is_from_mitm(name))
    {
        return Err(TransportError::InvalidConfig(
            "only one element is allowed in \"alpn\" when using \"fromMitm\" in it",
        ));
    }
    let mut total = 0;
    let mut protocols = Vec::new();
    for name in &config.next_protocol {
        if name == "h3" && config.max_version == "1.2" {
            return Err(TransportError::InvalidConfig("h3 requires TLS 1.3"));
        }
        total += 1 + name.len();
        if name.is_empty() || name.len() > u8::MAX as usize || total > 16384 {
            return Err(TransportError::InvalidConfig(
                "invalid TLS ALPN list length",
            ));
        }
        protocols.push(name.as_bytes().to_vec());
    }
    Ok(protocols)
}

pub(super) struct Forwarded {
    pub session: Mitm,
    pub verify: bool,
    no_sni: bool,
    forward_alpn: bool,
    pub browser: Option<Browser>,
}

pub(super) struct Browser {
    pub spec: xrustcore_utls::ClientHelloSpec,
    pub client: xrustcore_tls::browser::Client,
}

/// Resolve before ECH discovery, which may use the effective server name.
pub(super) fn forward_mitm(config: &mut Config, mitm: &Mitm) -> Result<Forwarded, TransportError> {
    let override_name = is_from_mitm(&config.server_name);
    if override_name {
        config.server_name.clone_from(&mitm.server_name);
    }
    let no_sni = override_name && config.server_name.is_empty();
    if no_sni && !config.ech_config_list.is_empty() {
        return Err(TransportError::InvalidConfig(
            "ECH requires a DNS serverName",
        ));
    }
    let forward_alpn = matches!(&config.next_protocol[..], [name] if is_from_mitm(name));
    if mitm.http11 && forward_alpn {
        config.next_protocol[0] = "http/1.1".into();
    }
    Ok(Forwarded {
        session: mitm.clone(),
        verify: config
            .verify_peer_cert_by_name
            .iter()
            .any(|name| is_from_mitm(name)),
        no_sni,
        forward_alpn,
        browser: None,
    })
}

/// Any remaining `fromMitm` ALPN requires negotiated h2.
fn client_alpn(config: &Config, raw: bool) -> Result<(Vec<Vec<u8>>, bool), TransportError> {
    let from_mitm = raw
        && config.next_protocol.len() == 1
        && config
            .next_protocol
            .first()
            .is_some_and(|name| is_from_mitm(name));
    let protocols = if from_mitm {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        alpn(config)?
    };
    Ok((protocols, from_mitm))
}

pub(super) fn server_name(name: &str) -> Result<ServerName<'static>, TransportError> {
    if let Some(ip) = name
        .strip_prefix('[')
        .and_then(|n| n.strip_suffix(']'))
        .and_then(|n| n.parse::<Ipv6Addr>().ok())
    {
        return Ok(ip.into());
    }
    ServerName::try_from(name.to_owned())
        .map_err(|_| TransportError::InvalidConfig("invalid TLS peer name"))
}

fn add_default_roots(roots: &mut RootCertStore, use_system: bool) -> Result<(), TransportError> {
    if use_system {
        let native = rustls_native_certs::load_native_certs();
        let (added, _) = roots.add_parsable_certificates(native.certs);
        if added == 0 {
            return Err(invalid("no usable native CA certificates"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(())
}

/// REALITY's public-site verification uses the host trust store. Keep file
/// system access off the executor and share the parsed roots between dials.
pub(super) async fn site_verifier()
-> Result<Arc<rustls::client::WebPkiServerVerifier>, TransportError> {
    static VERIFIER: tokio::sync::OnceCell<Arc<rustls::client::WebPkiServerVerifier>> =
        tokio::sync::OnceCell::const_new();
    VERIFIER
        .get_or_try_init(|| async {
            tokio::task::spawn_blocking(|| {
                let mut roots = RootCertStore::empty();
                if add_default_roots(&mut roots, true).is_err() {
                    add_default_roots(&mut roots, false)?;
                }
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider(),
                )
                .build()
                .map_err(invalid)
            })
            .await?
        })
        .await
        .cloned()
}

pub(crate) struct ClientIdentity {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
}

/// Same trust sources and name parser as the standard TLS client. A
/// Route12 pin is an additional check; it never replaces the trust store.
pub(crate) fn browser_client(
    config: Config,
    name: &str,
) -> Result<xrustcore_tls::browser::Client, TransportError> {
    validate(&config)?;
    // Like Go's newRoute12UClient, keep the preset ClientHello and reject
    // client identities: the browser handshake has no client auth callback.
    let mut certs = certificates::load(config.certificate, false)?;
    if !certs.identities.is_empty() {
        return Err(TransportError::UnsupportedSetting(
            "Chimera client certificates",
        ));
    }
    if !config.disable_system_root {
        add_default_roots(&mut certs.roots, config.use_system_ca)?;
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(certs.roots),
        provider(),
    )
    .build()
    .map_err(invalid)?;
    Ok(xrustcore_tls::browser::Client::new(
        server_name(name)?,
        verifier,
    ))
}

pub(super) fn client(
    config: Config,
    policy: PeerVerification,
    ech: Option<rustls::client::EchConfig>,
    mitm: Option<&mut Forwarded>,
) -> Result<(ClientConfig, Option<ServerName<'static>>, bool), TransportError> {
    build_client(config, policy, None, None, ech, mitm)
}

pub(super) fn client_with(
    config: Config,
    policy: PeerVerification,
    override_identity: Option<ClientIdentity>,
    warp_spki: Option<Vec<u8>>,
) -> Result<(ClientConfig, Option<ServerName<'static>>, bool), TransportError> {
    build_client(config, policy, override_identity, warp_spki, None, None)
}

fn verification_names(
    names: &[String],
    mitm: Option<&Mitm>,
) -> Result<Option<Vec<ServerName<'static>>>, TransportError> {
    if names.is_empty() {
        return Ok(None);
    }
    let mut names: Vec<_> = names.iter().map(String::as_str).collect();
    if let Some(mitm) = mitm
        && let Some(index) = names.iter().position(|name| is_from_mitm(name))
    {
        // Go RAW swaps the marker to the front, removes it, appends the
        // inbound name and suffixes down to two labels, then reverses.
        names.swap(0, index);
        names.remove(0);
        let mut suffix = mitm.server_name.as_str();
        while !suffix.is_empty() {
            names.push(suffix);
            match suffix.split_once('.') {
                Some((_, rest)) if rest.contains('.') => suffix = rest,
                _ => break,
            }
        }
        names.reverse();
    }
    // Some(empty) means an explicit check with no possible matching names.
    names
        .into_iter()
        .map(server_name)
        .collect::<Result<_, _>>()
        .map(Some)
}

fn build_client(
    config: Config,
    policy: PeerVerification,
    override_identity: Option<ClientIdentity>,
    warp_spki: Option<Vec<u8>>,
    ech: Option<rustls::client::EchConfig>,
    mitm: Option<&mut Forwarded>,
) -> Result<(ClientConfig, Option<ServerName<'static>>, bool), TransportError> {
    let versions = validate(&config)?;
    let mut provider = provider();
    preferences::apply(Arc::make_mut(&mut provider), &config)?;
    let (protocols, require_h2) = client_alpn(&config, mitm.is_some())?;
    let name = (!config.server_name.is_empty()
        && (mitm.is_some() || !is_from_mitm(&config.server_name)))
    .then(|| server_name(&config.server_name))
    .transpose()?;
    let no_sni = mitm.as_ref().is_some_and(|forwarded| forwarded.no_sni);
    let mut names = verification_names(
        &config.verify_peer_cert_by_name,
        mitm.as_ref().map(|m| &m.session),
    )?;
    if no_sni && names.is_none() {
        // RAW WithOverrideName("") is distinct from WithDestination.
        // A leaf pin is sufficient, but a pinned CA still needs a name.
        if !config.pinned_peer_cert_sha256.is_empty() {
            names = Some(Vec::new());
        } else if policy != PeerVerification::AllowInsecure {
            return Err(TransportError::TlsHandshake(std::io::Error::other(
                "tls: either ServerName or InsecureSkipVerify must be specified in the tls.Config",
            )));
        }
    }
    if config
        .pinned_peer_cert_sha256
        .iter()
        .any(|pin| pin.len() != 32)
    {
        return Err(TransportError::InvalidConfig(
            "pinnedPeerCertSha256 requires 32-byte hashes",
        ));
    }
    let key_log = keylog::open(&config.master_key_log);
    let mut certs = certificates::load(config.certificate, false)?;
    if !config.disable_system_root {
        add_default_roots(&mut certs.roots, config.use_system_ca)?;
    }
    // RAW UClient uses the browser offer and WebsocketHandshakeContext for
    // HTTP/1.1. Only use that path when it can enforce the entire profile.
    // Pins, mTLS, explicit crypto constraints, ECH and tickets stay on rustls.
    if let Some(forwarded) = mitm
        && forwarded.forward_alpn
        && !no_sni
        && !forwarded.session.server_name.is_empty()
        && let Some(sni) = &name
        && ech.is_none()
        && policy != PeerVerification::AllowInsecure
        && !config.enable_session_resumption
        && config.pinned_peer_cert_sha256.is_empty()
        && certs.identities.is_empty()
        && !certs.roots.is_empty()
        && key_log.is_none()
        && versions.len() == 2
        && config.curve_preferences.is_empty()
        && config.cipher_suites.is_empty()
        && let Ok(spec) = xrustcore_utls::ClientHelloSpec::from_fingerprint(&config.fingerprint)
        && let Some((primary, alternatives)) = names
            .as_deref()
            .unwrap_or(std::slice::from_ref(sni))
            .split_first()
    {
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(certs.roots.clone()),
            provider.clone(),
        )
        .build()
        .map_err(invalid)?;
        let client = xrustcore_tls::browser::Client::new(primary.clone(), verifier)
            .with_alternative_names(alternatives.to_vec());
        forwarded.browser = Some(Browser { spec, client });
    }
    let builder = ClientConfig::builder_with_provider(provider.clone());
    let builder = match ech {
        Some(config) => builder.with_ech(config.into()),
        None => builder.with_protocol_versions(versions),
    }
    .map_err(|_| TransportError::InvalidConfig("invalid TLS client versions"))?;
    let warp_spki = warp_spki.filter(|_| {
        policy != PeerVerification::AllowInsecure
            && config.pinned_peer_cert_sha256.is_empty()
            && names.is_none()
    });
    let builder = if let Some(spki) = warp_spki {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(WarpSpkiVerifier {
                spki,
                algorithms: provider.signature_verification_algorithms,
            }))
    } else if policy != PeerVerification::AllowInsecure
        && config.pinned_peer_cert_sha256.is_empty()
        && names.is_none()
    {
        builder.with_root_certificates(certs.roots)
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PeerVerifier {
                policy,
                roots: certs.roots,
                pins: config.pinned_peer_cert_sha256,
                names,
                algorithms: provider.signature_verification_algorithms,
            }))
    };
    if override_identity.is_none() && certs.identities.len() > 1 {
        return Err(TransportError::UnsupportedSetting(
            "multiple TLS client identities",
        ));
    }
    let identity = override_identity.or_else(|| {
        certs.identities.pop().map(|identity| ClientIdentity {
            chain: identity.chain,
            key: identity.key,
        })
    });
    let mut client = match identity {
        Some(identity) => builder
            .with_client_auth_cert(identity.chain, identity.key)
            .map_err(invalid)?,
        None => builder.with_no_client_auth(),
    };
    client.alpn_protocols = protocols;
    client.enable_sni = !no_sni;
    if let Some(log) = key_log {
        client.key_log = log;
    }
    client.resumption = if config.enable_session_resumption {
        Resumption::in_memory_sessions(128)
    } else {
        Resumption::disabled()
    };
    Ok((client, name, require_h2))
}

type ServerParts = (
    ServerConfig,
    Arc<ServerKeys>,
    Option<Arc<dyn ClientCertVerifier>>,
);

pub(super) fn server(
    config: Config,
    require_client_certificate: bool,
    cancel: &CancellationToken,
) -> Result<ServerParts, TransportError> {
    server_with_provider(config, require_client_certificate, provider(), cancel)
}

pub(crate) fn chimera_server(
    config: Config,
    require_client_certificate: bool,
) -> Result<ServerConfig, TransportError> {
    let mut server = x25519_server(config, require_client_certificate)?;
    server.cert_compressors = vec![&xrustcore_tls::Brotli];
    Ok(server)
}

pub(crate) fn x25519_server(
    config: Config,
    require_client_certificate: bool,
) -> Result<ServerConfig, TransportError> {
    // Prefer a first-flight share for quic-go and Go's custom tls13-full.
    let mut crypto = provider();
    Arc::make_mut(&mut crypto).kx_groups = vec![ring::kx_group::X25519, ring::kx_group::SECP256R1];
    server_with_provider(
        config,
        require_client_certificate,
        crypto,
        &CancellationToken::new(),
    )
    .map(|(server, _, _)| server)
}

fn server_with_provider(
    config: Config,
    require_client_certificate: bool,
    mut provider: Arc<CryptoProvider>,
    cancel: &CancellationToken,
) -> Result<ServerParts, TransportError> {
    let versions = validate(&config)?;
    let protocols = alpn(&config)?;
    preferences::apply(Arc::make_mut(&mut provider), &config)?;
    // Go's GetTLSConfig leaves ClientAuth at NoClientCert; peer pins and
    // names are outbound checks. Explicit Rust mTLS still uses its own roots.
    let key_log = keylog::open(&config.master_key_log);
    let certs = certificates::load(config.certificate, true)?;
    let keys = ServerKeys::new(
        certs.identities,
        certs.authorities,
        config.reject_unknown_sni,
        provider.clone(),
        cancel,
    )?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .map_err(|_| TransportError::InvalidConfig("invalid TLS server versions"))?;
    let mut client_verifier: Option<Arc<dyn ClientCertVerifier>> = None;
    let builder = if require_client_certificate {
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(certs.roots), provider.clone())
                .build()
                .map_err(invalid)?;
        client_verifier = Some(verifier.clone());
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let keys = Arc::new(keys);
    let mut server = builder.with_cert_resolver(keys.clone());
    server.alpn_protocols = protocols;
    if let Some(log) = key_log {
        server.key_log = log;
    }
    if config.enable_session_resumption {
        server.ticketer = ring::Ticketer::new()
            .map_err(|_| TransportError::InvalidConfig("cannot initialize TLS ticket keys"))?;
    } else {
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
    }
    Ok((server, keys, client_verifier))
}
