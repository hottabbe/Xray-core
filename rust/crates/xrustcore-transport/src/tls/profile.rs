//! Stream TLS ClientHello policy. The cache holds only this public selection
//! and the original verifier/session store, never per-dial GREASE or keys.
use rustls::{ClientConfig, client::BrowserHello};
use xrustcore_proto::xray::transport::internet::tls::Config;
use xrustcore_utls::ClientHelloSpec;

use super::preferences;
use crate::TransportError;

#[derive(Clone, Copy)]
pub(super) struct Browser {
    pub spec: ClientHelloSpec,
    pub custom_groups: bool,
    pub per_connection: bool,
    custom_ciphers: bool,
    only13: bool,
    resume: bool,
}

impl Browser {
    pub(super) fn select(tls: &Config, stream: bool) -> Result<Option<Self>, TransportError> {
        let name = tls.fingerprint.to_ascii_lowercase();
        if !stream || tls.max_version == "1.2" || matches!(name.as_str(), "unsafe" | "hellogolang")
        {
            return Ok(None);
        }
        let spec = ClientHelloSpec::from_fingerprint(&name).map_err(|err| match err {
            xrustcore_utls::Error::Config(msg) => TransportError::InvalidConfig(msg),
            _ => TransportError::InvalidConfig("unsupported TLS fingerprint"),
        })?;
        Ok(Some(Self {
            spec,
            custom_groups: preferences::has_preferences(&tls.curve_preferences),
            custom_ciphers: !tls.cipher_suites.is_empty(),
            per_connection: name.starts_with("hellorandomized"),
            only13: tls.min_version == "1.3",
            resume: tls.enable_session_resumption,
        }))
    }

    pub(super) fn apply(
        self,
        client: &mut ClientConfig,
        http11: bool,
    ) -> Result<(), TransportError> {
        let mut layout = self
            .spec
            .layout(http11)
            .map_err(|_| TransportError::InvalidConfig("cannot generate TLS browser layout"))?;
        let crypto = client.crypto_provider();
        let mut shares = self.spec.key_share_groups().to_vec();
        if self.custom_groups {
            layout.groups.retain(|g| g & 0x0f0f == 0x0a0a);
            let configured = crypto
                .kx_groups
                .iter()
                .map(|g| u16::from(g.name()))
                .collect::<Vec<_>>();
            layout.groups.extend(&configured);
            shares = preferences::initial_groups(&configured);
        }
        let tls12 = !self.only13 && crypto.cipher_suites.iter().any(|s| s.tls13().is_none());
        if !tls12 {
            layout.versions.retain(|v| *v >= 0x0304);
        }
        if !tls12 || self.custom_ciphers {
            layout.ciphers.retain(|id| {
                id & 0x0f0f == 0x0a0a
                    || matches!(*id, 0x1301..=0x1303)
                    || (tls12
                        && crypto
                            .cipher_suites
                            .iter()
                            .any(|s| u16::from(s.suite()) == *id))
            });
        }
        if layout.extensions.iter().any(|(id, _)| *id == 27) {
            client.cert_decompressors = match self.spec {
                ClientHelloSpec::Firefox148 => vec![
                    &xrustcore_tls::Zlib,
                    &xrustcore_tls::Brotli,
                    &xrustcore_tls::Zstd,
                ],
                s if s.safari() => vec![&xrustcore_tls::Zlib],
                _ => vec![&xrustcore_tls::Brotli],
            };
        }
        client.browser_hello = Some(BrowserHello {
            ciphers: layout.ciphers,
            groups: layout.groups,
            shares,
            signatures: layout.signatures,
            versions: layout.versions,
            extensions: layout.extensions,
            resume: self.resume,
        });
        Ok(())
    }
}
