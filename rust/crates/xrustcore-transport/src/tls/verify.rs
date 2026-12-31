use ring::digest::{SHA256, digest};
use rustls::{
    CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor, verify_server_name,
    },
    crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
    server::ParsedCertificate,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use subtle::ConstantTimeEq;
use x509_parser::{parse_x509_certificate, time::ASN1Time};

/// Policy for the client side of a TLS connection. None of these modes
/// disables verification of the TLS handshake signature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PeerVerification {
    /// Xray `RandCarrier`: normal PKI unless pinned. A leaf pin is sufficient;
    /// a presented CA pin replaces the roots for chain and name verification.
    #[default]
    Xray,
    /// Always verify the chain and name with the configured roots, in addition
    /// to any pin requirement.
    Strict,
    /// Rust API only: accept an untrusted peer when no pins or explicit
    /// verification names are configured. This does not authenticate its identity.
    AllowInsecure,
}

#[derive(Debug)]
pub(super) struct PeerVerifier {
    pub policy: PeerVerification,
    pub roots: RootCertStore,
    pub pins: Vec<Vec<u8>>,
    pub names: Option<Vec<ServerName<'static>>>,
    pub algorithms: WebPkiSupportedAlgorithms,
}

impl PeerVerifier {
    fn pinned(&self, cert: &CertificateDer<'_>) -> bool {
        let hash = digest(&SHA256, cert);
        self.pins
            .iter()
            .any(|pin| bool::from(pin.ct_eq(hash.as_ref())))
    }

    fn pinned_ca(
        &self,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<RootCertStore, Error> {
        for der in intermediates {
            if !self.pinned(der) {
                continue;
            }
            // webpki treats a trust anchor as trusted input. Check CA
            // constraints before promoting a certificate from the wire.
            let Ok(([], cert)) = parse_x509_certificate(der) else {
                continue;
            };
            if !cert.is_ca()
                || !cert
                    .key_usage()
                    .is_ok_and(|usage| usage.is_none_or(|u| u.value.key_cert_sign()))
            {
                continue;
            }
            let now = ASN1Time::from_timestamp(now.as_secs() as i64)
                .map_err(|_| Error::FailedToGetCurrentTime)?;
            if !cert.validity().is_valid_at(now) {
                return Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
            let mut roots = RootCertStore::empty();
            roots.add(der.clone())?;
            return Ok(roots);
        }
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let leaf = ParsedCertificate::try_from(end_entity)?;
        let verify_chain = |roots: &RootCertStore| {
            verify_server_cert_signed_by_trust_anchor(
                &leaf,
                roots,
                intermediates,
                now,
                self.algorithms.all,
            )
        };
        if self.pins.is_empty() {
            if self.policy == PeerVerification::AllowInsecure && self.names.is_none() {
                return Ok(ServerCertVerified::assertion());
            }
            verify_chain(&self.roots)?;
        } else {
            if self.pinned(end_entity) {
                if self.policy != PeerVerification::Strict {
                    return Ok(ServerCertVerified::assertion());
                }
            } else {
                // A matching hash somewhere in an unrelated chain isn't enough.
                verify_chain(&self.pinned_ca(intermediates, now)?)?;
            }
            if self.policy == PeerVerification::Strict {
                verify_chain(&self.roots)?;
            }
        }

        if let Some(names) = &self.names {
            if !names
                .iter()
                .any(|name| verify_server_name(&leaf, name).is_ok())
            {
                return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
            }
        } else {
            verify_server_name(&leaf, server_name)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// WARP endpoint verification: ignore chain/name and require the leaf
/// certificate's SubjectPublicKeyInfo to equal the configured Cloudflare key.
#[derive(Debug)]
pub(super) struct WarpSpkiVerifier {
    pub spki: Vec<u8>,
    pub algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for WarpSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let Ok((_, cert)) = parse_x509_certificate(end_entity.as_ref()) else {
            return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
        };
        let leaf_spki = cert.public_key().raw;
        if leaf_spki.len() != self.spki.len() || !bool::from(leaf_spki.ct_eq(self.spki.as_slice()))
        {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
