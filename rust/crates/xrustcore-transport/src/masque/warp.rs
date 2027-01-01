//! Cloudflare WARP client certificate generation (Go `warp.go`).

use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::config::{WarpSettings, validate_warp_public_key};
use crate::{TransportError, tls::ClientIdentity};

#[cfg(test)]
pub(super) mod tests;

/// Build the self-signed ECDSA P-256 client certificate carrying the WARP
/// private key. Validity, serial number and empty subject follow Go's
/// `warpCertificate`.
pub(super) fn client_identity(warp: &WarpSettings) -> Result<ClientIdentity, TransportError> {
    validate_warp_public_key(&warp.public_key)?;
    let key_der = PrivatePkcs8KeyDer::from(warp.private_key.clone());
    let key_pair =
        rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key_der, &rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|_| TransportError::InvalidConfig("invalid WARP private key"))?;

    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial)
        .map_err(|_| TransportError::InvalidConfig("WARP certificate entropy unavailable"))?;
    let now = time::OffsetDateTime::now_utc();
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(serial.to_vec().into());
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::hours(24);
    params.subject_alt_names.clear();
    params.key_usages.clear();
    params.extended_key_usages.clear();
    let cert = params
        .self_signed(&key_pair)
        .map_err(|_| TransportError::InvalidConfig("failed to create WARP certificate"))?;

    Ok(ClientIdentity {
        chain: vec![CertificateDer::from(cert.der().to_vec())],
        key: PrivateKeyDer::Pkcs8(key_der),
    })
}
