//! XRustCore stream-TLS offer. Apply before ECH sealing, binder generation
//! and transcript hashing. Never replace keys, verification or the handshake.
use crate::msgs::base::{Payload, PayloadU8};
use crate::msgs::codec::Codec;
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ClientHelloPayload, ClientSessionTicket, HelloRetryRequest, KeyShareEntry,
};
use crate::{CipherSuite, Error, NamedGroup, SignatureScheme};
use alloc::{vec, vec::Vec};

/// Fresh public browser layout for one connection, including any HRR.
#[derive(Clone, Debug)]
pub struct BrowserHello {
    /// Advertised cipher IDs. Selection still requires a provider implementation.
    pub ciphers: Vec<u16>,
    /// Advertised supported groups.
    pub groups: Vec<u16>,
    /// First-flight shares to start, excluding GREASE.
    pub shares: Vec<u16>,
    /// Advertised signature schemes.
    pub signatures: Vec<u16>,
    /// Advertised versions, including any GREASE.
    pub versions: Vec<u16>,
    /// Extension order and supplemental public data, never keys or identities.
    pub extensions: Vec<(u16, Vec<u8>)>,
    /// Request tickets even on browsers without a PSK modes slot.
    pub resume: bool,
}

impl BrowserHello {
    pub(super) fn apply(
        &self,
        hello: &mut ClientHelloPayload,
        retry: Option<&HelloRetryRequest>,
        ech: bool,
    ) -> Result<(), Error> {
        let has = |code| {
            self.extensions
                .iter()
                .any(|(id, _)| *id == code)
        };
        hello.cipher_suites = self
            .ciphers
            .iter()
            .copied()
            .map(CipherSuite::from)
            .collect();
        hello.signature_schemes = Some(
            self.signatures
                .iter()
                .copied()
                .map(SignatureScheme::from)
                .collect(),
        );
        hello.named_groups = Some(
            self.groups
                .iter()
                .copied()
                .map(NamedGroup::from)
                .collect(),
        );
        if retry
            .and_then(|r| r.key_share)
            .is_none()
        {
            if let (Some(shares), Some(g)) = (
                &mut hello.key_shares,
                self.groups
                    .first()
                    .filter(|g| **g & 0x0f0f == 0x0a0a),
            ) {
                shares.insert(0, KeyShareEntry::new(NamedGroup::from(*g), vec![0]));
            }
        }
        if !has(5) {
            hello.certificate_status_request = None;
        }
        if !has(23) {
            hello.extended_master_secret_request = None;
        }
        if !has(43) {
            hello.supported_versions = None;
        }
        if !has(45) && !self.resume {
            hello.preshared_key_modes = None;
        }
        if has(35) && hello.session_ticket.is_none() {
            hello.session_ticket = Some(ClientSessionTicket::Request);
        }
        if has(0xff01) {
            hello.renegotiation_info = Some(PayloadU8::new(Vec::new()));
        }

        for (code, data) in &self.extensions {
            let extra = match *code {
                // Real ECH and compressed inner extensions must keep their
                // typed encoding; GREASE is only for a cleartext handshake.
                0xfe0d if ech => continue,
                0xfe0d => None,
                17513 => {
                    hello.application_settings_old = Some(Payload::Owned(data.clone()));
                    None
                }
                17613 => {
                    hello.application_settings = Some(Payload::Owned(data.clone()));
                    None
                }
                43 if !ech => {
                    let mut bytes = vec![(self.versions.len() * 2) as u8];
                    for v in &self.versions {
                        v.encode(&mut bytes);
                    }
                    Some(bytes)
                }
                0 | 5 | 10 | 11 | 13 | 16 | 23 | 35 | 43 | 45 | 51 | 0xff01 => None,
                21 => None,
                18 | 27 | 28 | 34 | 13172 | 30031 | 30032 | 0xca34 => Some(data.clone()),
                id if id & 0x0f0f == 0x0a0a => Some(data.clone()),
                _ => return Err(Error::General("unknown browser extension".into())),
            };
            hello
                .browser_order
                .push((ExtensionType::from(*code), extra));
        }
        if has(21) {
            // GREASE ECH is inserted by hs.rs after applying this layout.
            let pending_ech = if ech {
                0
            } else {
                self.extensions
                    .iter()
                    .find(|(id, _)| *id == 0xfe0d)
                    .map_or(0, |(_, data)| data.len() + 4)
            };
            let len = hello.get_encoding().len() + 4 + pending_ech;
            if (256..512).contains(&len) {
                for (typ, body) in &mut hello.browser_order {
                    if u16::from(*typ) == 21 {
                        *body = Some(vec![0; 508usize.saturating_sub(len).max(1)]);
                    }
                }
            }
        }
        Ok(())
    }
}
