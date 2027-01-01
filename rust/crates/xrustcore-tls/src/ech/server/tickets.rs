//! TLS 1.3 stream tickets. One key ring per listener, never derived from
//! long-lived ECH keys. Go rotates daily and expires sessions after a week.
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use ring::{aead, digest};
use rustls::server::{ServerSessionMemoryCache, StoresServerSessions};
use zeroize::Zeroizing;

use super::*;

const DAY: u64 = 86400;
const LIFETIME: u32 = 7 * DAY as u32;
const MAX_IDENTITIES: usize = 5;
const NEW_SESSION_TICKET: u8 = 4;

struct Key {
    created: u64,
    id: [u8; 16],
    key: aead::LessSafeKey,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| xrustcore_utls::Error::Entropy)?;
    Ok(bytes)
}

pub(in crate::ech) struct Tickets {
    keys: Mutex<VecDeque<Arc<Key>>>,
    // Keep even large mTLS tickets usable under our 16 KiB ClientHello
    // limit (some clients also duplicate the identity in ClientHelloOuter).
    // Only oversized public chains require storage. Eviction means full TLS.
    chains: Arc<dyn StoresServerSessions>,
}

impl Tickets {
    pub(in crate::ech) fn new() -> Self {
        Self {
            keys: Mutex::default(),
            chains: ServerSessionMemoryCache::new(64),
        }
    }

    fn current(&self, now: u64) -> Result<Arc<Key>> {
        let mut keys = self.keys.lock().map_err(|_| INVALID)?;
        keys.retain(|k| now.saturating_sub(k.created) < u64::from(LIFETIME));
        if let Some(key) = keys.back()
            && now.saturating_sub(key.created) < DAY
        {
            return Ok(key.clone());
        }
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *bytes).map_err(|_| xrustcore_utls::Error::Entropy)?;
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &*bytes).map_err(|_| INVALID)?;
        let key = Arc::new(Key {
            created: now,
            id: random()?,
            key: aead::LessSafeKey::new(key),
        });
        keys.push_back(key.clone());
        Ok(key)
    }

    fn seal(&self, now: u64, context: &[u8], state: &mut Vec<u8>) -> Result<Vec<u8>> {
        let key = self.current(now)?;
        let nonce = random()?;
        key.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(context),
                state,
            )
            .map_err(|_| INVALID)?;
        Ok([key.id.as_slice(), &nonce, state].concat())
    }

    fn open(&self, now: u64, context: &[u8], ticket: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (id, rest) = ticket.split_at_checked(16)?;
        let (nonce, ciphertext) = rest.split_at_checked(12)?;
        let key = self.keys.lock().ok()?.iter().find(|k| k.id == id)?.clone();
        if now.checked_sub(key.created)? >= u64::from(LIFETIME) {
            return None;
        }
        let mut state = Zeroizing::new(ciphertext.to_vec());
        let len = key
            .key
            .open_in_place(
                aead::Nonce::try_assume_unique_for_key(nonce).ok()?,
                aead::Aad::from(context),
                &mut state,
            )
            .ok()?
            .len();
        state.truncate(len);
        Some(state)
    }
}

pub(super) struct Resumed {
    pub index: u16,
    pub psk: Zeroizing<Vec<u8>>,
    pub certificate: Vec<u8>,
}

pub(super) struct Policy<'a> {
    pub tickets: &'a Tickets,
    pub suite: CipherSuite,
    pub name: Option<&'a str>,
    pub public: bool,
}

impl Policy<'_> {
    // TCP renegotiates ALPN. Bind to the effective name and transcript
    // domain so an exposed outer identity can never resume an inner session.
    // TLS 1.3 permits a change of cipher, but not of the suite's hash.
    fn context(&self) -> Vec<u8> {
        let mut context = vec![self.public as u8, self.suite.hash().output_len() as u8];
        context.extend(
            self.name
                .unwrap_or_default()
                .bytes()
                .map(|b| b.to_ascii_lowercase()),
        );
        context
    }

    pub(super) fn issue(
        &self,
        hs: &Handshake,
        certificate: &[u8],
        tx: &mut Traffic,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let psk = hs.ticket_psk()?;
        let mut state = Zeroizing::new(Vec::with_capacity(
            psk.len() + 1 + certificate.len().min(4096) + aead::CHACHA20_POLY1305.tag_len(),
        ));
        state.extend_from_slice(&psk);
        if certificate.len() > 4096 {
            let id = digest::digest(&digest::SHA256, certificate);
            self.tickets
                .chains
                .put(id.as_ref().to_vec(), certificate.to_vec());
            state.push(1);
            state.extend_from_slice(id.as_ref());
        } else {
            state.push(0);
            state.extend_from_slice(certificate);
        }
        let ticket = self
            .tickets
            .seal(UnixTime::now().as_secs(), &self.context(), &mut state)?;
        let mut body = LIFETIME.to_be_bytes().to_vec();
        body.extend(random::<4>()?); // ticket_age_add
        body.push(0); // unique, empty nonce
        put16(&mut body, &ticket)?;
        body.extend([0, 0]); // no early_data extension
        record::seal(
            tx,
            record::HANDSHAKE,
            &message(NEW_SESSION_TICKET, &body)?,
            out,
        )
    }

    pub(super) fn resume(
        &self,
        hello: &ClientHello<'_>,
        prefix: &[u8],
        verifier: Option<&dyn ClientCertVerifier>,
    ) -> Checked<Option<Resumed>> {
        let offers = parse_psks(hello)?;
        let now = UnixTime::now();
        let context = self.context();
        for (index, (identity, binder)) in offers.pairs()?.take(MAX_IDENTITIES).enumerate() {
            let Some(state) = self.tickets.open(now.as_secs(), &context, identity) else {
                continue;
            };
            let mut state = Reader(&state);
            let psk = state.take(self.suite.hash().output_len())?;
            let certificate = match state.u8()? {
                0 => state.0.to_vec(),
                1 => match self.tickets.chains.get(state.0) {
                    Some(chain) => chain,
                    None => continue,
                },
                _ => continue,
            };
            if certificate.is_empty() {
                if verifier.is_some_and(|v| v.client_auth_mandatory()) {
                    continue;
                }
            } else {
                let Some(verifier) = verifier else { continue };
                let chain = messages::client_certificate(&certificate)?;
                let (&leaf, rest) = chain.split_first().ok_or(INVALID)?;
                let intermediates: Vec<_> =
                    rest.iter().copied().map(CertificateDer::from).collect();
                if verifier
                    .verify_client_cert(&CertificateDer::from(leaf), &intermediates, now)
                    .is_err()
                {
                    continue;
                }
            }
            Handshake::verify_binder(self.suite, psk, prefix, offers.truncated, binder)
                .map_err(|e| Failure(Alert::DecryptError, e))?;
            return Ok(Some(Resumed {
                index: index as u16,
                psk: Zeroizing::new(psk.to_vec()),
                certificate,
            }));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_expiration_tamper_and_listener_isolation() {
        let tickets = Tickets::new();
        let mut first = tickets.seal(0, b"a", &mut vec![1]).unwrap();
        let second = tickets.seal(DAY, b"a", &mut vec![2]).unwrap();
        assert_ne!(&first[..16], &second[..16]);
        assert_eq!(&**tickets.open(DAY, b"a", &first).unwrap(), &[1]);
        assert!(tickets.open(DAY, b"b", &first).is_none());
        assert!(Tickets::new().open(DAY, b"a", &first).is_none());
        assert!(tickets.open(7 * DAY, b"a", &first).is_none());
        assert!(tickets.open(7 * DAY, b"a", &second).is_some());
        *first.last_mut().unwrap() ^= 1;
        assert!(tickets.open(DAY, b"a", &first).is_none());
    }

    #[tokio::test]
    async fn only_a_recognized_compatible_ticket_requires_a_valid_binder() {
        let tickets = Tickets::new();
        let mut policy = Policy {
            tickets: &tickets,
            suite: CipherSuite::Aes128GcmSha256,
            name: Some("inner.test"),
            public: false,
        };
        let ticket = tickets
            .seal(
                UnixTime::now().as_secs(),
                &policy.context(),
                &mut vec![0; 33],
            )
            .unwrap();
        let offer = |index: usize, count: usize| {
            let mut ids = Vec::new();
            for _ in 0..index {
                put16(&mut ids, &[0]).unwrap();
                ids.extend([0; 4]);
            }
            put16(&mut ids, &ticket).unwrap();
            ids.extend([1; 4]);
            let binder = [&[32][..], &[0; 32]].concat();
            let mut ext = Vec::new();
            put16(&mut ext, &ids).unwrap();
            put16(&mut ext, &binder.repeat(count)).unwrap();
            super::super::tests::outer(&[(45, &[1, 1]), (41, &ext)])
        };
        let raw = offer(1, 2);
        let hello = parse_client_hello(&raw).unwrap();
        let mut wire = Vec::new();
        assert!(
            report(&mut wire, None, policy.resume(&hello, &[], None))
                .await
                .is_err()
        );
        assert_eq!(wire, [21, 3, 3, 0, 2, 2, 51]);
        let mismatch = offer(1, 1);
        assert!(matches!(
            policy.resume(&parse_client_hello(&mismatch).unwrap(), &[], None),
            Err(Failure(Alert::IllegalParameter, _))
        ));
        let late = offer(5, 6);
        assert!(
            policy
                .resume(&parse_client_hello(&late).unwrap(), &[], None)
                .unwrap()
                .is_none()
        );
        policy.public = true;
        assert!(policy.resume(&hello, &[], None).unwrap().is_none());
        policy.public = false;
        policy.name = Some("other.test");
        assert!(policy.resume(&hello, &[], None).unwrap().is_none());
        policy.name = Some("INNER.TEST");
        policy.suite = CipherSuite::Aes256GcmSha384;
        assert!(policy.resume(&hello, &[], None).unwrap().is_none());
        policy.suite = CipherSuite::ChaCha20Poly1305Sha256;
        assert!(matches!(
            policy.resume(&hello, &[], None),
            Err(Failure(Alert::DecryptError, _))
        ));
    }
}
