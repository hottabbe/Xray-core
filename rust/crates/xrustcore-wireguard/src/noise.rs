//! WireGuard's fixed Noise_IKpsk2 transcript. There is no negotiation.

use blake2::{Blake2s256, Digest};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
use hkdf::SimpleHkdf;
use zeroize::Zeroizing;

use crate::{
    Error, PresharedKey, PublicKey, Result, SecretKey,
    keys::Secret,
    wire::{Initiation, Message, Response},
};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

pub(crate) fn hash(a: &[u8], b: &[u8]) -> [u8; 32] {
    Blake2s256::new()
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}

// KDF1/2/3 are the first N blocks of HKDF with empty info. BLAKE2s uses
// lazy buffering, hence SimpleHkdf rather than the eager HMAC implementation.
fn kdf<const N: usize>(salt: &[u8], input: &[u8]) -> Zeroizing<[[u8; 32]; N]> {
    let mut blocks = Zeroizing::new([[0; 32]; N]);
    SimpleHkdf::<Blake2s256>::new(Some(salt), input)
        .expand(&[], blocks.as_flattened_mut())
        .expect("one to three HKDF blocks");
    blocks
}

pub(crate) struct SessionKeys {
    pub(crate) send: ChaCha20Poly1305,
    pub(crate) receive: ChaCha20Poly1305,
}

#[derive(Clone)]
struct Transcript {
    chain: Secret,
    hash: Secret,
}

impl Transcript {
    fn new(responder: PublicKey, ephemeral: PublicKey) -> Self {
        let chain = hash(CONSTRUCTION, &[]);
        let mut state = Self {
            chain: Zeroizing::new(chain),
            hash: Zeroizing::new(hash(&chain, IDENTIFIER)),
        };
        state.mix_hash(&responder.0);
        state.ephemeral(ephemeral);
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        *self.hash = hash(self.hash.as_ref(), data);
    }

    fn mix_key(&mut self, data: &[u8]) {
        *self.chain = kdf::<1>(self.chain.as_ref(), data)[0];
    }

    fn ephemeral(&mut self, public: PublicKey) {
        self.mix_hash(&public.0);
        self.mix_key(&public.0);
    }

    fn cipher(&mut self, shared: &Secret) -> ChaCha20Poly1305 {
        let blocks = kdf::<2>(self.chain.as_ref(), shared.as_ref());
        *self.chain = blocks[0];
        ChaCha20Poly1305::new((&blocks[1]).into())
    }

    fn response_cipher(
        &mut self,
        ephemeral: PublicKey,
        ee: Secret,
        se: Secret,
        psk: &PresharedKey,
    ) -> ChaCha20Poly1305 {
        self.ephemeral(ephemeral);
        self.mix_key(ee.as_ref());
        self.mix_key(se.as_ref());
        let blocks = kdf::<3>(self.chain.as_ref(), psk.0.as_ref());
        *self.chain = blocks[0];
        self.mix_hash(&blocks[1]);
        ChaCha20Poly1305::new((&blocks[2]).into())
    }

    fn encrypt<const N: usize>(
        &mut self,
        cipher: ChaCha20Poly1305,
        plain: &[u8],
    ) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        let (data, tag) = bytes.split_last_chunk_mut::<16>().ok_or(Error::Message)?;
        data.copy_from_slice(plain);
        let mac = cipher
            .encrypt_inout_detached(&Default::default(), self.hash.as_ref(), data.into())
            .map_err(|_| Error::Authentication)?;
        tag.copy_from_slice(&mac);
        self.mix_hash(&bytes);
        Ok(bytes)
    }

    fn decrypt<const N: usize>(
        &mut self,
        cipher: ChaCha20Poly1305,
        bytes: &[u8],
    ) -> Result<[u8; N]> {
        let (data, tag) = bytes.split_last_chunk::<16>().ok_or(Error::Message)?;
        let mut plain: [u8; N] = data.try_into().map_err(|_| Error::Message)?;
        cipher
            .decrypt_inout_detached(
                &Default::default(),
                self.hash.as_ref(),
                plain.as_mut_slice().into(),
                tag.into(),
            )
            .map_err(|_| Error::Authentication)?;
        self.mix_hash(bytes);
        Ok(plain)
    }

    fn split(self, initiator: bool) -> SessionKeys {
        let blocks = kdf::<2>(self.chain.as_ref(), &[]);
        let (tx, rx) = if initiator { (0, 1) } else { (1, 0) };
        SessionKeys {
            send: ChaCha20Poly1305::new((&blocks[tx]).into()),
            receive: ChaCha20Poly1305::new((&blocks[rx]).into()),
        }
    }
}

/// Only an initiator needs to retain an ephemeral private key between calls.
pub(crate) struct Handshake {
    pub(crate) index: u32,
    ephemeral: SecretKey,
    transcript: Transcript,
}

impl Handshake {
    pub(crate) fn initiate(
        local: PublicKey,
        remote: PublicKey,
        shared: &Secret,
        index: u32,
        ephemeral: SecretKey,
        timestamp: [u8; 12],
    ) -> Result<(Self, Vec<u8>)> {
        let public = ephemeral.public_key();
        let mut transcript = Transcript::new(remote, public);
        let cipher = transcript.cipher(&ephemeral.dh(remote)?);
        let encrypted_static = transcript.encrypt(cipher, &local.0)?;
        let cipher = transcript.cipher(shared);
        let timestamp = transcript.encrypt(cipher, &timestamp)?;
        let packet = Message::Initiation(Initiation {
            sender: index,
            ephemeral: public,
            encrypted_static: &encrypted_static,
            timestamp: &timestamp,
            macs: &[0; 32],
        })
        .encode()?;
        Ok((
            Self {
                index,
                ephemeral,
                transcript,
            },
            packet,
        ))
    }

    pub(crate) fn finish(
        &self,
        local: &SecretKey,
        psk: &PresharedKey,
        response: &Response<'_>,
    ) -> Result<SessionKeys> {
        if response.receiver != self.index {
            return Err(Error::UnknownPeer);
        }
        // A forged response must not consume or mutate a pending handshake.
        let mut transcript = self.transcript.clone();
        let cipher = transcript.response_cipher(
            response.ephemeral,
            self.ephemeral.dh(response.ephemeral)?,
            local.dh(response.ephemeral)?,
            psk,
        );
        transcript.decrypt::<0>(cipher, response.empty)?;
        Ok(transcript.split(true))
    }
}

pub(crate) struct Incoming {
    pub(crate) remote: PublicKey,
    transcript: Transcript,
}

impl Incoming {
    /// Identify a configured peer, then use its precomputed static DH to
    /// authenticate the timestamp before responding or changing peer state.
    pub(crate) fn identify(
        local: &SecretKey,
        public: PublicKey,
        msg: &Initiation<'_>,
    ) -> Result<Self> {
        let mut transcript = Transcript::new(public, msg.ephemeral);
        let cipher = transcript.cipher(&local.dh(msg.ephemeral)?);
        let remote = PublicKey(transcript.decrypt(cipher, msg.encrypted_static)?);
        Ok(Self { remote, transcript })
    }

    pub(crate) fn authenticate(
        mut self,
        shared: &Secret,
        msg: &Initiation<'_>,
    ) -> Result<([u8; 12], Authenticated)> {
        let cipher = self.transcript.cipher(shared);
        let timestamp = self.transcript.decrypt(cipher, msg.timestamp)?;
        Ok((timestamp, Authenticated(self)))
    }
}

pub(crate) struct Authenticated(Incoming);

impl Authenticated {
    pub(crate) fn respond(
        self,
        msg: &Initiation<'_>,
        psk: &PresharedKey,
        index: u32,
        ephemeral: SecretKey,
    ) -> Result<(SessionKeys, Vec<u8>)> {
        let Incoming {
            remote,
            mut transcript,
        } = self.0;
        let public = ephemeral.public_key();
        let cipher = transcript.response_cipher(
            public,
            ephemeral.dh(msg.ephemeral)?,
            ephemeral.dh(remote)?,
            psk,
        );
        let empty = transcript.encrypt(cipher, &[])?;
        let packet = Message::Response(Response {
            sender: index,
            receiver: msg.sender,
            ephemeral: public,
            empty: &empty,
            macs: &[0; 32],
        })
        .encode()?;
        Ok((transcript.split(false), packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::hex;

    #[test]
    fn go_initial_hashes() {
        let chain = hash(CONSTRUCTION, &[]);
        assert_eq!(
            chain,
            hex("60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36")
        );
        assert_eq!(
            hash(&chain, IDENTIFIER),
            hex("2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3")
        );
    }

    #[test]
    fn wireguard_go_kdf1_kdf2_kdf3() {
        // All three cases from wireguard-go device/kdf_test.go, TestKDF.
        for (key, input, a, b, c) in [
            (
                "test-key",
                "test-input",
                "6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633",
                "df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a",
                "fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24",
            ),
            (
                "wireguard",
                "wireguard",
                "491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8",
                "1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f",
                "31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160",
            ),
            (
                "",
                "",
                "8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0",
                "58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e",
                "0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e",
            ),
        ] {
            let (salt, ikm) = (key.as_bytes(), input.as_bytes());
            assert_eq!(*kdf::<1>(salt, ikm), [hex(a)]);
            assert_eq!(*kdf::<2>(salt, ikm), [hex(a), hex(b)]);
            assert_eq!(*kdf::<3>(salt, ikm), [hex(a), hex(b), hex(c)]);
        }
    }
}
