use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use blake2::{
    Blake2sMac,
    digest::{Mac, consts::U16},
};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    Error, PublicKey, Result,
    keys::{Secret, random},
    noise::hash,
    wire::{CookieReply, Message},
};

const REFRESH: Duration = Duration::from_secs(120);

fn mac(key: &[u8], fields: &[&[u8]]) -> [u8; 16] {
    let mut state =
        <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("16 or 32 byte WireGuard MAC key");
    for field in fields {
        state.update(field);
    }
    state.finalize().into_bytes().into()
}

// proxy/wireguard/bind.go clears the reserved bytes before checking MACs.
// The original datagram can stay borrowed, including in WARP mode.
fn handshake_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    mac(key, &[&[data[0], 0, 0, 0], &data[4..]])
}

fn cookie(secret: &Secret, src: SocketAddr) -> Zeroizing<[u8; 16]> {
    // conn.StdNetEndpoint.DstToBytes is netip.AddrPort.MarshalBinary:
    // raw IP octets followed by the port in *little* endian.
    let mut bytes = [0; 18];
    let n = match src.ip() {
        IpAddr::V4(ip) => {
            bytes[..4].copy_from_slice(&ip.octets());
            4
        }
        IpAddr::V6(ip) => {
            bytes[..16].copy_from_slice(&ip.octets());
            16
        }
    };
    bytes[n..n + 2].copy_from_slice(&src.port().to_le_bytes());
    Zeroizing::new(mac(secret.as_ref(), &[&bytes[..n + 2]]))
}

fn cookie_cipher(public: PublicKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&hash(b"cookie--", &public.0).into())
}

fn reply(
    public: PublicKey,
    sender: u32,
    nonce: [u8; 24],
    token: &[u8; 16],
    mac1: &[u8],
) -> Result<Vec<u8>> {
    let mut sealed = [0; 32];
    sealed[..16].copy_from_slice(token);
    let tag = cookie_cipher(public)
        .encrypt_inout_detached((&nonce).into(), mac1, (&mut sealed[..16]).into())
        .map_err(|_| Error::Authentication)?;
    sealed[16..].copy_from_slice(&tag);
    Message::CookieReply(CookieReply {
        receiver: sender,
        nonce: &nonce,
        cookie: &sealed,
    })
    .encode()
}

/// One secret per device. No per-source allocation before authentication.
pub(crate) struct Checker {
    public: PublicKey,
    mac_key: [u8; 32],
    secret: Option<(Duration, Secret)>,
    pub(crate) under_load: bool,
}

impl Checker {
    pub(crate) fn new(public: PublicKey) -> Self {
        Self {
            public,
            mac_key: hash(b"mac1----", &public.0),
            secret: None,
            under_load: false,
        }
    }

    /// Only called on length-checked initiation and response messages.
    pub(crate) fn check(
        &mut self,
        packet: &[u8],
        sender: u32,
        src: SocketAddr,
        now: Duration,
    ) -> Result<Option<Vec<u8>>> {
        let (body, macs) = packet.split_last_chunk::<32>().ok_or(Error::Message)?;
        let (mac1, mac2) = macs.split_at(16);
        if !bool::from(handshake_mac(&self.mac_key, body).ct_eq(mac1)) {
            return Err(Error::Authentication);
        }
        if !self.under_load {
            return Ok(None);
        }
        if self
            .secret
            .as_ref()
            .is_none_or(|(expires, _)| now >= *expires)
        {
            self.secret = Some((now.saturating_add(REFRESH), random()?));
        }
        let (_, secret) = self.secret.as_ref().ok_or(Error::Random)?;
        let token = cookie(secret, src);
        if bool::from(handshake_mac(token.as_ref(), &packet[..packet.len() - 16]).ct_eq(mac2)) {
            return Ok(None);
        }
        reply(self.public, sender, *random()?, &token, mac1).map(Some)
    }
}

/// Per-peer state for MAC generation on both handshake message types.
pub(crate) struct Generator {
    public: PublicKey,
    mac_key: [u8; 32],
    last: Option<(u32, [u8; 16])>,
    token: Option<(Duration, Zeroizing<[u8; 16]>)>,
}

impl Generator {
    pub(crate) fn new(public: PublicKey) -> Self {
        Self {
            public,
            mac_key: hash(b"mac1----", &public.0),
            last: None,
            token: None,
        }
    }

    pub(crate) fn sign(&mut self, packet: &mut [u8], sender: u32, now: Duration) {
        let at = packet.len() - 32;
        let mac1 = handshake_mac(&self.mac_key, &packet[..at]);
        packet[at..at + 16].copy_from_slice(&mac1);
        self.last = Some((sender, mac1));
        self.token.take_if(|(expires, _)| now >= *expires);
        let mac2 = self.token.as_ref().map_or([0; 16], |(_, token)| {
            handshake_mac(token.as_ref(), &packet[..at + 16])
        });
        packet[at + 16..].copy_from_slice(&mac2);
    }

    pub(crate) fn consume(&mut self, msg: &CookieReply<'_>, now: Duration) -> Result<()> {
        let (sender, mac1) = self.last.ok_or(Error::Replay)?;
        if sender != msg.receiver {
            return Err(Error::UnknownPeer);
        }
        let (encrypted, tag) = msg.cookie.split_last_chunk::<16>().ok_or(Error::Message)?;
        let mut token = Zeroizing::new([0; 16]);
        token.copy_from_slice(encrypted);
        cookie_cipher(self.public)
            .decrypt_inout_detached(
                msg.nonce.into(),
                &mac1,
                token.as_mut_slice().into(),
                tag.into(),
            )
            .map_err(|_| Error::Authentication)?;
        self.last = None;
        self.token = Some((now.saturating_add(REFRESH), token));
        Ok(())
    }
}

#[test]
fn go_cookie_mac2_and_expiry() {
    use crate::{
        SecretKey,
        vectors::{INIT, hex},
    };
    let public = SecretKey::from_bytes([2; 32]).unwrap().public_key();
    let at = Duration::ZERO;
    let src = "192.0.2.1:51820".parse().unwrap();
    let key = Zeroizing::new([6; 32]);
    let token = cookie(&key, src);
    let mut packet = hex::<148>(INIT);
    let mut generator = Generator::new(public);
    let index = 0x11223344;
    generator.sign(&mut packet, index, at);
    let nonce = std::array::from_fn(|i| i as u8);
    let bytes = reply(public, index, nonce, &token, &packet[116..132]).unwrap();
    assert_eq!(
        bytes,
        hex::<64>(concat!(
            "0300000044332211000102030405060708090a0b0c0d0e0f1011121314151617",
            "296845171cece12cdb991953f24a1ac6fbc6c3f37f6d941bee9cd2a5480411dd"
        ))
    );
    let Message::CookieReply(msg) = Message::parse(&bytes).unwrap() else {
        panic!()
    };
    generator.consume(&msg, at).unwrap();
    generator.sign(&mut packet, index, at);
    assert_eq!(
        &packet[132..],
        &hex::<16>("aa7e48096e1314ce1f12f84b4463ddd2")
    );
    let mut checker = Checker::new(public);
    checker.under_load = true;
    checker.secret = Some((REFRESH, key));
    assert!(checker.check(&packet, index, src, at).unwrap().is_none());
    assert!(
        checker
            .check(&packet, index, src, REFRESH)
            .unwrap()
            .is_some()
    );
    generator.sign(&mut packet, index, REFRESH);
    assert_eq!(packet, hex::<148>(INIT));
}
