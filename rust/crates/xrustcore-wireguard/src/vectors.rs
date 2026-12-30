//! Golden bytes generated with golang.zx2c4.com/wireguard/device f333402bd9cb.
//! The Go harness fixed only entropy, sender indices and tai64n.Now; it called
//! Create/ConsumeMessage*, AddMacs, BeginSymmetricSession and both AEADs.

use std::time::Duration;

use crate::{
    PresharedKey, SecretKey, Time,
    cookie::Generator,
    noise::{Handshake, Incoming},
    session::Keypair,
    wire::Message,
};

pub(crate) fn hex<const N: usize>(text: &str) -> [u8; N] {
    let mut bytes = [0; N];
    assert_eq!(base16ct::mixed::decode(text, &mut bytes).unwrap().len(), N);
    bytes
}

#[test]
fn rfc7748_x25519() {
    let alice = SecretKey::from_bytes(hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ))
    .unwrap();
    let bob = SecretKey::from_bytes(hex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ))
    .unwrap();
    assert_eq!(
        alice.public_key().0,
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob.public_key().0,
        hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    assert_eq!(
        *alice.dh(bob.public_key()).unwrap(),
        hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    );
}

pub(crate) const INIT: &str = concat!(
    "01000000443322115dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22",
    "0a26599fb2188bb723276fc173af67616c817fc32fd04d686d87ec152fac10eed2bda3bb3b6f1eded6977684082284d8",
    "17fb46b3a99b6be3ba273ed6bd1d8fe1a4439e0750c0497239b13139",
    "ad92e2cb3c0f93af703ee3e17e1291b800000000000000000000000000000000"
);
const CLIENT: u32 = 0x11223344;
const SERVER: u32 = 0x55667788;
const AT: Duration = Duration::ZERO;

fn exchange(psk_byte: u8, go_response: &str, go_packets: [&str; 4]) {
    let a = SecretKey::from_bytes([1; 32]).unwrap();
    let b = SecretKey::from_bytes([2; 32]).unwrap();
    let psk = PresharedKey::from_bytes([psk_byte; 32]);
    let now = Time {
        monotonic: AT,
        unix: Duration::new(1_700_000_000, 123_456_789),
    };
    let (stamp, _) = now.timestamp(None).unwrap();
    let (initiator, mut first) = Handshake::initiate(
        a.public_key(),
        b.public_key(),
        &a.dh(b.public_key()).unwrap(),
        CLIENT,
        SecretKey::from_bytes([3; 32]).unwrap(),
        stamp,
    )
    .unwrap();
    Generator::new(b.public_key()).sign(&mut first, CLIENT, AT);
    assert_eq!(first, hex::<148>(INIT));
    let Message::Initiation(msg) = Message::parse(&first).unwrap() else {
        panic!()
    };
    let pending = Incoming::identify(&b, b.public_key(), &msg).unwrap();
    assert_eq!(pending.remote, a.public_key());
    let (timestamp, incoming) = pending
        .authenticate(&b.dh(a.public_key()).unwrap(), &msg)
        .unwrap();
    assert_eq!(timestamp, stamp);
    let (keys_b, mut second) = incoming
        .respond(&msg, &psk, SERVER, SecretKey::from_bytes([4; 32]).unwrap())
        .unwrap();
    Generator::new(a.public_key()).sign(&mut second, SERVER, AT);
    assert_eq!(second, hex::<92>(go_response));
    let Message::Response(response) = Message::parse(&second).unwrap() else {
        panic!()
    };
    let keys_a = initiator.finish(&a, &psk, &response).unwrap();
    for (mut key, packets) in [
        (
            Keypair::new(CLIENT, SERVER, keys_a, true, AT),
            &go_packets[..2],
        ),
        (
            Keypair::new(SERVER, CLIENT, keys_b, false, AT),
            &go_packets[2..],
        ),
    ] {
        assert_eq!(key.seal(&[], 1420, AT).unwrap(), hex::<32>(packets[0]));
        key.set_test_counter(0x0102_0304_0506_0708);
        let ip = hex::<21>("4500001500000000400100000a0000010a0000022a");
        assert_eq!(key.seal(&ip, 1420, AT).unwrap(), hex::<64>(packets[1]));
    }
}

#[test]
fn go_handshake_and_transport_no_psk() {
    exchange(
        0,
        concat!(
            "020000008877665544332211ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b",
            "a47761b78ef340ba1fba31741ce316b409c3900fed45ace71ce1f5094dd1a71d00000000000000000000000000000000"
        ),
        [
            "0400000088776655000000000000000045576729b6ca056a23180fed4b237620",
            "04000000887766550807060504030201b30c5cba23c25ef6f51073c1ac281c054d2f3a095959d8f2a7a35e34d70ceac2f6bdf574f2de8124a2455fe13ec73a82",
            "0400000044332211000000000000000084bd53b1ebd78116f938d06c792d65a3",
            "0400000044332211080706050403020100bdc0cd1f538779c289192477528d68dc21ba8ba04753ee7b06ea48c2134d07b658d5566f09a3a81a2480bc82e81f96",
        ],
    );
}

#[test]
fn go_handshake_and_transport_psk() {
    exchange(
        5,
        concat!(
            "020000008877665544332211ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b",
            "bba609034820a03c7f56c26cdaa211b17b263e324175aa976bd3e17f1df7e5ba00000000000000000000000000000000"
        ),
        [
            "040000008877665500000000000000002573d3030aabba0c616df8e5a1bab60b",
            "040000008877665508070605040302014359f27c60b2f709d81de9bc67234dcbb3af052ab293d99eca5457231d590964d41951c1410c8859b17785e1868d662b",
            "04000000443322110000000000000000debc5ce8db9dfbdcc00a210e42229c06",
            "040000004433221108070605040302012f40d6969cace076b9d308171815d47a9be26836964288f6d1a3ea13c02503b9a050736e6f83bc4c6886272ca86bc20b",
        ],
    );
}
