//! Go 1.27.3, uTLS a13c59ffe98b, UTLSIdToSpec + ApplyPreset + capture
//! UConn.Handshake's first write. Pin Chrome to source order except 155:
//! math/rand.NewSource(123).Shuffle with the two GREASE slots invariant.
//! Inject Go crypto/ecdh and crypto/mlkem public keys; freeze the ECH
//! candidates to the first, normalize only its random payload to 00,01,...
//! All seeds here are synthetic test inputs.

use x25519_dalek::{PublicKey, StaticSecret};
use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, ClientKeys, EchGrease};

pub(crate) fn hex<const N: usize>(text: &str) -> [u8; N] {
    let mut bytes = [0; N];
    assert_eq!(base16ct::mixed::decode(text, &mut bytes).unwrap().len(), N);
    bytes
}

pub(crate) fn params(spec: ClientHelloSpec) -> ClientHelloParams<'static> {
    let p256 = (spec == ClientHelloSpec::Firefox148).then(|| {
        hex(concat!(
            "046ff03b949241ce1dadd43519e6960e0a85b41a69a05c328103aa2bce1594ca16",
            "3c4f753a55bf01dc53f6c0b0c7eee78b40c6ff7d25a96e2282b989cef71c144a"
        ))
    });
    ClientHelloParams {
        server_name: "entry.test",
        alpn: None,
        websocket: false,
        random: std::array::from_fn(|i| i as u8),
        session_id: std::array::from_fn(|i| 32 + i as u8),
        keys: ClientKeys::from_seeds(spec, [8; 32], [7; 32], [9; 64], p256).unwrap(),
        grease_seed: [16, 0, 32, 0, 48, 0, 48, 0, 80, 0, 96, 0, 112, 0, 128, 0],
        ech: EchGrease {
            config_id: 91,
            choice: 0,
            encapsulated_key: PublicKey::from(&StaticSecret::from([10; 32])).to_bytes(),
            payload: std::array::from_fn(|i| i as u8),
        },
        shuffle: if spec == ClientHelloSpec::Chrome155 {
            [0, 0, 0, 0, 1, 5, 0, 4, 4, 3, 8, 5, 0, 8, 3, 9, 4, 0, 11]
        } else {
            [0; 19]
        },
    }
}
