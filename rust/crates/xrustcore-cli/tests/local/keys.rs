use xrustcore_proxy::vless::encryption::{Client, EncryptionConfig, Server};
use xrustcore_util::base64::{STANDARD, URL_SAFE_NO_PAD as RAW};

use super::{Cli, sha256};

#[test]
fn x25519_and_wg_match_go_including_clamping_and_hash_encoding() {
    let cli = Cli::new();
    let private = [0xff; 32];
    let raw = "PrivateKey: -P_______________________________________38\n\
               Password (PublicKey): hHwNLDdSNPNl5mCVUYejc1oPdhPRYJ06ak2MU66qWiI\n\
               Hash32: p2khXLC_q3v-G_UdsMJjWlt0kbRu4Y9It02oTKpvChk\n";
    let standard = "PrivateKey: +P///////////////////////////////////////38=\n\
                    Password (PublicKey): hHwNLDdSNPNl5mCVUYejc1oPdhPRYJ06ak2MU66qWiI=\n\
                    Hash32: p2khXLC/q3v+G/UdsMJjWlt0kbRu4Y9It02oTKpvChk=\n";
    assert_eq!(
        cli.ok(&[
            "x25519",
            "--std-encoding=false",
            "-i",
            &RAW.encode(&private)
        ]),
        raw
    );
    let flag = format!("--i={}", STANDARD.encode(&private));
    assert_eq!(cli.ok(&["wg", &flag]), standard);
    assert_eq!(cli.ok(&["x25519", &flag, "--std-encoding"]), standard);
    assert_eq!(cli.ok(&["wg", &format!("{flag}!")]), standard);
}

#[test]
fn post_quantum_keys_match_full_go_output_for_incrementing_seeds() {
    let cli = Cli::new();
    // Hash the *entire* Go stdout rather than storing long public key fixtures.
    for (cmd, size, label, public_size, expected) in [
        (
            "mlkem768",
            64,
            "Client: ",
            1184,
            "404d86f48e61b21d93400d958020d77e987b57794d784454ee27c299fdecc68d",
        ),
        (
            "mldsa65",
            32,
            "Verify: ",
            1952,
            "fbf8d018c67f96e78a20c01a177735e5894ae6017a6f0643f86cd5a96c305269",
        ),
    ] {
        let seed = RAW.encode(&(0..size).collect::<Vec<_>>());
        let output = cli.ok(&[cmd, "-i", &seed]);
        assert_eq!(sha256(output.as_bytes()), expected, "{cmd}");
        let encoded = output.lines().nth(1).unwrap().strip_prefix(label).unwrap();
        assert_eq!(RAW.decode(encoded).unwrap().len(), public_size);
    }
}

#[test]
fn random_keys_can_be_regenerated_from_printed_secrets() {
    let cli = Cli::new();
    for cmd in ["x25519", "wg", "mlkem768", "mldsa65"] {
        let first = cli.ok(&[cmd]);
        let secret = first.lines().next().unwrap().split_once(": ").unwrap().1;
        assert_eq!(first, cli.ok(&[cmd, &format!("-i={secret}")]));
        assert_ne!(first, cli.ok(&[cmd, "-i="]));
    }
}

#[test]
fn invalid_key_material_is_a_stdout_diagnostic_but_bad_flags_are_usage_errors() {
    let cli = Cli::new();
    for (cmd, message) in [
        ("x25519", "X25519 private key"),
        ("wg", "X25519 private key"),
        ("mlkem768", "ML-KEM-768 seed"),
        ("mldsa65", "ML-DSA-65 seed"),
    ] {
        for value in ["!", "AQID"] {
            assert_eq!(
                cli.ok(&[cmd, "-i", value]),
                format!("Invalid length of {message}.\n")
            );
        }
        cli.error(&[cmd, "-i"], 2, "flag needs an argument");
    }
    cli.error(&["wg", "--std-encoding"], 2, "not defined");
    cli.error(&["vlessenc", "-i", "x"], 2, "not defined");
    cli.error(&["x25519", "-std-encoding=bad"], 2, "invalid boolean");
}

#[test]
fn both_vlessenc_pairs_complete_a_full_and_a_resumed_handshake() {
    let output = Cli::new().ok(&["vlessenc"]);
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines.len(), 9);
    assert_eq!(
        lines[0],
        "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway."
    );
    assert_eq!(lines[2], "Authentication: X25519, not Post-Quantum");
    assert_eq!(lines[6], "Authentication: ML-KEM-768, Post-Quantum");
    for (index, private_len, public_len) in [(3, 32, 32), (7, 64, 1184)] {
        let pair: serde_json::Value =
            serde_json::from_str(&format!("{{{}, {}}}", lines[index], lines[index + 1])).unwrap();
        let dec = pair["decryption"].as_str().unwrap();
        let enc = pair["encryption"].as_str().unwrap();
        let private = dec.strip_prefix("mlkem768x25519plus.native.600s.").unwrap();
        let public = enc.strip_prefix("mlkem768x25519plus.native.0rtt.").unwrap();
        assert_eq!(RAW.decode(private).unwrap().len(), private_len);
        assert_eq!(RAW.decode(public).unwrap().len(), public_len);
        let server = Server::new(EncryptionConfig::parse_server(dec).unwrap().unwrap()).unwrap();
        let client = Client::new(EncryptionConfig::parse_client(enc).unwrap().unwrap()).unwrap();
        for resumed in [false, true] {
            let (hello, pending) = client.encode_hello().unwrap();
            let (reply, stream) = server.decode_hello(&hello, ()).unwrap();
            assert_eq!(stream.is_resumed(), resumed);
            assert_eq!(
                pending.decode_response(&reply, ()).unwrap().is_resumed(),
                resumed
            );
        }
    }
}
