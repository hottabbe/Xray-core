use std::net::TcpListener;

use super::Cli;

#[test]
fn route12_probe_uses_the_physical_endpoint_and_prints_a_boolean() {
    let cli = Cli::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let input = br#"{
        "network": "chimera", "security": "tls",
        "tlsSettings": {"serverName": "entry.test", "minVersion": "1.3", "maxVersion": "1.3"},
        "chimeraSettings": {
            "host": "entry.test", "token": "probe", "path": "/test/",
            "route12": {"version": 1, "sni": "entry.test", "direct": "tls13-full",
                        "key": "0707070707070707070707070707070707070707070707070707070707070707",
                        "spkiSha256": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]}
        }
    }"#;
    let peer = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let start = std::time::Instant::now();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    // Fail the real TLS dial, rather than a synthetic HTTP probe.
                    drop(stream);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(start.elapsed() < std::time::Duration::from_secs(8));
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("{error}"),
            }
        }
    });
    assert_eq!(
        cli.stdin(&["probe", "route12", "127.0.0.1", &port, "-"], input),
        "false\n"
    );
    peer.join().unwrap();
    cli.error(&["probe", "route12", "127.0.0.1", "0", "-"], 2, "1..=65535");
    cli.error(
        &["probe", "route12", "127.0.0.1", &port, "missing.json"],
        1,
        "no such file",
    );
}
