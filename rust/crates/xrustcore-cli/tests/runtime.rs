#![cfg(unix)]

use std::{fs, net::SocketAddr, path::Path, process::Stdio, time::Duration};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout},
};
use xrustcore_config::ConfigValue;
use xrustcore_proxy::socks::{Socks5ClientConfig, connect_socks5};
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(8);

fn config(dir: &Path, address: SocketAddr) {
    let value = json!({
        "inbounds":[{"listen":address.ip().to_string(),"port":address.port(),"protocol":"socks"}],
        "outbounds":[{"protocol":"freedom"}]
    });
    fs::write(dir.join("config.json"), value.to_string()).unwrap();
}

fn cli(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xrustcore"));
    command
        .current_dir(dir)
        .env_clear()
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

async fn connect_to_cli(child: &mut Child, address: SocketAddr) -> TcpStream {
    loop {
        if let Ok(stream) = TcpStream::connect(address).await {
            return stream;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "proxy exited before listening"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn run_proxies_tcp_and_shuts_down_on_sigint_and_sigterm() {
    for signal in ["-INT", "-TERM"] {
        timeout(LIMIT, async {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = origin.local_addr().unwrap();
            let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = reserved.local_addr().unwrap();
            let dir = tempfile::tempdir().unwrap();
            config(dir.path(), address);
            drop(reserved);
            let mut child = cli(dir.path())
                .args(["run", "-test=false", "-c", "config.json"])
                .spawn()
                .unwrap();
            let mut client = connect_to_cli(&mut child, address).await;
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            let [high, low] = target.port().to_be_bytes();
            client
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])
                .await
                .unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[..4], [5, 0, 0, 1]);
            let (mut server, _) = origin.accept().await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut bytes = [0; 4];
            server.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            server.write_all(b"pong").await.unwrap();
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"pong");
            assert!(
                Command::new("kill")
                    .arg(signal)
                    .arg(child.id().unwrap().to_string())
                    .status()
                    .await
                    .unwrap()
                    .success()
            );
            assert!(child.wait().await.unwrap().success());
            assert_eq!(client.read(&mut bytes).await.unwrap(), 0);
            assert_eq!(server.read(&mut bytes).await.unwrap(), 0);
            TcpListener::bind(address).await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn run_proxies_vision_over_tls_without_stack_env() {
    const ID: &str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
    const NAME: &str = "vision.test";
    const FLOW: &str = "xtls-rprx-vision";

    timeout(LIMIT, async {
        let identity = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
        let cert = identity.cert.pem();
        let key = identity.signing_key.serialize_pem();
        let remote = Runtime::from_config_value(&ConfigValue::Json(json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": 0, "protocol": "vless",
                "settings": {"decryption": "none", "clients": [{"id": ID, "flow": FLOW}]},
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {"certificates": [{
                        "certificate": cert.lines().collect::<Vec<_>>(),
                        "key": key.lines().collect::<Vec<_>>()
                    }]}
                }
            }],
            "outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
        })))
        .unwrap();
        remote.start().await.unwrap();
        let remote_port = remote.local_addrs()[0].addr.port();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = reserved.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let config = json!({
            "inbounds": [{"listen": "127.0.0.1", "port": address.port(), "protocol": "socks"}],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1", "port": remote_port,
                    "id": ID, "encryption": "none", "flow": FLOW
                },
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": NAME, "fingerprint": "firefox", "disableSystemRoot": true,
                        "certificates": [{"usage": "verify",
                            "certificate": cert.lines().collect::<Vec<_>>()}]
                    }
                }
            }]
        });
        fs::write(dir.path().join("config.json"), config.to_string()).unwrap();

        drop(reserved);
        // cli() clears the Cargo-provided RUST_MIN_STACK from the child.
        let mut child = cli(dir.path())
            .args(["run", "-c", "config.json"])
            .spawn()
            .unwrap();
        let stream = connect_to_cli(&mut child, address).await;
        let mut client = connect_socks5(stream, &Socks5ClientConfig::default(), target)
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let (mut server, _) = origin.accept().await.unwrap();
        let mut bytes = [0; 4];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");
        server.write_all(b"pong").await.unwrap();
        client.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"pong");
        assert!(child.try_wait().unwrap().is_none());
        child.kill().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn run_bind_failure_uses_go_exit_code_and_diagnostic() {
    timeout(LIMIT, async {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        config(dir.path(), occupied.local_addr().unwrap());
        let output = cli(dir.path())
            .args(["run", "-format", "json", "-confdir", "."])
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(23), "{output:?}");
        let message = str::from_utf8(&output.stdout).unwrap();
        assert!(
            message.starts_with("Failed to start:") && message.contains("could not bind"),
            "{message}"
        );
        assert!(output.stderr.is_empty(), "{output:?}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn api_commands_manage_a_live_runtime() {
    timeout(LIMIT, async {
        let directory = tempfile::tempdir().unwrap();
        let runtime = Runtime::from_config_value(&ConfigValue::Json(json!({
            "api":{
                "tag":"api", "listen":"127.0.0.1:0",
                "services":["StatsService","HandlerService","RoutingService","LoggerService","ObservatoryService"]
            },
            "stats":{},
            "policy":{"system":{"statsInboundUplink":true}},
            "observatory":{},
            "inbounds":[{"tag":"proxy","listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{
                "balancers":[{"tag":"pool","selector":["direct"]}],
                "rules":[{"ruleTag":"to-direct","inboundTag":["proxy"],"outboundTag":"direct"}]
            }
        }))).unwrap();
        runtime.start().await.unwrap();
        let address = runtime.api_addrs()[0].to_string();
        let run = |subcommand: &str, flags: &[&str]| {
            let mut command = cli(directory.path());
            command.args(["api", subcommand, "-s", &address]).args(flags);
            command
        };
        for (command, flags, expected) in [
            ("stats", &["-name", "inbound>>>proxy>>>traffic>>>uplink"][..], "inbound>>>proxy>>>traffic>>>uplink"),
            ("statsquery", &["-pattern", ">>>traffic>>>"][..], "inbound>>>proxy>>>traffic>>>uplink"),
            ("statssys", &[][..], "NumGoroutine"),
            ("lsi", &["-isOnlyTags=true"][..], "proxy"),
            ("lso", &[][..], "direct"),
            ("lsrules", &[][..], "to-direct"),
            ("bi", &["-json", "pool"][..], "direct"),
            ("restartlogger", &[][..], "{}"),
            ("observatory", &[][..], "status"),
        ] {
            let output = run(command, flags).output().await.unwrap();
            assert!(output.status.success() && output.stderr.is_empty(), "{command}: {output:?}");
            let stdout = str::from_utf8(&output.stdout).unwrap();
            assert!(stdout.contains(expected), "{command}: {stdout}");
        }
        let mutation = run("rmi", &["proxy"]).output().await.unwrap();
        assert!(mutation.status.success(), "{mutation:?}");
        assert!(runtime.local_addrs().is_empty());
        let mutation = run("rmi", &["proxy"]).output().await.unwrap();
        assert_eq!(mutation.status.code(), Some(1), "{mutation:?}");
        assert!(str::from_utf8(&mutation.stderr).unwrap().contains("Unknown"), "{mutation:?}");
        runtime.shutdown().await.unwrap();
        let refused = run("statssys", &[]).output().await.unwrap();
        assert_eq!(refused.status.code(), Some(1));
        assert!(str::from_utf8(&refused.stderr).unwrap().contains("failed to dial"));
    }).await.unwrap();
}
