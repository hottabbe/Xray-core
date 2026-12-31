//! XRUSTCORE_GO_XRAY=/path/to/xray cargo test -p xrustcore-runtime --test vless reality::go -- --ignored --nocapture

use std::process::Stdio;

use data_encoding::HEXLOWER;
use rcgen::{CertificateParams, CustomExtension};
use ring::digest::{SHA256, digest};
use tokio::process::{Child, Command};

use super::*;

const WAIT: Duration = Duration::from_secs(30);

async fn xray(config: Value, endpoint: SocketAddr) -> Child {
    let exe = std::env::var_os("XRUSTCORE_GO_XRAY").expect("set XRUSTCORE_GO_XRAY");
    let mut go = Command::new(exe)
        .args(["run", "-c", "stdin:"])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    go.stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .await
        .unwrap();
    loop {
        if let Some(status) = go.try_wait().unwrap() {
            panic!("Go Xray exited: {status}");
        }
        if TcpStream::connect(endpoint).await.is_ok() {
            return go;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn freedom() -> Value {
    json!({"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.1/32"]}]}})
}

fn socks(addr: SocketAddr, out: Value) -> Value {
    json!({
        "inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":addr.port()}],
        "outbounds":[out]
    })
}

/// Go REALITY observes the TLS records of its Target. Use a second inbound
/// of the same process, with room in the leaf for a full ML-DSA-65 proof.
pub(crate) fn target(addr: SocketAddr) -> Value {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![ENTRY.to_owned()]).unwrap();
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 3, 4],
            vec![0; 5000],
        ));
    let cert = params.self_signed(&key).unwrap();
    json!({"protocol":"http","listen":"127.0.0.1","port":addr.port(),
        "streamSettings":{"security":"tls","tlsSettings":{
            "minVersion":"1.3","alpn":["h2","http/1.1"],
            "certificates":[{"certificate":cert.pem().lines().collect::<Vec<_>>(),
                "key":key.serialize_pem().lines().collect::<Vec<_>>()}]
        }}
    })
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn rust_runtime_client_go_vless_server() {
    for network in ["raw", "grpc", "xhttp"] {
        timeout(WAIT, async {
            let port = listener().await;
            let addr = port.local_addr().unwrap();
            let dest = listener().await.local_addr().unwrap();
            let (server, client) = pair(network, dest, network == "raw");
            let mut cfg = incoming(server);
            cfg["inbounds"][0]["port"] = json!(addr.port());
            cfg["inbounds"].as_array_mut().unwrap().push(target(dest));
            cfg["outbounds"][0] = freedom();
            drop(port);
            let mut go = xray(cfg, addr).await;
            let (local, proxy) = local(tunnel(addr, client)).await;
            through_socks(proxy).await;
            local.shutdown().await.unwrap();
            go.kill().await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("Rust → Go {network} timed out"));
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_client_rust_runtime_vless_server() {
    let dest = Target::start().await;
    for network in ["raw", "grpc", "xhttp"] {
        timeout(WAIT, async {
            let (server, client) = pair(network, dest.addr, network == "raw");
            let (remote, addr) = start(incoming(server)).await;
            let proxy = listener().await.local_addr().unwrap();
            let mut go = xray(socks(proxy, tunnel(addr, client)), proxy).await;
            through_socks(proxy).await;
            go.kill().await.unwrap();
            remote.shutdown().await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("Go → Rust {network} timed out"));
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_tls_freedom_verifies_rust_fallback_leaf() {
    timeout(WAIT, async {
        let dest = Target::start().await;
        let (server, _) = pair("raw", dest.addr, false);
        let (remote, addr) = start(incoming(server)).await;
        let proxy = listener().await.local_addr().unwrap();
        let mut out = freedom();
        let pin = digest(&SHA256, dest.key.cert.der());
        out["streamSettings"] = json!({"security":"tls","tlsSettings":{
            "serverName": NAME, "fingerprint":"unsafe",
            "pinnedPeerCertSha256": HEXLOWER.encode(pin.as_ref())
        }});
        let mut go = xray(socks(proxy, out), proxy).await;
        let (stream, reply) = socks_dial(proxy, addr.to_string().parse().unwrap()).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        exchange(stream).await;
        go.kill().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
