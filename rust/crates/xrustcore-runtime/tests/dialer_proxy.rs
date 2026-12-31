use std::{future::Future, net::SocketAddr, time::Duration};

use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use xrustcore_config::ConfigValue;
use xrustcore_net::Destination;
use xrustcore_proxy::{ProxyError, Socks5ClientConfig, connect_socks5};
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(10);
const TLS_NAME: &str = "dialer-proxy.runtime.test";

async fn bounded(test: impl Future<Output = ()>) {
    timeout(LIMIT, test).await.unwrap();
}

fn inbound(tag: &str, protocol: &str) -> Value {
    json!({"tag": tag, "protocol": protocol, "listen": "127.0.0.1", "port": 0})
}

async fn start_config(config: Value) -> Runtime {
    let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
    runtime.start().await.unwrap();
    runtime
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn echo(listener: TcpListener, connections: usize) {
    let mut tasks = JoinSet::new();
    for _ in 0..connections {
        let (mut stream, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
            write.shutdown().await.unwrap();
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
}

async fn expect_echo(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    for payload in [b"first exchange".as_slice(), b"second exchange"] {
        stream.write_all(payload).await.unwrap();
        let mut reply = vec![0; payload.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    }
    stream.shutdown().await.unwrap();
}

async fn via_socks(addr: SocketAddr, target: Destination) -> Result<TcpStream, ProxyError> {
    connect_socks5(
        TcpStream::connect(addr).await.unwrap(),
        &Socks5ClientConfig::default(),
        target,
    )
    .await
}

#[tokio::test]
async fn freedom_dialer_proxy_uses_named_outbound() {
    bounded(async {
        let gateway = start_config(json!({
            "inbounds":[inbound("gateway-socks", "socks")],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .await;
        let gateway_addr = gateway.local_addrs()[0].addr;
        let local = start_config(json!({
            "inbounds":[inbound("entry", "socks")],
            "outbounds":[
                {
                    "tag":"outer",
                    "protocol":"freedom",
                    "streamSettings":{"sockopt":{"dialerProxy":"chain"}}
                ,"settings":{"firewall":[{"action":"allow"}]}},
                {
                    "tag":"chain",
                    "protocol":"socks",
                    "settings":{
                        "address":gateway_addr.ip().to_string(),
                        "port":gateway_addr.port()
                    }
                }
            ],
            "routing":{"rules":[{"inboundTag":["entry"],"outboundTag":"outer"}]}
        }))
        .await;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let client = via_socks(local.local_addrs()[0].addr, target.clone())
            .await
            .unwrap();
        tokio::join!(echo(origin, 1), expect_echo(client));

        // Once the chain outbound is gone the physical connection must fail:
        // proving it was redirected through the named outbound, not dialed
        // directly.
        gateway.shutdown().await.unwrap();
        assert!(
            via_socks(local.local_addrs()[0].addr, target)
                .await
                .is_err()
        );
        local.shutdown().await.unwrap();
        TcpListener::bind(gateway_addr).await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn dialer_proxy_runs_below_websocket_tls_transport() {
    bounded(async {
        let gateway = start_config(json!({
            "inbounds":[inbound("gateway-socks", "socks")],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .await;
        let gateway_addr = gateway.local_addrs()[0].addr;
        let cert = generate_simple_self_signed(vec![TLS_NAME.into()]).unwrap();
        let pem = cert
            .cert
            .pem()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let key = cert
            .signing_key
            .serialize_pem()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut upstream_inbound = inbound("upstream", "socks");
        upstream_inbound["streamSettings"] = json!({
            "network":"ws",
            "wsSettings":{"path":"/dialer"},
            "security":"tls",
            "tlsSettings":{"certificates":[{"certificate":pem,"key":key}]}
        });
        let upstream = start_config(json!({
            "inbounds":[upstream_inbound],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .await;
        let remote = upstream.local_addrs().remove(0).addr;
        let local = start_config(json!({
            "dns":{"hosts":{TLS_NAME:"127.0.0.1"}},
            "inbounds":[inbound("entry", "socks")],
            "outbounds":[
                {
                    "tag":"via",
                    "protocol":"socks",
                    "settings":{"address":TLS_NAME,"port":remote.port()},
                    "streamSettings":{
                        "network":"ws",
                        "wsSettings":{"path":"/dialer"},
                        "security":"tls",
                        "tlsSettings":{
                            "disableSystemRoot":true,
                            "certificates":[{"usage":"verify","certificate":pem}]
                        },
                        "sockopt":{
                            "domainStrategy":"ForceIP",
                            "dialerProxy":"chain"
                        }
                    }
                },
                {
                    "tag":"chain",
                    "protocol":"socks",
                    "settings":{
                        "address":gateway_addr.ip().to_string(),
                        "port":gateway_addr.port()
                    }
                }
            ],
            "routing":{"rules":[{"inboundTag":["entry"],"outboundTag":"via"}]}
        }))
        .await;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let client = via_socks(local.local_addrs()[0].addr, target)
            .await
            .unwrap();
        tokio::join!(echo(origin, 1), expect_echo(client));
        local.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        gateway.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn dialer_proxy_missing_tag_and_cycle_are_reported() {
    bounded(async {
        let target: Destination = "127.0.0.1:9".parse().unwrap();
        let missing = start_config(json!({
            "outbounds":[{
                "tag":"direct",
                "protocol":"freedom",
                "streamSettings":{"sockopt":{"dialerProxy":"missing"}}
            ,"settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .await;
        let error = missing
            .dial_tcp_outbound("direct", target.clone())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("dialerProxy") && error.contains("missing"),
            "{error}"
        );
        missing.shutdown().await.unwrap();

        let cycle = start_config(json!({
            "outbounds":[
                {
                    "tag":"a",
                    "protocol":"freedom",
                    "streamSettings":{"sockopt":{"dialerProxy":"b"}}
                ,"settings":{"firewall":[{"action":"allow"}]}},
                {
                    "tag":"b",
                    "protocol":"freedom",
                    "streamSettings":{"sockopt":{"dialerProxy":"a"}}
                ,"settings":{"firewall":[{"action":"allow"}]}}
            ]
        }))
        .await;
        let error = cycle
            .dial_tcp_outbound("a", target)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("cycle"), "{error}");
        cycle.shutdown().await.unwrap();
    })
    .await;
}
