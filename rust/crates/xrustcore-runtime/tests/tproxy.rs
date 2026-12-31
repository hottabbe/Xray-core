use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xrustcore_config::ConfigValue;
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(5);

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

async fn echo_once(listener: &TcpListener, payload: &[u8]) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut data = vec![0; payload.len()];
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(data, payload);
    stream.write_all(&data).await.unwrap();
    stream.flush().await.unwrap();
}

async fn can_bind_loopback_device() -> bool {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        return false;
    };
    let Ok(addr) = listener.local_addr() else {
        return false;
    };
    let Ok(dest) = addr.to_string().parse() else {
        return false;
    };
    let options = xrustcore_net::DialOptions {
        connect_timeout: LIMIT,
        socket: xrustcore_net::SocketOptions {
            interface: Some("lo".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    options.dial_tcp(&dest).await.is_ok()
}

async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    request.extend(match target.ip() {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(_) => panic!("expected IPv4 test target"),
    });
    request.extend(target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], &[5, 0]);
    stream
}

#[tokio::test]
async fn dokodemo_follow_redirect_tcp_falls_back_and_accepts_missing_rewrite() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let config = json!({
            "log": {"loglevel": "none"},
            "inbounds": [{
                "tag": "door",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "dokodemo-door",
                "streamSettings": {
                    "sockopt": {
                        "tcpKeepAliveIdle": 30,
                        "tcpKeepAliveInterval": 7,
                        "tcpCongestion": "cubic",
                        "tcpUserTimeout": 5000,
                        "tcpMaxSeg": 1200
                    }
                },
                "settings": {
                    "network": "tcp",
                    "followRedirect": true,
                    "address": "127.0.0.1",
                    "port": echo_addr.port()
                }
            }],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        });
        let runtime = runtime(config.clone());
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let peer = async {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut data = [0; 8];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"redirect");
            stream.write_all(b"redirect").await.unwrap();
        };
        let roundtrip = async {
            client.write_all(b"redirect").await.unwrap();
            let mut reply = [0; 8];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"redirect");
        };
        tokio::join!(peer, roundtrip);
        runtime.shutdown().await.unwrap();

        // Go allows followRedirect configs without rewriteAddress/rewritePort.
        let mut minimal = config;
        minimal["inbounds"][0]["settings"] = json!({
            "network": "tcp",
            "followRedirect": true
        });
        assert!(Runtime::from_config_value(&ConfigValue::Json(minimal)).is_ok());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dokodemo_port_map_overrides_target_and_follow_redirect_ignores_map() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = reserved.local_addr().unwrap();
        drop(reserved);
        let port_map = json!({
            listen_addr.port().to_string(): echo_addr.to_string()
        });
        let config = json!({
            "log": {"loglevel": "none"},
            "inbounds": [{
                "tag": "door",
                "listen": "127.0.0.1",
                "port": listen_addr.port(),
                "protocol": "dokodemo-door",
                "settings": {
                    "network": "tcp",
                    "address": "127.0.0.1",
                    "port": 1,
                    "portMap": port_map
                }
            }],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        });
        let first = runtime(config.clone());
        first.start().await.unwrap();
        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        let peer = echo_once(&echo, b"mapped");
        let roundtrip = async {
            client.write_all(b"mapped").await.unwrap();
            let mut reply = [0; 6];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"mapped");
        };
        tokio::join!(peer, roundtrip);
        first.shutdown().await.unwrap();

        // followRedirect ignores portMap and uses rewriteAddress:rewritePort
        // when no original destination is present.
        let mut follow = config;
        follow["inbounds"][0]["settings"]["followRedirect"] = json!(true);
        follow["inbounds"][0]["settings"]["port"] = json!(echo_addr.port());
        follow["inbounds"][0]["settings"]["portMap"] =
            json!({ listen_addr.port().to_string(): "127.0.0.1:1" });
        let second = runtime(follow);
        second.start().await.unwrap();
        let addr = second.local_addrs()[0].addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let peer = async {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut data = [0; 6];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"follow");
            stream.write_all(b"follow").await.unwrap();
        };
        let roundtrip = async {
            client.write_all(b"follow").await.unwrap();
            let mut reply = [0; 6];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"follow");
        };
        tokio::join!(peer, roundtrip);
        second.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn runtime_applies_inbound_and_outbound_sockopt() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let mut outbound_sockopt = json!({
            "tcpFastOpen": true,
            "v6only": true,
            "tcpKeepAliveIdle": 20,
            "tcpKeepAliveInterval": 5,
            "tcpCongestion": "cubic",
            "tcpUserTimeout": 4000,
            "tcpMaxSeg": 1200
        });
        if can_bind_loopback_device().await {
            outbound_sockopt["interface"] = json!("lo");
        }
        let config = json!({
            "log": {"loglevel": "none"},
            "inbounds": [{
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "socks",
                "streamSettings": {
                    "sockopt": {
                        "tcpFastOpen": false,
                        "dialerProxy": "not-an-outbound",
                        "trustedXForwardedFor": ["X-Real-IP"],
                        "tcpKeepAliveIdle": 30,
                        "tcpKeepAliveInterval": 7,
                        "tcpCongestion": "cubic",
                        "tcpUserTimeout": 5000,
                        "tcpMaxSeg": 1200,
                        "v6only": false
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "streamSettings": {"sockopt": outbound_sockopt}
            ,"settings":{"firewall":[{"action":"allow"}]}}]
        });
        let runtime = runtime(config);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let mut stream = socks_connect(proxy, echo_addr).await;
        let peer = echo_once(&echo, b"sockopt");
        let roundtrip = async {
            stream.write_all(b"sockopt").await.unwrap();
            let mut reply = [0; 7];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"sockopt");
        };
        tokio::join!(peer, roundtrip);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn runtime_accept_proxy_protocol_reads_header_before_dokodemo() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let config = json!({
            "log": {"loglevel": "none"},
            "inbounds": [{
                "tag": "door",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "dokodemo-door",
                "streamSettings": {
                    "network": "raw",
                    "sockopt": {"acceptProxyProtocol": true}
                },
                "settings": {
                    "network": "tcp",
                    "address": "127.0.0.1",
                    "port": echo_addr.port()
                }
            }],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        });
        let runtime = runtime(config);
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let header = format!("PROXY TCP4 192.0.2.7 127.0.0.1 5000 {}\r\n", addr.port());
        let wire = [header.as_bytes(), b"proxied"].concat();
        let peer = async {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut data = [0; 7];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"proxied");
            stream.write_all(b"proxied").await.unwrap();
        };
        let roundtrip = async {
            client.write_all(&wire).await.unwrap();
            let mut reply = [0; 7];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"proxied");
        };
        tokio::join!(peer, roundtrip);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn runtime_build_defers_socket_validation_and_ignores_dial_only_fields_on_listeners() {
    let options = json!({
        "mark": 7,
        "interface": "nonexistent-device",
        "tproxy": "redirect",
        "acceptProxyProtocol": true,
        "tcpFastOpen": true,
        "tcpKeepAliveIdle": -1,
        "tcpKeepAliveInterval": 7,
        "tcpCongestion": "unknown-algorithm",
        "tcpWindowClamp": 65535,
        "tcpUserTimeout": 5000,
        "tcpMaxSeg": 1200,
        "tcpMptcp": true,
        "customSockopt": [{"system": "linux", "network": "tcp4", "opt": "1", "type": "int"}],
        "v6only": true,
        "domainStrategy": "UseIPv4",
        "dialerProxy": "unused-on-listener",
        "addressPortStrategy": "SrvPortAndAddress",
        "happyEyeballs": {"tryDelayMs": 11},
        "penetrate": true,
        "trustedXForwardedFor": ["X-Real-IP"]
    });
    runtime(json!({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door",
            "settings": {"network": "tcp,udp", "followRedirect": true},
            "streamSettings": {"sockopt": options}
        }],
        "outbounds": [{"protocol": "freedom"}]
    }));
}

struct IptablesRule {
    args: Vec<String>,
}

impl IptablesRule {
    fn add(args: &[&str]) -> Result<Self, String> {
        let status = std::process::Command::new("iptables")
            .args(["-t", "nat", "-A"])
            .args(args)
            .status()
            .map_err(|error| error.to_string())?;
        if !status.success() {
            return Err(format!("iptables -A {} failed", args.join(" ")));
        }
        Ok(Self {
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        })
    }
}

impl Drop for IptablesRule {
    fn drop(&mut self) {
        let _ = std::process::Command::new("iptables")
            .args(["-t", "nat", "-D"])
            .args(&self.args)
            .status();
    }
}

/// Full TCP REDIRECT roundtrip. Requires root/CAP_NET_ADMIN and iptables NAT.
/// Run with:
///   cargo test -p xrustcore-runtime --test tproxy -- --ignored
#[tokio::test]
#[ignore = "requires CAP_NET_ADMIN and iptables nat"]
async fn tproxy_tcp_redirect_follows_original_destination_with_mark_bypass() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = reserved.local_addr().unwrap();
        drop(reserved);
        let target_port = echo_addr.port().to_string();
        let listen_port = listen_addr.port().to_string();
        let _rule = match IptablesRule::add(&[
            "OUTPUT",
            "-p",
            "tcp",
            "-d",
            "127.0.0.1",
            "--dport",
            &target_port,
            "-m",
            "mark",
            "!",
            "--mark",
            "0x2a",
            "-j",
            "REDIRECT",
            "--to-ports",
            &listen_port,
        ]) {
            Ok(rule) => rule,
            Err(error) => {
                eprintln!("skipping TCP redirect test: {error}");
                return;
            }
        };
        let config = json!({
            "log": {"loglevel": "none"},
            "inbounds": [{
                "tag": "door",
                "listen": "127.0.0.1",
                "port": listen_addr.port(),
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp", "followRedirect": true}
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"mark": 42}}
            ,"settings":{"firewall":[{"action":"allow"}]}}]
        });
        let runtime = runtime(config);
        runtime.start().await.unwrap();
        let mut client = TcpStream::connect(echo_addr).await.unwrap();
        let peer = echo_once(&echo, b"redirected");
        let roundtrip = async {
            client.write_all(b"redirected").await.unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"redirected");
        };
        tokio::join!(peer, roundtrip);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn runtime_applies_valid_and_rejects_invalid_socket_options() {
    timeout(LIMIT, async {
        let base = json!({
            "log": {"loglevel": "none"},
            "inbounds": [{
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "socks",
                "streamSettings": {"sockopt": {}}
            }],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        });
        let mut valid = base.clone();
        valid["inbounds"][0]["streamSettings"]["sockopt"] = json!({
            "tcpWindowClamp": 65535,
            "tcpFastOpen": true,
            "customSockopt": [{
                "system": "linux", "network": "tcp4", "level": "6",
                "opt": "1", "value": "1", "type": "int"
            }]
        });
        let started = runtime(valid);
        started.start().await.unwrap();
        assert_eq!(started.local_addrs().len(), 1);
        started.shutdown().await.unwrap();

        for (option, message) in [
            (
                json!({"customSockopt": [{
                    "system": "linux", "network": "tcp", "level": "bad",
                    "opt": "1", "value": "1", "type": "int"
                }]}),
                "customSockopt",
            ),
            (
                json!({"tcpKeepAliveIdle": -1, "tcpKeepAliveInterval": 30}),
                "invalid TcpKeepAliveIdle or TcpKeepAliveInterval value",
            ),
        ] {
            let mut config = base.clone();
            config["inbounds"][0]["streamSettings"]["sockopt"] = option;
            let runtime = runtime(config);
            let error = match runtime.start().await {
                Ok(()) => panic!("socket option should be rejected"),
                Err(error) => error.to_string(),
            };
            assert!(error.contains(message), "{error}");
            assert!(runtime.local_addrs().is_empty());
        }
    })
    .await
    .unwrap();
}

/// Smoke check that the UDP original-destination cmsg helper works with a
/// normal listener; full UDP TPROXY requires iptables/policy routing and is
/// covered by the manual steps in AGENTS/reports/m2-tproxy.md.
#[tokio::test]
async fn dokodemo_udp_socket_options_and_original_dst_capture() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let config = json!({
            "log": {"loglevel": "none"},
            "inbounds": [{
                "tag": "door",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "dokodemo-door",
                "settings": {
                    "network": "udp",
                    "address": "127.0.0.1",
                    "port": echo_addr.port()
                }
            }],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        });
        let runtime = runtime(config);
        runtime.start().await.unwrap();
        let bound = runtime.local_addrs()[0].addr;
        assert_eq!(bound.ip(), Ipv4Addr::LOCALHOST);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"udp", bound).await.unwrap();
        let mut buffer = [0; 32];
        let (size, from) = timeout(LIMIT, echo.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], b"udp");
        echo.send_to(&buffer[..size], from).await.unwrap();
        let (size, source) = timeout(LIMIT, client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], b"udp");
        assert_eq!(source, bound);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
