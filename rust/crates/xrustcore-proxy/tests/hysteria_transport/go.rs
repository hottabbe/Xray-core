//! Optional interop with the Xray executable built from this checkout.

use std::{
    fmt::Write,
    process::{Child, Command, Stdio},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::sleep,
};

use super::*;

struct Xray(Child);

impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn launch(config: Value) -> Xray {
    let exe = std::env::var_os("XRUSTCORE_GO_XRAY").expect("set XRUSTCORE_GO_XRAY");
    let mut go = Xray(
        Command::new(exe)
            .args(["run", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    serde_json::to_writer(go.0.stdin.take().unwrap(), &config).unwrap();
    go
}

const TCP_SIZE: usize = 32769;
const UDP_SIZE: usize = 3501;

async fn echo(listener: TcpListener) {
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut buf = vec![0; TCP_SIZE];
    peer.read_exact(&mut buf).await.unwrap();
    peer.write_all(&buf).await.unwrap();
    peer.shutdown().await.unwrap();
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    let body: Vec<_> = (0..TCP_SIZE).map(|i| (i % 251) as u8).collect();
    stream.write_all(&body).await.unwrap();
    let mut reply = vec![0; TCP_SIZE];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(body, reply);
    stream.shutdown().await.unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn rust_client_go_server_tcp_and_fragmented_udp() {
    timeout(WAIT, async {
        let pair = Identity::new();
        let addr = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let mut go = launch(json!({
            "log": {"loglevel":"warning"},
            "inbounds": [{
                "listen":"127.0.0.1", "port":addr.port(), "protocol":"hysteria",
                "settings":{"version":2, "clients":[{"auth":AUTH}]},
                "streamSettings":{
                    "network":"hysteria", "security":"tls", "hysteriaSettings":{"version":2},
                    "tlsSettings":{"alpn":["h3"], "certificates":[{
                        "certificate":pair.cert.pem().lines().collect::<Vec<_>>(),
                        "key":pair.key.serialize_pem().lines().collect::<Vec<_>>()
                    }]}
                }
            }],
            "outbounds":[{"protocol":"freedom","settings":{
                "firewall":[{"action":"allow", "ip":["127.0.0.1"]}]
            }}]
        }));
        let registry = TransportRegistry::new();
        let mut ctx = pair.dial(addr, AUTH);
        ctx.timeout = Duration::from_secs(2);
        let stream = loop {
            assert!(go.0.try_wait().unwrap().is_none());
            sleep(Duration::from_millis(40)).await;
            match registry.dial(ctx.clone()).await {
                Ok(stream) => break stream,
                Err(TransportError::TimedOut(_) | TransportError::Io(_)) => continue,
                Err(error) => panic!("Go server: {error}"),
            }
        };
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = tcp.local_addr().unwrap().to_string().parse().unwrap();
        let client = connect_hysteria(stream, &HysteriaClientConfig::default(), target)
            .await
            .unwrap();
        tokio::join!(exchange(client), echo(tcp));

        ctx.hysteria_datagram = true;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client =
            connect_hysteria_udp(registry.dial(ctx).await.unwrap(), udp_destination(&udp)).unwrap();
        let data: Vec<_> = (0..UDP_SIZE).map(|i| (i % 241) as u8).collect();
        client.send(&data).await.unwrap();
        udp_echo(&udp, 1).await;
        let mut buf = [0; 8192];
        let (size, from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, udp_destination(&udp));
        assert_eq!(&buf[..size], data);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_client_rust_server_tcp_and_fragmented_udp() {
    timeout(WAIT, async {
        let pair = Identity::new();
        let mut pin = String::new();
        for byte in Sha256::digest(pair.cert.der()) {
            write!(pin, "{byte:02x}").unwrap();
        }
        let config = HysteriaServerConfig::new([HysteriaUser::new(AUTH).unwrap()]);
        let mut listener = pair.listen(&config).await;
        let addr = ip(listener.local_addr());
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp_in = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let udp_in = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let mut go = launch(json!({
            "log":{"loglevel":"warning"},
            "inbounds":[
                {"listen":"127.0.0.1","port":tcp_in.port(),"protocol":"tunnel",
                 "settings":{"network":"tcp","address":"127.0.0.1","port":tcp.local_addr().unwrap().port()}},
                {"listen":"127.0.0.1","port":udp_in.port(),"protocol":"tunnel",
                 "settings":{"network":"udp","address":"127.0.0.1","port":udp.local_addr().unwrap().port()}}
            ],
            "outbounds":[{
                "protocol":"hysteria", "settings":{"version":2, "address":"127.0.0.1", "port":addr.port()},
                "streamSettings":{
                    "network":"hysteria", "security":"tls", "hysteriaSettings":{"version":2,"auth":AUTH},
                    "tlsSettings":{"serverName":HOST, "alpn":["h3"], "pinnedPeerCertSha256":pin}
                }
            }]
        }));
        let stream = loop {
            assert!(go.0.try_wait().unwrap().is_none());
            if let Ok(stream) = TcpStream::connect(tcp_in).await {
                break stream;
            }
            sleep(Duration::from_millis(20)).await;
        };
        tokio::join!(exchange(stream), echo(tcp), async {
            tcp_proxy(listener.accept().await.unwrap(), &config).await;
        });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let data: Vec<_> = (0..UDP_SIZE).map(|i| (i % 239) as u8).collect();
        client.send_to(&data, udp_in).await.unwrap();
        let packets = listener.accept().await.unwrap();
        let (result, (), ()) = tokio::join!(
            handle_hysteria_udp(packets, &DirectUdpConnector, &config),
            udp_echo(&udp, 1),
            async {
                let mut buf = [0; 8192];
                let (size, source) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, udp_in);
                assert_eq!(&buf[..size], data);
            },
        );
        result.unwrap();
        listener.close().await;
    }).await.unwrap();
}
