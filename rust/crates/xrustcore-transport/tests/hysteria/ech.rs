use super::*;
use data_encoding::BASE64;
use xrustcore_dns::wire::{Header, Message, Record, RecordClass, RecordData, RecordType};

fn vector(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u16).to_be_bytes());
    out.extend(bytes);
}

// Generate an ephemeral X25519 ECHConfigList and Xray ECHKeySetList.
fn keys() -> (Vec<u8>, String) {
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).unwrap();
    let public =
        xrustcore_tls::RealityServerConfig::new(String::new(), vec![], secret, vec![]).public_key();
    let mut body = vec![42, 0, 32];
    vector(&mut body, &public);
    vector(&mut body, &[0, 1, 0, 1]);
    body.extend(b"\x20\x0bpublic.test\0\0");
    let mut config = vec![0xfe, 0x0d];
    vector(&mut config, &body);
    let mut list = Vec::new();
    vector(&mut list, &config);
    let mut keys = Vec::new();
    vector(&mut keys, &secret);
    vector(&mut keys, &config);
    (list, BASE64.encode(&keys))
}

async fn answer(dns: &UdpSocket, list: &[u8], ttl: u32) {
    let mut buf = [0; 1024];
    let (n, peer) = dns.recv_from(&mut buf).await.unwrap();
    let mut message = Message::parse(&buf[..n]).unwrap();
    let q = &message.questions[0];
    assert_eq!(q.name.as_str(), "lookup.test.");
    assert_eq!(q.qtype, RecordType::HTTPS);
    message.header.flags |= Header::RESPONSE;
    let mut data = vec![0, 1, 0, 0, 5];
    vector(&mut data, list);
    message.answers.push(Record {
        name: q.name.clone(),
        class: RecordClass::IN,
        ttl,
        data: RecordData::Https(data),
    });
    dns.send_to(&message.to_bytes().unwrap(), peer)
        .await
        .unwrap();
}

#[tokio::test]
async fn discovery_refreshes_on_redial_and_rejection_never_sends_auth() {
    timeout(LIMIT, async {
        let (server, client) = pair(settings("secret"));
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut tls = tls_config(&client);
        tls.ech_config_list = format!("lookup.test+udp://{}", dns.local_addr().unwrap());
        let mut memory = config(settings("secret"), tls);
        // Even a verifier that accepts the outer certificate must not
        // turn ECH rejection into an ordinary authenticated connection.
        memory.tls.verification = PeerVerification::AllowInsecure;
        let ctx = dial(addr, memory);
        let (list, _) = keys();
        for ttl in [0, 60] {
            let (result, ()) = tokio::join!(registry.dial(ctx.clone()), answer(&dns, &list, ttl));
            let Err(error) = result else {
                panic!("cleartext fallback")
            };
            assert!(
                error.to_string().contains("EncryptedClientHello"),
                "{error}"
            );
        }
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn xray_accepts_configured_and_discovered_ech_over_quic() {
    timeout(LIMIT, check_xray()).await.unwrap();
}

async fn check_xray() {
    use serde_json::json;
    use std::process::Stdio;
    use tokio::process::Command;
    use xrustcore_proto::xray::transport::internet::finalmask::{
        header::custom::{UdpItem, UdpStandaloneConfig},
        noise, salamander,
    };

    let (list, keys) = keys();
    let identity =
        generate_simple_self_signed(vec!["loop.test".into(), "public.test".into()]).unwrap();
    let script = tempfile::Builder::new().suffix(".lua").tempfile().unwrap();
    std::fs::write(
        script.path(),
        "function HandleNoise(plan) plan:Add('noise', 10) end",
    )
    .unwrap();
    let addr = UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = json!({
        "log":{"loglevel":"warning"},
        "inbounds":[{
            "listen":"127.0.0.1","port":addr.port(),"protocol":"tunnel",
            "settings":{"network":"tcp","address":"127.0.0.1","port":echo.local_addr().unwrap().port()},
            "streamSettings":{
                "network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"secret"},
                "finalmask":{"udp":[
                    {"type":"header-custom","settings":{"mode":"standalone",
                        "client":[{"type":"hex","packet":"aabb"}],"server":[{"type":"hex","packet":"ccdd"}]}},
                    {"type":"noise","settings":{"script":script.path()}},
                    {"type":"salamander","settings":{"password":"loopback","packetSize":"512-1200"}}
                ]},
                "tlsSettings":{"alpn":["h3"],"echServerKeys":keys,"certificates":[{
                    "certificate":identity.cert.pem().lines().collect::<Vec<_>>(),
                    "key":identity.signing_key.serialize_pem().lines().collect::<Vec<_>>()
                }]}
            }
        }],
        "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.1"]}]}}]
    });
    let mut go = Command::new(std::env::var_os("XRUSTCORE_GO_XRAY").unwrap())
        .args(["run", "-c", "stdin:"])
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    go.stdin
        .take()
        .unwrap()
        .write_all(cfg.to_string().as_bytes())
        .await
        .unwrap();
    loop {
        assert!(go.try_wait().unwrap().is_none());
        sleep(Duration::from_millis(20)).await;
        match UdpSocket::bind(addr).await {
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => break,
            Err(e) => panic!("{e}"),
        }
    }
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for disable_chrome_parrot in [false, true] {
        for discovery in [false, true] {
            let tls = tls::Config {
                server_name: "loop.test".into(),
                next_protocol: vec!["h2".into()],
                disable_system_root: true,
                certificate: vec![tls::Certificate {
                    certificate: identity.cert.der().to_vec(),
                    usage: tls::certificate::Usage::AuthorityVerify.into(),
                    ..Default::default()
                }],
                ech_config_list: if discovery {
                    format!("lookup.test+udp://{}", dns.local_addr().unwrap())
                } else {
                    BASE64.encode(&list)
                },
                // A present echSockopt gives each profile its own DNS cache.
                ech_socket_settings: discovery.then(Default::default),
                ..Default::default()
            };
            let mut memory = config(settings("secret"), tls);
            memory.finalmask.udp = vec![
                TypedMessage::pack(&UdpStandaloneConfig {
                    client: vec![UdpItem {
                        packet: vec![0xaa, 0xbb],
                        ..Default::default()
                    }],
                    server: vec![UdpItem {
                        packet: vec![0xcc, 0xdd],
                        ..Default::default()
                    }],
                }),
                TypedMessage::pack(&noise::Config {
                    script: script.path().to_str().unwrap().into(),
                    ..Default::default()
                }),
                TypedMessage::pack(&salamander::GeckoConfig {
                    password: "loopback".into(),
                    min_packet_size: 512,
                    max_packet_size: 1200,
                }),
            ];
            memory.quic_params = Some(QuicParams {
                disable_chrome_parrot,
                ..Default::default()
            });
            memory.validate_hysteria_settings().unwrap();
            let registry = TransportRegistry::new();
            let (stream, ()) = tokio::join!(registry.dial(dial(addr, memory.clone())), async {
                if discovery {
                    answer(&dns, &list, 60).await;
                }
            });
            let mut stream = stream.unwrap();
            let info = stream.tls_info().unwrap();
            assert_eq!(info.version, TlsVersion::Tls13);
            assert_eq!(info.alpn, Some(&b"h3"[..]));
            stream.write_all(b"ech").await.unwrap();
            let (mut peer, _) = echo.accept().await.unwrap();
            let mut data = [0; 3];
            peer.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ech");
            peer.write_all(&data).await.unwrap();
            peer.shutdown().await.unwrap();
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ech");
            if !discovery {
                let mut tls = tls_config(&memory);
                tls.server_name = "wrong.test".into();
                memory.security_settings = Some(TypedMessage::pack(&tls));
                assert!(matches!(
                    registry.dial(dial(addr, memory.clone())).await,
                    Err(TransportError::Quic(_))
                ));
                let mut stale = list.clone();
                // Unknown config ID. Only the public name is valid on
                // rejection; this must not complete as ordinary QUIC.
                stale[6] ^= 1;
                tls.ech_config_list = BASE64.encode(&stale);
                memory.security_settings = Some(TypedMessage::pack(&tls));
                let Err(error) = registry.dial(dial(addr, memory)).await else {
                    panic!("ECH downgrade")
                };
                assert!(
                    error
                        .to_string()
                        .contains("ServerRejectedEncryptedClientHello"),
                    "{error}"
                );
            }
        }
    }
    go.kill().await.unwrap();
}
