use super::*;
use xrustcore_proto::xray::proxy::vless;

const RECONNECT_LIMIT: Duration = Duration::from_secs(12);

fn portal(tag: &str, id: &str, port: u16) -> Value {
    let mut handler = inbound(tag, "vless");
    handler["port"] = json!(port);
    handler["settings"]["clients"] = json!([{"id": id, "reverse": {"tag": tag}}]);
    handler
}

fn external(tag: &str, target: SocketAddr) -> Value {
    let mut handler = inbound(tag, "dokodemo-door");
    handler["settings"] = json!({
        "address": target.ip().to_string(), "port": target.port(), "network": "tcp"
    });
    handler
}

fn public_config(target: SocketAddr, portal_port: u16) -> Value {
    json!({
        "inbounds": [external("external", target), portal("portal", ID, portal_port)],
        "outbounds": [{"protocol": "blackhole"}],
        "routing": {"rules": [{"inboundTag": ["external"], "outboundTag": "portal"}]}
    })
}

fn worker(server: SocketAddr, id: &str, bridge: &str) -> Value {
    json!({
        "tag": bridge, "protocol": "vless",
        "settings": {
            "address": server.ip().to_string(), "port": server.port(),
            "id": id, "encryption": "none", "reverse": {"tag": bridge}
        }
    })
}

fn direct() -> Value {
    json!({"tag": "local", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}})
}

fn worker_config(server: SocketAddr) -> Value {
    json!({
        "outbounds": [{"protocol": "blackhole"}, direct(), worker(server, ID, "bridge")],
        "routing": {"rules": [{"inboundTag": ["bridge"], "outboundTag": "local"}]}
    })
}

fn bound(runtime: &Runtime, tag: &str) -> SocketAddr {
    runtime
        .local_addrs()
        .into_iter()
        .find(|entry| entry.tag == tag)
        .unwrap()
        .addr
}

async fn start(config: Value) -> Runtime {
    let runtime = runtime(config);
    timeout(LIMIT, runtime.start()).await.unwrap().unwrap();
    runtime
}

async fn stop(runtime: &Runtime) {
    timeout(LIMIT, runtime.shutdown()).await.unwrap().unwrap();
}

async fn spawn_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = listener().await;
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                connection = listener.accept() => {
                    let (socket, _) = connection.unwrap();
                    connections.spawn(async move {
                        let (mut reader, mut writer) = socket.into_split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    });
                }
                Some(_) = connections.join_next() => {}
            }
        }
    });
    (addr, task)
}

async fn exchange(addr: SocketAddr, payload: &[u8]) -> std::io::Result<TcpStream> {
    let mut socket = TcpStream::connect(addr).await?;
    let (mut reader, mut writer) = socket.split();
    let mut received = vec![0; payload.len()];
    tokio::try_join!(writer.write_all(payload), reader.read_exact(&mut received))?;
    assert_eq!(received, payload);
    Ok(socket)
}

async fn wait_for_worker(addr: SocketAddr, payload: &[u8]) {
    timeout(RECONNECT_LIMIT, async {
        loop {
            if matches!(
                timeout(Duration::from_millis(700), exchange(addr, payload)).await,
                Ok(Ok(_))
            ) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("reverse worker did not become ready");
}

async fn rejected(addr: SocketAddr) {
    timeout(LIMIT, async {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        let _ = socket.write_all(b"request").await;
        match socket.read_u8().await {
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) => {}
            result => panic!("reverse request should have been rejected: {result:?}"),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn go_scenario_concurrent_large_streams_and_end() {
    let (target, echo) = spawn_echo().await;
    let public = start(public_config(target, 0)).await;
    let external = bound(&public, "external");
    rejected(external).await;
    let intranet = start(worker_config(bound(&public, "portal"))).await;
    wait_for_worker(external, b"ready").await;
    timeout(LIMIT, async {
        let mut sessions = JoinSet::new();
        for value in 0..4 {
            sessions.spawn(async move {
                let mut socket = exchange(external, &vec![value; 512 * 1024]).await.unwrap();
                socket.shutdown().await.unwrap();
                // Reverse mux End terminates the logical session, including downlink.
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            });
        }
        while let Some(result) = sessions.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    let mut active = exchange(external, b"still open").await.unwrap();
    stop(&intranet).await;
    assert_eq!(
        timeout(LIMIT, active.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    rejected(external).await;
    stop(&public).await;
    TcpListener::bind(external).await.unwrap();
    echo.abort();
}

#[tokio::test]
async fn reconnects_after_public_and_worker_restart() {
    let (target, echo) = spawn_echo().await;
    let public = start(public_config(target, 0)).await;
    let carrier = bound(&public, "portal");
    let config = worker_config(carrier);
    let intranet = start(config.clone()).await;
    wait_for_worker(bound(&public, "external"), b"first").await;
    stop(&public).await;
    let public = start(public_config(target, carrier.port())).await;
    let external = bound(&public, "external");
    wait_for_worker(external, b"new portal").await;
    stop(&intranet).await;
    rejected(external).await;
    let intranet = start(config).await;
    wait_for_worker(external, b"new worker").await;
    stop(&public).await;
    stop(&intranet).await;
    TcpListener::bind(carrier).await.unwrap();
    echo.abort();
}

#[tokio::test]
async fn routes_distinct_portals_and_inspects_logical_uplink() {
    let (target, echo) = spawn_echo().await;
    let dead = listener().await;
    let unreachable = dead.local_addr().unwrap();
    drop(dead);
    let mut shared_listener = portal("second-web-carrier", ID, 0);
    shared_listener["settings"]["clients"][0]["reverse"]["tag"] = json!("web-portal");
    let public = start(json!({
        "inbounds": [
            external("web", target), external("bad", unreachable), external("other", target),
            portal("web-portal", ID, 0), shared_listener, portal("other-portal", OTHER_ID, 0)
        ],
        "outbounds": [{"protocol": "blackhole"}],
        "routing": {"rules": [
            {"inboundTag": ["web", "bad"], "outboundTag": "web-portal"},
            {"inboundTag": ["other"], "outboundTag": "other-portal"}
        ]}
    }))
    .await;
    let web = bound(&public, "web");
    let mut web_worker = worker(bound(&public, "second-web-carrier"), ID, "web-bridge");
    web_worker["settings"]["reverse"]["sniffing"] = json!({
        "enabled": true, "destOverride": ["http"], "routeOnly": true
    });
    let intranet = start(json!({
        "outbounds": [
            {"protocol": "blackhole"}, direct(), web_worker,
            worker(bound(&public, "other-portal"), OTHER_ID, "other-bridge")
        ],
        "routing": {"rules": [{
            "inboundTag": ["web-bridge"], "domain": ["full:private.test"],
            "sourceIP": ["127.0.0.1"], "localPort": web.port().to_string(), "outboundTag": "local"
        }, {
            "inboundTag": ["web-bridge"], "localPort": bound(&public, "bad").port().to_string(),
            "outboundTag": "local"
        }, {
            "inboundTag": ["other-bridge"], "outboundTag": "local"
        }]}
    }))
    .await;
    let http = b"GET / HTTP/1.1\r\nHost: private.test\r\n\r\n";
    wait_for_worker(web, http).await;
    wait_for_worker(bound(&public, "other"), b"other bridge").await;
    rejected(web).await;
    rejected(bound(&public, "bad")).await;
    timeout(LIMIT, exchange(web, http)).await.unwrap().unwrap();
    stop(&intranet).await;
    stop(&public).await;
    echo.abort();
}

#[tokio::test]
async fn carriers_use_tls_and_websocket_transport() {
    let (target, echo) = spawn_echo().await;
    let key = identity();
    for (server_stream, client_stream) in [
        (
            tls_server(&key),
            json!({
                "security": "tls",
                "tlsSettings": {
                    "serverName": NAME, "minVersion": "1.2", "maxVersion": "1.2",
                    "disableSystemRoot": true,
                    "certificates": [{"usage": "verify", "certificate": key.cert.pem().lines().collect::<Vec<_>>()}]
                }
            }),
        ),
        (
            json!({"network": "ws", "wsSettings": {"path": "/reverse"}}),
            json!({"network": "ws", "wsSettings": {"path": "/reverse"}}),
        ),
    ] {
        let mut config = public_config(target, 0);
        config["inbounds"][1]["streamSettings"] = server_stream;
        let public = start(config).await;
        let mut config = worker_config(bound(&public, "portal"));
        config["outbounds"][2]["streamSettings"] = client_stream;
        let intranet = start(config).await;
        wait_for_worker(bound(&public, "external"), b"over transport").await;
        stop(&intranet).await;
        stop(&public).await;
    }
    echo.abort();
}

#[tokio::test]
async fn reverse_freedom_requires_explicit_allow() {
    let listener = listener().await;
    let (target, echo) = spawn_echo().await;
    let mut config = public_config(target, 0);
    config["inbounds"]
        .as_array_mut()
        .unwrap()
        .push(external("blocked", listener.local_addr().unwrap()));
    config["routing"]["rules"][0]["inboundTag"] = json!(["external", "blocked"]);
    let public = start(config).await;
    let mut config = worker_config(bound(&public, "portal"));
    config["outbounds"][0] = json!({"tag": "implicit", "protocol": "freedom"});
    config["routing"]["rules"][0]["port"] = json!(target.port().to_string());
    let intranet = start(config).await;
    wait_for_worker(bound(&public, "external"), b"allowed").await;
    rejected(bound(&public, "blocked")).await;
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    stop(&intranet).await;
    stop(&public).await;
    echo.abort();
}

fn config_error(config: Value, expected: &str) {
    let Err(error) = Runtime::from_config_value(&ConfigValue::Json(config)) else {
        panic!("accepted invalid reverse configuration ({expected})");
    };
    assert!(error.to_string().contains(expected), "{error}");
}

#[test]
fn rejects_invalid_reverse_config_before_bind() {
    let target: SocketAddr = "127.0.0.1:1234".parse().unwrap();
    let public = public_config(target, 0);
    let intranet = worker_config(target);
    for (key, value, expected) in [
        (
            "flow",
            json!("xtls-rprx-vision"),
            "reverse does not support flow",
        ),
        (
            "reverse",
            json!({"tag": "bridge", "interval": 1}),
            "unsupported VLESS reverse field",
        ),
        (
            "reverse",
            json!({"tag": "bridge", "sniffing": {"enabled": true, "typo": true}}),
            "unsupported VLESS reverse sniffing field",
        ),
        (
            "fallbacks",
            json!([{"dest": 8080}]),
            "reverse outbound does not support fallbacks",
        ),
        ("reverse", json!({"tag": ""}), "can't be empty"),
    ] {
        let mut config = intranet.clone();
        config["outbounds"][2]["settings"][key] = value;
        config_error(config, expected);
    }
    let mut config = intranet.clone();
    config["outbounds"][1]["settings"]["reverse"] = json!({"tag": "misplaced"});
    config_error(config, "reverse requires VLESS");
    let mut config = public.clone();
    config["inbounds"][1]["settings"]["clients"][0]["reverse"]["sniffing"] = json!({});
    config_error(config, "can't have \"sniffing\"");
    let mut config = public.clone();
    config["inbounds"][1]["settings"]["fallbacks"] = json!([{"dest": 8080}]);
    config_error(config, "reverse does not support decryption or fallbacks");
    let mut config = public.clone();
    config["outbounds"][0]["tag"] = json!("portal");
    config_error(config, "reverse portal conflicts with outbound");

    let mut config = build_config_with_env(&ConfigValue::Json(intranet))
        .unwrap()
        .config;
    let settings = &mut config.outbound[2].proxy_settings;
    let mut outbound = settings
        .as_ref()
        .unwrap()
        .unpack::<vless::outbound::Config>()
        .unwrap();
    let user = outbound.vnext.as_mut().unwrap().user.as_mut().unwrap();
    let mut account = user
        .account
        .as_ref()
        .unwrap()
        .unpack::<vless::Account>()
        .unwrap();
    account.encryption = "configured-key".into();
    user.account = Some(TypedMessage::pack(&account));
    *settings = Some(TypedMessage::pack(&outbound));
    let Err(error) = Runtime::from_proto(&config) else {
        panic!("accepted encryption on a reverse worker");
    };
    assert!(
        error
            .to_string()
            .contains("reverse does not support encryption"),
        "{error}"
    );
}
