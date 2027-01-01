use std::{convert::Infallible, io, sync::Mutex};

use bytes::{BufMut, Bytes, BytesMut};
use http::{Request, Response};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use percent_encoding::percent_decode_str;
use serde_json::json;
use tokio::task::JoinSet;
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_proto::xray::{app::proxyman::SenderConfig, transport::internet::tls};

use super::*;
use crate::StreamAddr;

pub(in crate::xdrive) type Reply = Response<UnsyncBoxBody<Bytes, io::Error>>;

pub(in crate::xdrive) fn assert_chrome_fetch(headers: &http::HeaderMap) {
    use xrustcore_util::browser::{chrome_client_hints, chrome_user_agent};

    assert_eq!(headers["user-agent"], chrome_user_agent());
    assert_eq!(headers["sec-ch-ua"], chrome_client_hints());
    assert_eq!(headers["sec-fetch-mode"], "cors");
    assert_eq!(headers["sec-fetch-dest"], "empty");
    assert_eq!(headers["sec-fetch-site"], "same-origin");
    assert_eq!(headers["priority"], "u=1, i");
}

pub(in crate::xdrive) fn reply(code: u16, body: impl Into<Bytes>) -> Reply {
    Response::builder()
        .status(code)
        .body(
            Full::new(body.into())
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

pub(in crate::xdrive) fn param(req: &Request<Bytes>, key: &str) -> Option<String> {
    let (_, value) = req
        .uri()
        .query()?
        .split('&')
        .filter_map(|s| s.split_once('='))
        .find(|(k, _)| *k == key)?;
    Some(
        percent_decode_str(&value.replace('+', " "))
            .decode_utf8()
            .unwrap()
            .into_owned(),
    )
}

// The front is always loopback. A local CA lets the Drive tests exercise
// the production URLs, SNI and authority separation without a URL override.
pub(in crate::xdrive) async fn mock<T: Default + Send + 'static>(
    config: Config,
    secure: bool,
    handle: fn(&mut T, Request<Bytes>) -> Reply,
) -> (Arc<MemoryStreamConfig>, Arc<Mutex<T>>) {
    mock_with_delay(config, secure, handle, |_| Duration::ZERO).await
}

pub(in crate::xdrive) async fn mock_with_delay<T: Default + Send + 'static>(
    config: Config,
    secure: bool,
    handle: fn(&mut T, Request<Bytes>) -> Reply,
    delay: fn(&Request<Bytes>) -> Duration,
) -> (Arc<MemoryStreamConfig>, Arc<Mutex<T>>) {
    let mut server = MemoryStreamConfig::default();
    let mut client = memory(config);
    if secure {
        let pair = rcgen::generate_simple_self_signed(vec![
            "www.googleapis.com".into(),
            "oauth2.googleapis.com".into(),
            "media.test".into(),
            "my-bucket.s3.test".into(),
        ])
        .unwrap();
        server.security_type = SecurityType::Tls;
        server.security_settings = Some(TypedMessage::pack(&tls::Config {
            certificate: vec![tls::Certificate {
                certificate: pair.cert.pem().into_bytes(),
                key: pair.signing_key.serialize_pem().into_bytes(),
                ..Default::default()
            }],
            ..Default::default()
        }));
        client.security_type = SecurityType::Tls;
        client.security_settings = Some(TypedMessage::pack(&tls::Config {
            disable_system_root: true,
            next_protocol: vec!["h2".into()],
            certificate: vec![tls::Certificate {
                certificate: pair.cert.der().to_vec(),
                usage: tls::certificate::Usage::AuthorityVerify.into(),
                ..Default::default()
            }],
            ..Default::default()
        }));
    }
    let mut l = TransportRegistry::new()
        .listen(bind(&Arc::new(server)))
        .await
        .unwrap();
    let StreamAddr::Ip(addr) = l.local_addr() else {
        unreachable!()
    };
    client.address = Some(addr.ip().into());
    client.port = xrustcore_net::Port::new(addr.port());
    client.validate_xdrive_settings().unwrap();
    let state = Arc::new(Mutex::new(T::default()));
    let shared = state.clone();
    tokio::spawn(async move {
        while let Ok(socket) = l.accept().await {
            let shared = shared.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let shared = shared.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.unwrap().to_bytes();
                        let req = Request::from_parts(parts, body);
                        let delay = delay(&req);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let response = handle(&mut shared.lock().unwrap(), req);
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
    });
    (Arc::new(client), state)
}

pub(in crate::xdrive) async fn mock_h3<T: Default + Send + 'static>(
    config: Config,
    handle: fn(&mut T, Request<Bytes>) -> Reply,
) -> (Arc<MemoryStreamConfig>, Arc<Mutex<T>>, quinn::Endpoint) {
    let names = ["www.googleapis.com", "oauth2.googleapis.com"];
    let pair = rcgen::generate_simple_self_signed(names.map(str::to_owned).to_vec()).unwrap();
    let server = crate::tls::h3_server(
        tls::Config {
            next_protocol: vec!["h3".into()],
            certificate: vec![tls::Certificate {
                certificate: pair.cert.pem().into_bytes(),
                key: pair.signing_key.serialize_pem().into_bytes(),
                ..Default::default()
            }],
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let mut client = memory(config);
    client.address = Some(addr.ip().into());
    client.port = xrustcore_net::Port::new(addr.port());
    client.security_type = SecurityType::Tls;
    client.security_settings = Some(TypedMessage::pack(&tls::Config {
        disable_system_root: true,
        next_protocol: vec!["h3".into()],
        certificate: vec![tls::Certificate {
            certificate: pair.cert.der().to_vec(),
            usage: tls::certificate::Usage::AuthorityVerify.into(),
            ..Default::default()
        }],
        ..Default::default()
    }));
    let state = Arc::new(Mutex::new(T::default()));
    let shared = state.clone();
    let server = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let shared = shared.clone();
            tokio::spawn(async move {
                let conn = incoming.await.unwrap();
                let mut server =
                    ::h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                        .await
                        .unwrap();
                let mut requests = JoinSet::new();
                loop {
                    tokio::select! {
                        result = server.accept() => match result {
                            Ok(Some(resolver)) => {
                                let shared = shared.clone();
                                requests.spawn(async move {
                                    let (req, mut stream) = resolver.resolve_request().await?;
                                    let mut body = BytesMut::new();
                                    while let Some(chunk) = stream.recv_data().await? {
                                        body.put(chunk);
                                    }
                                    let (parts, _) = req.into_parts();
                                    let response = handle(&mut shared.lock().unwrap(),
                                        Request::from_parts(parts, body.freeze()));
                                    let (parts, mut body) = response.into_parts();
                                    stream.send_response(Response::from_parts(parts, ())).await?;
                                    while let Some(frame) = body.frame().await {
                                        let Ok(frame) = frame else {
                                            stream.stop_stream(::h3::error::Code::H3_INTERNAL_ERROR);
                                            return Ok(());
                                        };
                                        if let Ok(data) = frame.into_data() {
                                            stream.send_data(data).await?;
                                        }
                                    }
                                    stream.finish().await
                                });
                            }
                            _ => break,
                        },
                        Some(result) = requests.join_next(), if !requests.is_empty() => {
                            let _ = result.unwrap();
                        }
                    }
                }
            });
        }
    });
    (Arc::new(client), state, endpoint)
}

#[test]
fn json_build_to_transport_defaults_and_credentials() {
    for (service, secrets, connections) in [
        ("s3", vec!["id", "example", "session"], 1),
        ("Google Drive", vec!["client", "example", "refresh"], 4),
    ] {
        let input = ConfigValue::Json(json!({"outbounds":[{
            "protocol":"vless", "settings":{
                "address":"127.0.0.1", "port":443, "id":"00000000-0000-4000-8000-000000000001",
                "encryption":format!("mlkem768x25519plus.native.0rtt.{}", "A".repeat(43)),
                "multiplex":{"maxInnerConns":8}
            },
            "streamSettings":{"network":"xdrive", "xdriveSettings":{
                "remoteFolder":"folder", "service":service, "secrets":secrets,
                "s3":{"endpoint":"https://s3.test", "bucket":"abc", "region":"auto"}
            }}
        }]}));
        let built = build_config(&input).unwrap();
        let sender: SenderConfig = built.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let memory = MemoryStreamConfig::try_from(sender.stream_settings.unwrap()).unwrap();
        memory.validate_xdrive_settings().unwrap();
        let Some(TransportSettings::Typed(message)) = memory.transport_settings else {
            unreachable!()
        };
        let c: Config = message.unpack().unwrap();
        assert_eq!(c.secrets, secrets);
        assert_eq!(c.remote_folder, "folder");
        assert_eq!(c.xmux.unwrap().max_connections.unwrap().to, connections);
        if service == "s3" {
            let s = c.s3.unwrap();
            assert!(s.path_style);
            assert_eq!(
                (s.endpoint.as_str(), s.region.as_str(), s.bucket.as_str()),
                ("https://s3.test", "auto", "abc")
            );
        } else {
            assert_eq!(c.service, "google-drive");
            assert!(c.s3.is_none());
        }
    }
}
