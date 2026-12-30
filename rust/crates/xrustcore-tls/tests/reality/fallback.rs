use super::{LOCAL, NAME, bounded, configs, exchange, standard_tls, tls_echo};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use xrustcore_tls::{ClientHelloParams, Error, RealityServer, server};
use xrustcore_utls::{Error as UtlsError, record};

#[tokio::test]
async fn ordinary_tls_is_relayed_to_real_tls_dest() {
    bounded(async {
        let (_, mut config) = configs(NAME, false);
        let entry = TcpListener::bind(LOCAL).await.unwrap();
        let dest = TcpListener::bind(LOCAL).await.unwrap();
        config.dest = dest.local_addr().unwrap().to_string();
        let srv = RealityServer::new(config).unwrap();
        let (tls, acceptor) = standard_tls();
        let socket = TcpStream::connect(entry.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = entry.accept().await.unwrap();
        let (_, _, outcome) = tokio::join!(
            async {
                let mut io = tls.connect(NAME.try_into().unwrap(), socket).await.unwrap();
                exchange(&mut io, true).await;
                io.shutdown().await.unwrap();
                io.read_to_end(&mut vec![]).await.unwrap();
            },
            tls_echo(dest, acceptor),
            srv.accept_tcp(peer)
        );
        assert!(matches!(outcome, Err(Error::Fallback(_))));
    })
    .await;
}

#[tokio::test]
async fn replay_exact_prefix_and_proxy_header_on_auth_failure() {
    bounded(async {
        for xver in 0..=2 {
            let (mut client, mut config) = configs(NAME, false);
            client.short_id[0] ^= 1;
            let entry = TcpListener::bind(LOCAL).await.unwrap();
            let dest = TcpListener::bind(LOCAL).await.unwrap();
            config.dest = dest.local_addr().unwrap().to_string();
            config.xver = xver;
            config.max_time_diff = 0;
            let srv = RealityServer::new(config).unwrap();
            let sealed = client
                .seal(
                    ClientHelloParams::new(client.spec().unwrap(), NAME).unwrap(),
                    1,
                )
                .unwrap();
            let mut bytes = record(&sealed.raw).unwrap();
            bytes.extend_from_slice(b"\x14\x03\x03\0\x01\x01trailing data");
            let local = entry.local_addr().unwrap();
            let mut socket = TcpStream::connect(local).await.unwrap();
            let remote = socket.local_addr().unwrap();
            let (peer, _) = entry.accept().await.unwrap();
            let header = match xver {
                1 => format!(
                    "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
                    remote.port(),
                    local.port()
                )
                .into_bytes(),
                2 => {
                    let mut v =
                        b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x01\x7f\0\0\x01".to_vec();
                    v.extend(remote.port().to_be_bytes());
                    v.extend(local.port().to_be_bytes());
                    v
                }
                _ => Vec::new(),
            };
            let (_, _, result) = tokio::join!(
                async {
                    socket.write_all(&bytes).await.unwrap();
                    socket.shutdown().await.unwrap();
                    let mut echoed = vec![];
                    socket.read_to_end(&mut echoed).await.unwrap();
                    assert_eq!(echoed, bytes);
                },
                async {
                    let (mut target, _) = dest.accept().await.unwrap();
                    let mut data = vec![];
                    target.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data.strip_prefix(&header[..]), Some(&bytes[..]));
                    target.write_all(&data[header.len()..]).await.unwrap();
                    target.shutdown().await.unwrap();
                },
                srv.accept_tcp(peer)
            );
            assert!(matches!(result, Err(Error::Fallback(UtlsError::ShortId))));
        }
    })
    .await;
}

#[tokio::test]
async fn malformed_or_unauthorized_input_reaches_dest_without_modification() {
    bounded(async {
        let dest = TcpListener::bind(LOCAL).await.unwrap();
        let (cfg, mut sc) = configs(NAME, false);
        sc.dest = dest.local_addr().unwrap().to_string();
        let params = ClientHelloParams::new(cfg.spec().unwrap(), NAME).unwrap();
        let raw = cfg.seal(params, 1).unwrap().raw;
        let mut split = vec![];
        for part in raw.chunks(31) {
            split.extend([22, 3, 1, 0, part.len() as u8]);
            split.extend_from_slice(part);
        }
        let mut bad_sid = record(&raw).unwrap();
        bad_sid[44] ^= 0x80;
        for (i, request) in [
            split,
            record(&raw).unwrap(),
            record(&raw).unwrap(),
            bad_sid,
            vec![22, 3, 1, 0xff, 0xff],
            vec![22, 3, 1, 0, 7, 1, 0],
            vec![22, 3],
            vec![b'x'],
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        ]
        .into_iter()
        .enumerate()
        {
            let mut config = configs(NAME, false).1;
            config.dest = sc.dest.clone();
            match i {
                1 => config.min_client_ver = Some([255, 0, 0]),
                2 => config.server_names = vec!["other.test".into()],
                _ => {}
            }
            let srv = RealityServer::new(config).unwrap();
            let (mut client, incoming) = tokio::io::duplex(128);
            let (_, _, outcome) = tokio::join!(
                async {
                    client.write_all(&request).await.unwrap();
                    client.shutdown().await.unwrap();
                    let mut reply = vec![];
                    client.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(request, reply);
                },
                async {
                    let (mut target, _) = dest.accept().await.unwrap();
                    let (mut rx, mut tx) = target.split();
                    tokio::io::copy(&mut rx, &mut tx).await.unwrap();
                },
                server(incoming, &srv)
            );
            let Err(Error::Fallback(reason)) = outcome else {
                panic!("no Dest relay")
            };
            match i {
                0 => assert_eq!(reason, UtlsError::Time),
                1 => assert_eq!(reason, UtlsError::Version),
                2 => assert_eq!(reason, UtlsError::ServerName),
                3 => assert_eq!(reason, UtlsError::Authentication),
                _ => assert!(matches!(reason, UtlsError::Hello(_))),
            }
        }
    })
    .await;
}

#[tokio::test]
async fn dest_failure_is_distinct_from_completed_relay() {
    let (_, mut sc) = configs(NAME, false);
    sc.dest = "127.0.0.1:0".into();
    let srv = RealityServer::new(sc).unwrap();
    let (mut a, b) = tokio::io::duplex(1);
    a.write_all(b"x").await.unwrap();
    assert!(matches!(server(b, &srv).await, Err(Error::Dest(_))));
}
