//! M10 Rust microbenchmarks and loopback-independent codec measurements.
//!
//! Usage:
//!   xrustcore-bench [--filter SUBSTR] [--samples N] [--target-ms N]
//!                   [--scale F] [--json PATH] [--text PATH] [--list]

use std::{
    fs,
    future::Future,
    hint::black_box,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    pin::{Pin, pin},
    process::Command,
    task::{Context, Poll, Waker},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_bench::stats::Distribution;
use xrustcore_buf::{MultiBuf, Pool};
use xrustcore_config::{ConfigFormat, LoadOptions, build_config, load_bytes};
use xrustcore_dns::wire::{Header, Message, Name, Record, RecordClass, RecordData, RecordType};
use xrustcore_geodata::{Cidr, Domain, GeoIpMatcher, GeoSiteMatcher, domain::Type};
use xrustcore_mux::{
    FrameMetadata, FrameOption, SessionStatus, decode_frame, decode_metadata, encode_frame,
    xudp::{decode_packet, encode_new},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    http::decode_request as decode_http_request,
    shadowsocks::{AeadStreamWriter, LegacyMethod, derive_key as ss_derive_key},
    shadowsocks_2022::{
        CipherMethod, StreamWriter, decode_client_udp_packet, encode_client_udp_packet,
    },
    socks::{SocksCommand, SocksRequest, decode_request as decode_socks_request},
    trojan::{
        RequestHeader as TrojanHeader, TrojanCommand,
        decode_request_header as decode_trojan_header, decode_udp_packet as decode_trojan_udp,
        encode_request_header as encode_trojan_header, encode_udp_packet as encode_trojan_udp,
        hash_password,
    },
    vless::Uuid as VlessUuid,
    vless::{
        Addons, RequestCommand, RequestHeader, ResponseHeader, VLESS_VERSION, XRV_FLOW,
        decode_request_header, decode_response_header, decode_udp_packet, encode_request_header,
        encode_response_header, encode_udp_packet,
    },
    vmess::{
        ChunkSizeDecoder, ChunkSizeEncoder, RequestCommand as VmessCommand,
        RequestHeader as VmessHeader, RequestOption, SecurityType, ShakeSizeParser, VmessBodyKeys,
        VmessBodyWriter, authenticate, chacha20_poly1305_key, create_auth_id,
        decode_request_header as decode_vmess_request,
        encode_request_header as encode_vmess_request,
    },
};
use xrustcore_route12d::{parse_client_hello as parse_route12_hello, route12_mac};
use xrustcore_router::{Conditions, RouteContext, Router, RouterConfig, RuleConfig};
use xrustcore_transport::{
    chimera::{Route12Config, valid_http_host},
    finalmask::{Sudoku, XdnsDomain, xdns::Domain as XdnsDomainCodec},
};
use xrustcore_tun::{
    icmp::parse_icmp_echo, ip::parse_ip_packet, tcp::parse_tcp_segment, udp::parse_udp_datagram,
};
use xrustcore_util::base64::{STANDARD, URL_SAFE_NO_PAD};
use xrustcore_utls::{
    ClientHelloParams, ClientHelloSpec, build_client_hello, parse_client_hello, record,
};
use xrustcore_wireguard::wire::Message as WireGuardMessage;

use xrustcore_bench::stats::{percentile, sample};

const BENCH_CONFIG_JSON: &str = r#"{
  "log": {"loglevel": "warning"},
  "stats": {},
  "policy": {
    "levels": {
      "0": {"handshake": 4, "connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 2}
    }
  },
  "dns": {
    "servers": ["1.1.1.1", "8.8.8.8"],
    "queryStrategy": "UseIP"
  },
  "inbounds": [
    {
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "port": 1080,
      "protocol": "socks",
      "settings": {"auth": "noauth", "udp": true}
    },
    {
      "tag": "http-in",
      "listen": "127.0.0.1",
      "port": 8080,
      "protocol": "http",
      "settings": {}
    }
  ],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom", "settings": {}},
    {
      "tag": "vless-out",
      "protocol": "vless",
      "settings": {
        "address": "example.com",
        "port": 443,
        "id": "11111111-1111-4111-8111-111111111111",
        "encryption": "none"
      },
      "streamSettings": {"network": "tcp", "security": "tls"}
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "inboundTag": ["http-in"],
        "domain": ["domain:example.com", "full:api.example.org", "keyword:cdn"],
        "outboundTag": "direct"
      },
      {
        "type": "field",
        "ip": ["10.0.0.0/8", "192.168.0.0/16"],
        "outboundTag": "direct"
      },
      {
        "type": "field",
        "port": "443",
        "network": "tcp",
        "outboundTag": "vless-out"
      }
    ]
  }
}"#;

const BENCH_CONFIG_YAML: &str = include_str!("../../../../testdata/configs/local-proxies.yaml");
const BENCH_CONFIG_TOML: &str = include_str!("../../../../testdata/configs/dns-loopback.toml");
const CHROME155_HELLO: &[u8] = include_bytes!("../../xrustcore-utls/tests/go/chrome155.bin");

#[derive(Clone, Debug)]
struct Options {
    filter: Option<String>,
    samples: usize,
    target_ms: u64,
    scale: f64,
    json: Option<PathBuf>,
    text: Option<PathBuf>,
    list: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            filter: None,
            samples: 5,
            target_ms: 25,
            scale: 1.0,
            json: None,
            text: None,
            list: false,
        }
    }
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match arg.as_str() {
            "--filter" => options.filter = Some(value("--filter")?),
            "--samples" => {
                options.samples = value("--samples")?
                    .parse()
                    .map_err(|_| "--samples must be a positive integer")?;
            }
            "--target-ms" => {
                options.target_ms = value("--target-ms")?
                    .parse()
                    .map_err(|_| "--target-ms must be a positive integer")?;
            }
            "--scale" => {
                options.scale = value("--scale")?
                    .parse()
                    .map_err(|_| "--scale must be a positive number")?;
            }
            "--json" => options.json = Some(PathBuf::from(value("--json")?)),
            "--text" => options.text = Some(PathBuf::from(value("--text")?)),
            "--list" => options.list = true,
            "--help" | "-h" => {
                eprintln!(
                    "usage: xrustcore-bench [--filter SUBSTR] [--samples N] [--target-ms N] [--scale F] [--json PATH] [--text PATH]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if options.samples == 0
        || options.target_ms == 0
        || options.scale.is_nan()
        || options.scale <= 0.0
    {
        return Err("samples/target-ms/scale must be positive".into());
    }
    Ok(options)
}

struct BenchOutcome {
    name: String,
    category: &'static str,
    bytes_per_op: Option<u64>,
    iterations: u64,
    samples: Vec<f64>,
    mb_per_sec: Option<f64>,
    note: &'static str,
    rss_before_kb: Option<u64>,
    rss_after_kb: Option<u64>,
    hwm_kb: Option<u64>,
}

fn summarize(samples: &[f64]) -> Distribution {
    Distribution::from_values(samples).expect("at least one sample")
}

fn to_json(outcome: &BenchOutcome) -> Value {
    let dist = summarize(&outcome.samples);
    json!({
        "name": outcome.name,
        "category": outcome.category,
        "bytes_per_op": outcome.bytes_per_op,
        "iterations": outcome.iterations,
        "samples": outcome.samples,
        "ns_per_op": {
            "min": dist.min,
            "median": dist.median,
            "mean": dist.mean,
            "max": dist.max,
        },
        "mb_per_sec": outcome.mb_per_sec,
        "rss_before_kb": outcome.rss_before_kb,
        "rss_after_kb": outcome.rss_after_kb,
        "peak_rss_kb": outcome.hwm_kb,
        "note": outcome.note,
    })
}

struct Runner<'a> {
    options: &'a Options,
    results: Vec<BenchOutcome>,
}

impl Runner<'_> {
    fn run<F>(
        &mut self,
        name: &str,
        category: &'static str,
        bytes: Option<u64>,
        note: &'static str,
        mut op: F,
    ) where
        F: FnMut() -> u64,
    {
        if let Some(filter) = &self.options.filter
            && !name.contains(filter)
        {
            return;
        }
        let warm_start = Instant::now();
        black_box(op());
        let single_ns = warm_start.elapsed().as_nanos().max(1);
        let target_ns = u128::from(self.options.target_ms) * 1_000_000;
        let scaled = (target_ns / single_ns).clamp(1, 2_000_000) as f64 * self.options.scale;
        let iterations = (scaled.round() as u64).clamp(1, 2_000_000);
        let warmup = (iterations / 10).clamp(1, 50_000);
        for _ in 0..warmup {
            black_box(op());
        }
        let before = sample();
        let mut samples = Vec::with_capacity(self.options.samples);
        let mut throughput = Vec::with_capacity(self.options.samples);
        for _ in 0..self.options.samples {
            let started = Instant::now();
            for _ in 0..iterations {
                black_box(op());
            }
            let elapsed = started.elapsed();
            let ns = elapsed.as_secs_f64() * 1e9 / iterations as f64;
            samples.push(ns);
            if let Some(bytes) = bytes {
                throughput.push(bytes as f64 * iterations as f64 / elapsed.as_secs_f64() / 1e6);
            }
        }
        let after = sample();
        let mb_per_sec = if throughput.is_empty() {
            None
        } else {
            Some(percentile(
                &{
                    let mut sorted = throughput;
                    sorted.sort_by(f64::total_cmp);
                    sorted
                },
                50.0,
            ))
        };
        self.results.push(BenchOutcome {
            name: name.to_string(),
            category,
            bytes_per_op: bytes,
            iterations,
            samples,
            mb_per_sec,
            note,
            rss_before_kb: before.rss_kb,
            rss_after_kb: after.rss_kb,
            hwm_kb: after.hwm_kb,
        });
    }
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl AsyncRead for SliceReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let remaining = &self.data[self.pos..];
        let take = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..take]);
        self.pos += take;
        Poll::Ready(Ok(()))
    }
}

struct NullWriter {
    written: usize,
}

impl AsyncWrite for NullWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        black_box(buf);
        self.written += buf.len();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn poll_ready<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut future = pin!(future);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("always-ready future returned Pending"),
    }
}

fn opaque_bytes(bytes: &[u8]) -> &[u8] {
    black_box(bytes)
}

fn observe(bytes: &[u8]) {
    black_box(bytes);
}

fn destination(network: Network, address: Address, port: u16) -> Destination {
    Destination::new(network, address, Port::new(port)).expect("valid destination")
}

fn env_info() -> Value {
    let cpu_model = fs::read_to_string("/proc/cpuinfo").ok().and_then(|text| {
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == "model name").then(|| value.trim().to_string())
        })
    });
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let loadavg = fs::read_to_string("/proc/loadavg")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let online_cpus = fs::read_to_string("/sys/devices/system/cpu/online")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    json!({
        "hostname": hostname,
        "kernel": kernel,
        "cpu_model": cpu_model,
        "online_cpus": online_cpus,
        "affinity_cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "loadavg_start": loadavg,
        "unix_time": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "rustc": Command::new("rustc")
            .arg("--version")
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .unwrap_or_else(|| "unknown".into()),
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
    })
}

fn run_benchmarks(runner: &mut Runner<'_>) {
    // --- buffers ---------------------------------------------------------
    for size in [8192usize, 65536] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let pool = Pool::new(std::num::NonZeroUsize::new(size).expect("nonzero"), 64);
        let mut out = vec![0u8; size];
        runner.run(
            &format!("BufferWriteRead/{size}B"),
            "buf",
            Some(size as u64),
            "Pool get + extend + copy; out buffer preallocated",
            || {
                let mut buf = pool.get().expect("pool");
                buf.extend_from_slice(&payload).expect("fits");
                out.copy_from_slice(buf.as_slice());
                observe(&out);
                u64::from(out[0])
            },
        );
    }

    for size in [8192usize, 65536] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let pool = Pool::new(std::num::NonZeroUsize::new(8192).expect("nonzero"), 64);
        let mut multi = MultiBuf::new();
        for chunk in payload.chunks(8192) {
            let mut part = pool.get().expect("pool");
            part.extend_from_slice(chunk).expect("fits");
            multi.push(part);
        }
        let mut out = vec![0u8; size];
        runner.run(
            &format!("MultiBufferCopy/{size}B"),
            "buf",
            Some(size as u64),
            "contiguous copy out of a persistent MultiBuf",
            || {
                let mut pos = 0usize;
                for slice in multi.iter() {
                    out[pos..pos + slice.len()].copy_from_slice(slice);
                    pos += slice.len();
                }
                observe(&out);
                u64::from(out[0])
            },
        );

        let pool = Pool::new(std::num::NonZeroUsize::new(8192).expect("nonzero"), 64);
        let chunks: Vec<&[u8]> = payload.chunks(8192).collect();
        runner.run(
            &format!("MultiBufferLifecycle/{size}B"),
            "buf",
            Some(size as u64),
            "build MultiBuf from pooled 8 KiB chunks + release",
            || {
                let mut mb = MultiBuf::new();
                for chunk in &chunks {
                    let mut part = pool.get().expect("pool");
                    part.extend_from_slice(chunk).expect("fits");
                    mb.push(part);
                }
                mb.len() as u64
            },
        );

        let payload_for_copy = payload.clone();
        let pool = Pool::new(std::num::NonZeroUsize::new(8192).expect("nonzero"), 64);
        runner.run(
            &format!("BufCopy/{size}B"),
            "buf",
            Some(size as u64),
            "xrustcore_buf::copy with always-ready reader/writer",
            || {
                let mut reader = SliceReader {
                    data: &payload_for_copy,
                    pos: 0,
                };
                let mut writer = NullWriter { written: 0 };
                poll_ready(xrustcore_buf::copy(&mut reader, &mut writer, &pool))
                    .expect("copy succeeds")
            },
        );
    }

    // --- config ----------------------------------------------------------
    runner.run(
        "ConfigLoadJSON",
        "config",
        None,
        "load_bytes JSON + build_config (same representative config as Go)",
        || {
            let value = load_bytes(
                opaque_bytes(BENCH_CONFIG_JSON.as_bytes()),
                ConfigFormat::Json,
                &LoadOptions::default(),
            )
            .expect("valid JSON config");
            let config = build_config(&value).expect("buildable config");
            black_box(&config);
            config.app.len() as u64 + config.inbound.len() as u64
        },
    );
    runner.run(
        "ConfigDecodeJSON",
        "config",
        None,
        "load_bytes JSON parse only (no Build)",
        || {
            let value = load_bytes(
                opaque_bytes(BENCH_CONFIG_JSON.as_bytes()),
                ConfigFormat::Json,
                &LoadOptions::default(),
            )
            .expect("valid JSON config");
            black_box(&value);
            value
                .as_json()
                .map_or(0, |v| v.as_object().map_or(0, |o| o.len()) as u64)
        },
    );
    runner.run(
        "ConfigLoadYAML",
        "config",
        None,
        "load_bytes YAML + build_config (testdata local-proxies.yaml)",
        || {
            let value = load_bytes(
                opaque_bytes(BENCH_CONFIG_YAML.as_bytes()),
                ConfigFormat::Yaml,
                &LoadOptions::default(),
            )
            .expect("valid YAML config");
            let config = build_config(&value).expect("buildable config");
            black_box(&config);
            config.outbound.len() as u64
        },
    );
    runner.run(
        "ConfigLoadTOML",
        "config",
        None,
        "load_bytes TOML + build_config (testdata dns-loopback.toml)",
        || {
            let value = load_bytes(
                opaque_bytes(BENCH_CONFIG_TOML.as_bytes()),
                ConfigFormat::Toml,
                &LoadOptions::default(),
            )
            .expect("valid TOML config");
            let config = build_config(&value).expect("buildable config");
            black_box(&config);
            config.outbound.len() as u64
        },
    );

    // --- VLESS -----------------------------------------------------------
    let uuid = VlessUuid::parse("11111111-1111-4111-8111-111111111111").expect("uuid");
    let domain_dest = destination(Network::Tcp, Address::Domain("www.example.com".into()), 443);
    let ipv4_dest = destination(
        Network::Tcp,
        Address::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        443,
    );
    let udp_dest = destination(Network::Udp, Address::Domain("dns.example.com".into()), 53);
    let cases: [(&str, RequestCommand, Destination, &str); 4] = [
        ("TCPDomain", RequestCommand::Tcp, domain_dest.clone(), ""),
        ("TCPIPv4", RequestCommand::Tcp, ipv4_dest.clone(), ""),
        ("UDPDomain", RequestCommand::Udp, udp_dest.clone(), ""),
        (
            "TCPDomainVision",
            RequestCommand::Tcp,
            domain_dest.clone(),
            XRV_FLOW,
        ),
    ];
    for (label, command, dest, flow) in &cases {
        let header = RequestHeader {
            version: VLESS_VERSION,
            uuid,
            addons: Addons {
                flow: (*flow).to_string(),
                ..Default::default()
            },
            command: *command,
            destination: dest.clone(),
        };
        let mut wire = Vec::with_capacity(128);
        encode_request_header(&header, &mut wire).expect("encode");
        runner.run(
            &format!("VLESS/RequestHeader/{label}/Encode"),
            "proxy",
            None,
            "header addons flow only emitted for xtls-rprx-vision",
            || {
                let mut out = Vec::with_capacity(128);
                encode_request_header(black_box(&header), &mut out).expect("encode");
                observe(&out);
                out.len() as u64
            },
        );
        let wire_bytes = wire.clone();
        runner.run(
            &format!("VLESS/RequestHeader/{label}/Decode"),
            "proxy",
            Some(wire.len() as u64),
            "decode request header (includes UUID validation/address parse)",
            || {
                let (decoded, consumed) =
                    decode_request_header(opaque_bytes(&wire_bytes)).expect("decode");
                observe(decoded.uuid.as_bytes());
                (decoded.uuid.as_bytes()[0] as u64) + consumed as u64
            },
        );
    }
    let response = ResponseHeader {
        version: VLESS_VERSION,
        addons: Addons::default(),
    };
    let mut response_wire = Vec::new();
    encode_response_header(&response, &mut response_wire).expect("encode");
    runner.run("VLESS/ResponseHeader/Encode", "proxy", None, "", || {
        let mut out = Vec::with_capacity(64);
        encode_response_header(black_box(&response), &mut out).expect("encode");
        observe(&out);
        out.len() as u64
    });
    runner.run("VLESS/ResponseHeader/Decode", "proxy", None, "", || {
        let (decoded, consumed) =
            decode_response_header(opaque_bytes(&response_wire), VLESS_VERSION).expect("decode");
        consumed as u64 + decoded.version as u64
    });
    runner.run(
        "VLESS/UUID/ParseString",
        "proxy",
        None,
        "canonical UUID parse",
        || match VlessUuid::parse(black_box("11111111-1111-4111-8111-111111111111")) {
            Ok(value) => {
                observe(value.as_bytes());
                1
            }
            Err(_) => 0,
        },
    );
    runner.run("VLESS/UUID/String", "proxy", None, "", || {
        let rendered = uuid.to_string();
        observe(rendered.as_bytes());
        rendered.len() as u64
    });
    for size in [1200usize, 8190] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        encode_udp_packet(&payload, &mut wire).expect("encode UDP");
        runner.run(
            &format!("VLESS/UDPFraming/Encode/{size}B"),
            "proxy",
            Some(size as u64),
            "2-byte length prefix + payload (Go LengthPacketWriter)",
            || {
                let mut out = Vec::with_capacity(size + 2);
                encode_udp_packet(black_box(&payload), &mut out).expect("encode");
                observe(&out);
                out.len() as u64
            },
        );
        runner.run(
            &format!("VLESS/UDPFraming/Decode/{size}B"),
            "proxy",
            Some(size as u64),
            "decode length-prefixed datagram",
            || {
                let (decoded, consumed) = decode_udp_packet(opaque_bytes(&wire)).expect("decode");
                observe(decoded);
                decoded.len() as u64 + consumed as u64
            },
        );
    }

    // --- VMess -----------------------------------------------------------
    let cmd_key: [u8; 16] = [0x11; 16];
    let auth_id = create_auth_id(&cmd_key, 1_700_000_000, [1, 2, 3, 4]);
    let connection_nonce = [0x22; 8];
    let vmess_header = VmessHeader {
        version: 1,
        body_iv: [0x23; 16],
        body_key: [0x24; 16],
        response_header: 0xab,
        option: RequestOption::from_bits(0x1c),
        security: SecurityType::Aes128Gcm,
        command: VmessCommand::Tcp,
        destination: destination(Network::Tcp, Address::Domain("www.example.com".into()), 443),
    };
    runner.run(
        "VMess/RequestHeaderRoundTrip",
        "proxy",
        None,
        "AEAD encode + decode with fixed keys/AuthID (Go benchmark uses fresh session data)",
        || {
            let mut wire = Vec::with_capacity(256);
            encode_vmess_request(
                black_box(&vmess_header),
                &cmd_key,
                &auth_id,
                &connection_nonce,
                &[],
                &mut wire,
            )
            .expect("encode");
            let (decoded, consumed) =
                decode_vmess_request(opaque_bytes(&wire), &cmd_key).expect("decode");
            observe(&wire);
            wire.len() as u64 + consumed as u64 + decoded.body_key[0] as u64
        },
    );
    for (name, security) in [
        ("AES128GCM", SecurityType::Aes128Gcm),
        ("ChaCha20Poly1305", SecurityType::ChaCha20Poly1305),
    ] {
        for size in [8192usize, 65536] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let keys = VmessBodyKeys::request([0x31; 16], [0x32; 16]);
            let mut writer =
                VmessBodyWriter::new(security, RequestOption::NONE, &keys).expect("writer");
            let chunk_len = writer.max_payload_len();
            let mut nonce_budget = 30_000u32;
            let mut out = Vec::with_capacity(size + 128);
            runner.run(
                &format!("VMess/AEADChunkWrite/{name}/{size}B"),
                "proxy",
                Some(size as u64),
                "write_chunk over the whole buffer split at writer.max_payload_len(); writer reset every 30000 chunks (16-bit nonce)",
                || {
                    out.clear();
                    for chunk in payload.chunks(chunk_len) {
                        if nonce_budget == 0 {
                            writer = VmessBodyWriter::new(security, RequestOption::NONE, &keys)
                                .expect("writer");
                            nonce_budget = 30_000;
                        }
                        writer.write_chunk(chunk, &mut out).expect("chunk");
                        nonce_budget -= 1;
                    }
                    observe(&out);
                    out.len() as u64
                },
            );
        }
    }
    runner.run(
        "VMess/AuthHelpers/Authenticate64B",
        "proxy",
        None,
        "FNV-1a 32-bit over 64 bytes",
        || {
            let data = black_box([7u8; 64]);
            u64::from(authenticate(&data))
        },
    );
    runner.run(
        "VMess/AuthHelpers/GenerateChacha20Poly1305Key",
        "proxy",
        None,
        "",
        || {
            let key = black_box([3u8; 16]);
            u64::from(chacha20_poly1305_key(&key)[0])
        },
    );
    let mut shake_parser = ShakeSizeParser::new(&[5u8; 16]);
    let mut shake_encoded = Vec::with_capacity(2);
    runner.run(
        "VMess/AuthHelpers/ShakeSizeParserRoundTrip",
        "proxy",
        None,
        "",
        || {
            shake_encoded.clear();
            black_box(&mut shake_parser);
            shake_parser.encode(8192, &mut shake_encoded);
            let decoded = ChunkSizeDecoder::decode(&mut shake_parser, opaque_bytes(&shake_encoded))
                .unwrap_or(0);
            u64::from(decoded)
        },
    );

    // --- Trojan / SOCKS / HTTP / Shadowsocks ----------------------------
    let trojan_hash = hash_password("benchmark-password");
    let trojan_header = TrojanHeader::new(
        "benchmark-password",
        TrojanCommand::Tcp,
        destination(Network::Tcp, Address::Domain("www.example.com".into()), 443),
    );
    let mut trojan_wire = Vec::new();
    encode_trojan_header(&trojan_header, &mut trojan_wire).expect("trojan encode");
    runner.run(
        "Trojan/RequestHeader/Decode",
        "proxy",
        Some(trojan_wire.len() as u64),
        "56-byte hex SHA-224 hash + SOCKS address",
        || {
            let (decoded, consumed) =
                decode_trojan_header(opaque_bytes(&trojan_wire), &trojan_hash).expect("decode");
            consumed as u64 + decoded.hash[0] as u64
        },
    );
    let trojan_udp = destination(Network::Udp, Address::Domain("dns.example.com".into()), 53);
    let mut trojan_udp_wire = Vec::new();
    encode_trojan_udp(&trojan_udp, &[9u8; 1200], &mut trojan_udp_wire).expect("udp encode");
    runner.run(
        "Trojan/UDPPacket/Decode",
        "proxy",
        Some(trojan_udp_wire.len() as u64),
        "",
        || {
            let (packet, consumed) =
                decode_trojan_udp(opaque_bytes(&trojan_udp_wire)).expect("decode");
            observe(packet.payload);
            packet.payload.len() as u64 + consumed as u64
        },
    );
    let socks_request = SocksRequest {
        command: SocksCommand::Connect,
        destination: destination(Network::Tcp, Address::Domain("www.example.com".into()), 443),
    };
    let mut socks_wire = Vec::new();
    xrustcore_proxy::socks::encode_request(&socks_request, &mut socks_wire).expect("encode");
    runner.run(
        "SOCKS5/RequestDecode",
        "proxy",
        Some(socks_wire.len() as u64),
        "",
        || {
            let (decoded, consumed) =
                decode_socks_request(opaque_bytes(&socks_wire)).expect("decode");
            consumed as u64 + decoded.destination.port.get() as u64
        },
    );
    let http_wire = b"CONNECT www.example.com:443 HTTP/1.1\r\nHost: www.example.com:443\r\nProxy-Connection: keep-alive\r\n\r\n";
    runner.run(
        "HTTP/RequestDecode",
        "proxy",
        Some(http_wire.len() as u64),
        "",
        || {
            let (decoded, consumed) = decode_http_request(opaque_bytes(http_wire)).expect("decode");
            consumed as u64 + decoded.headers.len() as u64
        },
    );
    let ss_key = ss_derive_key(b"benchmark-password", 16).expect("key");
    let ss_salt = [0x41u8; 16];
    let mut ss_writer =
        AeadStreamWriter::new(LegacyMethod::Aes128Gcm, &ss_key, &ss_salt).expect("writer");
    let ss_payload = vec![0x55u8; 8192];
    runner.run(
        "SS/LegacyChunkSeal/AES128/8192B",
        "proxy",
        Some(8192),
        "one legacy AEAD chunk (allocs into Vec)",
        || {
            let mut out = Vec::with_capacity(8192 + 64);
            ss_writer
                .seal_chunk(black_box(&ss_payload), &mut out)
                .expect("seal");
            observe(&out);
            out.len() as u64
        },
    );
    let ss2022_method = CipherMethod::parse("2022-blake3-aes-128-gcm").expect("method");
    let ss2022_psk = [0x42u8; 16];
    let ss2022_salt = [0x43u8; 16];
    let mut ss2022_writer =
        StreamWriter::new(ss2022_method, &ss2022_psk, &ss2022_salt).expect("writer");
    runner.run(
        "SS2022/StreamChunkSeal/AES128/8192B",
        "proxy",
        Some(8192),
        "one SIP022 chunk (length AEAD + payload AEAD)",
        || {
            let mut out = Vec::with_capacity(8192 + 64);
            ss2022_writer
                .seal_chunk(black_box(&ss_payload), &mut out)
                .expect("seal");
            observe(&out);
            out.len() as u64
        },
    );
    let ss2022_ts = 1_700_000_000u64;
    let mut ss2022_udp = Vec::new();
    encode_client_udp_packet(
        ss2022_method,
        &[ss2022_psk.to_vec()],
        7,
        99,
        ss2022_ts,
        &[],
        &destination(Network::Udp, Address::Domain("dns.example.com".into()), 53),
        &[0x66u8; 1200],
        None,
        &mut ss2022_udp,
    )
    .expect("encode UDP");
    runner.run(
        "SS2022/UDPPacketDecode/AES128",
        "proxy",
        Some(ss2022_udp.len() as u64),
        "timestamp validated against fixed `now`",
        || {
            let decoded = decode_client_udp_packet(
                ss2022_method,
                &ss2022_psk,
                opaque_bytes(&ss2022_udp),
                ss2022_ts as i64,
            )
            .expect("decode");
            observe(&decoded.payload);
            decoded.payload.len() as u64
        },
    );

    // --- mux.cool / XUDP -------------------------------------------------
    let mux_meta = FrameMetadata {
        session_id: 7,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        target: Some(destination(
            Network::Tcp,
            Address::Domain("www.example.com".into()),
            443,
        )),
        global_id: None,
        endpoints: None,
    };
    let mux_payload = vec![0x77u8; 1024];
    let mut mux_frame = Vec::new();
    encode_frame(&mux_meta, Some(&mux_payload), &mut mux_frame).expect("encode frame");
    runner.run(
        "Mux/FrameEncode",
        "mux",
        Some(mux_frame.len() as u64),
        "",
        || {
            let mut out = Vec::with_capacity(1200);
            encode_frame(
                black_box(&mux_meta),
                Some(black_box(&mux_payload)),
                &mut out,
            )
            .expect("encode frame");
            observe(&out);
            out.len() as u64
        },
    );
    runner.run(
        "Mux/FrameDecode",
        "mux",
        Some(mux_frame.len() as u64),
        "",
        || {
            let decoded = decode_frame(opaque_bytes(&mux_frame), false).expect("decode frame");
            observe(decoded.payload.unwrap_or(&[]));
            decoded.consumed as u64 + decoded.metadata.session_id as u64
        },
    );
    let xudp_dest = destination(Network::Udp, Address::Domain("dns.example.com".into()), 53);
    let xudp_payload = vec![0x88u8; 1200];
    let mut xudp_frame = Vec::new();
    encode_new(&xudp_dest, [9u8; 8], &xudp_payload, &mut xudp_frame).expect("encode xudp");
    runner.run("XUDP/NewEncode/1200B", "mux", Some(1200), "", || {
        let mut out = Vec::with_capacity(1300);
        encode_new(
            black_box(&xudp_dest),
            [9u8; 8],
            black_box(&xudp_payload),
            &mut out,
        )
        .expect("encode xudp");
        observe(&out);
        out.len() as u64
    });
    runner.run(
        "XUDP/PacketDecode/1200B",
        "mux",
        Some(xudp_frame.len() as u64),
        "",
        || {
            let decoded = decode_packet(opaque_bytes(&xudp_frame)).expect("decode xudp");
            observe(decoded.payload.unwrap_or(&[]));
            decoded.consumed as u64 + decoded.payload.map_or(0, <[u8]>::len) as u64
        },
    );
    let _ = decode_metadata(&mux_frame, false);

    // --- DNS wire --------------------------------------------------------
    let mut response = Message::query("www.example.com", RecordType::A).expect("query");
    response.header.id = 0x1234;
    response.header.flags = Header::RESPONSE | Header::RECURSION_DESIRED;
    response.answers.push(Record {
        name: Name::new("www.example.com").expect("name"),
        class: RecordClass::IN,
        ttl: 300,
        data: RecordData::A(Ipv4Addr::new(93, 184, 216, 34)),
    });
    response.answers.push(Record {
        name: Name::new("www.example.com").expect("name"),
        class: RecordClass::IN,
        ttl: 300,
        data: RecordData::Aaaa(
            "2606:2800:220:1:248:1893:25c8:1946"
                .parse::<Ipv6Addr>()
                .expect("ipv6"),
        ),
    });
    let dns_wire = response.to_bytes().expect("serialize");
    runner.run(
        "DNS/MessageParse",
        "dns",
        Some(dns_wire.len() as u64),
        "A + AAAA response (name pointers, bounded counts)",
        || {
            let parsed = Message::parse(opaque_bytes(&dns_wire)).expect("parse");
            observe(&dns_wire);
            parsed.answers.len() as u64 + parsed.questions.len() as u64
        },
    );
    runner.run(
        "DNS/MessageSerialize",
        "dns",
        Some(dns_wire.len() as u64),
        "",
        || {
            let bytes = response.to_bytes().expect("serialize");
            observe(&bytes);
            bytes.len() as u64
        },
    );

    // --- matchers / router ----------------------------------------------
    let mut site_domains = Vec::with_capacity(1024 + 64 + 8);
    site_domains.push(Domain {
        r#type: Type::Domain.into(),
        value: "example.com".into(),
        attribute: vec![],
    });
    for i in 0..1023 {
        site_domains.push(Domain {
            r#type: Type::Domain.into(),
            value: format!("d{i}.example.com"),
            attribute: vec![],
        });
    }
    for i in 0..64 {
        site_domains.push(Domain {
            r#type: Type::Full.into(),
            value: format!("f{i}.example.net"),
            attribute: vec![],
        });
    }
    for i in 0..8 {
        site_domains.push(Domain {
            r#type: Type::Substr.into(),
            value: format!("kw{i}"),
            attribute: vec![],
        });
    }
    let matcher = GeoSiteMatcher::new(site_domains).expect("matcher");
    for (label, input) in [
        ("DomainHit", "sub.d500.example.com"),
        ("FullHit", "f10.example.net"),
        ("SubstrHit", "cdn.kw3.test"),
        ("Miss", "nohit.invalid.test"),
    ] {
        runner.run(
            &format!("StrMatcher/GeoSite/Contains/{label}"),
            "router",
            Some(input.len() as u64),
            "HashSet/domain/substring matcher (Go baseline has Linear and MPH)",
            || u64::from(matcher.contains(black_box(input))),
        );
    }

    let mut cidrs = Vec::new();
    for i in 0..256u16 {
        cidrs.push(Cidr {
            ip: vec![10, (i >> 8) as u8, (i & 0xff) as u8, 0],
            prefix: 24,
        });
    }
    let ip_matcher = GeoIpMatcher::new(cidrs, false).expect("geoip matcher");
    let hit: IpAddr = "10.0.1.42".parse().expect("ip");
    let miss: IpAddr = "192.0.2.1".parse().expect("ip");
    runner.run("StrMatcher/GeoIP/Contains/Hit", "router", None, "", || {
        u64::from(ip_matcher.contains(black_box(hit)))
    });
    runner.run("StrMatcher/GeoIP/Contains/Miss", "router", None, "", || {
        u64::from(ip_matcher.contains(black_box(miss)))
    });

    let conditions = Conditions {
        domain: vec!["full:www.example.com".into()],
        ..Default::default()
    };
    let router = Router::new(
        RouterConfig {
            outbounds: vec!["direct".into(), "proxy".into()],
            default_outbound: None,
            rules: vec![RuleConfig {
                conditions,
                outbound_tag: Some("proxy".into()),
                balancer_tag: None,
            }],
            balancers: vec![],
        },
        None,
    )
    .expect("router");
    let route_target = destination(Network::Tcp, Address::Domain("www.example.com".into()), 443);
    let route_ctx = RouteContext {
        target: Some(&route_target),
        ..Default::default()
    };
    runner.run(
        "Router/MatchDomain",
        "router",
        None,
        "one compiled full-domain rule",
        || u64::from(router.match_route(black_box(&route_ctx)).outbound_tag == "proxy"),
    );

    // --- WireGuard / TUN wire -------------------------------------------
    let mut wg_init = Vec::with_capacity(148);
    wg_init.extend_from_slice(&1u32.to_le_bytes());
    wg_init.extend_from_slice(&42u32.to_le_bytes());
    wg_init.extend_from_slice(&[0x33; 32]);
    wg_init.extend_from_slice(&[0x44; 48]);
    wg_init.extend_from_slice(&[0x55; 28]);
    wg_init.extend_from_slice(&[0x66; 32]);
    runner.run(
        "WireGuard/MessageParse/Initiation",
        "wireguard",
        Some(wg_init.len() as u64),
        "allocation-free framing parser",
        || match WireGuardMessage::parse(opaque_bytes(&wg_init)) {
            Ok(_) => 1,
            Err(_) => 0,
        },
    );

    let src: IpAddr = "10.0.0.1".parse().expect("ip");
    let dst: IpAddr = "10.0.0.2".parse().expect("ip");
    let tcp_segment = xrustcore_tun::tcp::build_tcp_segment(
        src,
        dst,
        12345,
        443,
        1,
        1,
        xrustcore_tun::tcp::TcpFlags::SYN,
        65535,
        &[2, 4, 0x05, 0xb4],
        &[],
    )
    .expect("tcp");
    let ipv4_packet =
        xrustcore_tun::ip::build_ip_packet(src, dst, xrustcore_tun::ip::PROTO_TCP, &tcp_segment)
            .expect("ip");
    runner.run(
        "TUN/IPv4Parse",
        "tun",
        Some(ipv4_packet.len() as u64),
        "IPv4 header + payload validation",
        || match parse_ip_packet(opaque_bytes(&ipv4_packet)) {
            Ok(packet) => packet.total_len as u64,
            Err(_) => 0,
        },
    );
    runner.run(
        "TUN/TCPParse",
        "tun",
        Some(tcp_segment.len() as u64),
        "TCP header + options parsing",
        || match parse_tcp_segment(opaque_bytes(&tcp_segment)) {
            Ok(seg) => seg.header_len as u64 + seg.window as u64,
            Err(_) => 0,
        },
    );
    let udp_datagram =
        xrustcore_tun::udp::build_udp_datagram(src, dst, 5353, 53, &[0x11; 512]).expect("udp");
    runner.run(
        "TUN/UDPParse",
        "tun",
        Some(udp_datagram.len() as u64),
        "",
        || match parse_udp_datagram(opaque_bytes(&udp_datagram)) {
            Ok(dgram) => dgram.payload.len() as u64,
            Err(_) => 0,
        },
    );
    let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
    icmp.extend_from_slice(&[0x5a; 56]);
    runner.run(
        "TUN/ICMPParse",
        "tun",
        Some(icmp.len() as u64),
        "",
        || match parse_icmp_echo(opaque_bytes(&icmp), false) {
            Ok(Some(ping)) => ping.payload.len() as u64,
            _ => 0,
        },
    );

    // --- uTLS / Route12 / Chimera ---------------------------------------
    let parsed_hello = parse_client_hello(CHROME155_HELLO).expect("golden hello");
    let hello_len = parsed_hello.raw.len() as u64;
    let _ = record(parsed_hello.raw).expect("record");
    runner.run(
        "UTLS/ParseClientHello/Chrome155",
        "tls",
        Some(CHROME155_HELLO.len() as u64),
        "parse frozen Go golden ClientHello record",
        || {
            let parsed = parse_client_hello(black_box(CHROME155_HELLO)).expect("parse");
            observe(parsed.raw);
            parsed.raw.len() as u64
        },
    );
    let params = ClientHelloParams::new(ClientHelloSpec::Chrome155, "example.com").expect("params");
    runner.run(
        "UTLS/BuildClientHello/Chrome155",
        "tls",
        Some(hello_len),
        "build ClientHello from pre-generated keys/seeds",
        || {
            let raw =
                build_client_hello(ClientHelloSpec::Chrome155, black_box(&params)).expect("build");
            observe(&raw);
            raw.len() as u64
        },
    );
    let route12_proto = xrustcore_proto::xray::transport::internet::chimera::Route12 {
        version: 1,
        sni: "example.com".into(),
        key: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        spki_sha256: vec![],
        direct: "tls13-full".into(),
        offer: "".into(),
        bootstrap_port: 0,
        ticket_max_uses: 0,
        ticket_max_age_seconds: 0,
        require_same_name: false,
    };
    let route12 = Route12Config::try_from(route12_proto).expect("route12 config");
    let mut route_hello = route12
        .custom_hello([0x71; 32], &[], Some([0x72; 32]))
        .expect("custom hello");
    route12
        .sign_client_hello(&mut route_hello, 1_700_000_000)
        .expect("sign hello");
    assert!(route12.verify_client_hello(&route_hello, 1_700_000_000));
    runner.run(
        "Chimera/Route12VerifyClientHello",
        "chimera",
        Some(route_hello.len() as u64),
        "HMAC-SHA256 bucket check (no replay journal)",
        || u64::from(route12.verify_client_hello(opaque_bytes(&route_hello), 1_700_000_000)),
    );
    runner.run(
        "Chimera/Route12Mac",
        "chimera",
        Some(route_hello.len() as u64),
        "Hray route12d SID-MAC over ClientHello",
        || {
            route12_mac(
                &[0x33; 32],
                1_700_000_000 / 30,
                opaque_bytes(&route_hello),
                39,
                32,
            )
            .map(|tag| tag[0] as u64)
            .unwrap_or(0)
        },
    );
    let parsed_route12 = parse_route12_hello(&route_hello).expect("route12d parse");
    assert_eq!(parsed_route12.raw.len(), route_hello.len());
    runner.run(
        "Route12D/ParseClientHello",
        "chimera",
        Some(route_hello.len() as u64),
        "TLS ClientHello parser used by route12d",
        || {
            let parsed = parse_route12_hello(opaque_bytes(&route_hello)).expect("parse");
            observe(parsed.session_id);
            parsed.raw.len() as u64 + parsed.session_id.len() as u64
        },
    );
    runner.run("Chimera/ValidHttpHost", "chimera", None, "", || {
        u64::from(valid_http_host(
            black_box("example.com:443"),
            black_box("example.com"),
        ))
    });

    // --- FinalMask -------------------------------------------------------
    let sudoku = Sudoku::new(xrustcore_transport::finalmask::SudokuConfig {
        password: "benchmark".into(),
        ascii: "ascii".into(),
        ..Default::default()
    })
    .expect("sudoku");
    let sudoku_data = vec![0x99u8; 1200];
    let sudoku_wire = sudoku.encode_datagram(&sudoku_data).expect("encode sudoku");
    let sudoku_decode_input = sudoku_wire.clone();
    runner.run(
        "FinalMask/SudokuEncode/1200B",
        "finalmask",
        Some(1200),
        "appearance transform + random framing chance (min=max=0)",
        || {
            let wire = sudoku
                .encode_datagram(black_box(&sudoku_data))
                .expect("encode");
            observe(&wire);
            wire.len() as u64
        },
    );
    runner.run(
        "FinalMask/SudokuDecode/1200B",
        "finalmask",
        Some(sudoku_decode_input.len() as u64),
        "",
        || {
            let data = sudoku
                .decode_datagram(opaque_bytes(&sudoku_decode_input))
                .expect("decode");
            observe(&data);
            data.len() as u64
        },
    );
    let xdns_domain = XdnsDomainCodec::new(&XdnsDomain {
        name: "t.example".into(),
        len_limit: 253,
        label_limit: 63,
        types: vec![1, 28],
        edns0: 0,
        alphabet: String::new(),
    })
    .expect("xdns domain");
    let xdns_capacity = xdns_domain.capacity();
    let xdns_bytes: Vec<u8> = (0..64.min(xdns_capacity))
        .map(|i| (i % 251) as u8)
        .collect();
    let xdns_name = xdns_domain.encode(&xdns_bytes).expect("encode xdns");
    runner.run(
        "FinalMask/XdnsEncode",
        "finalmask",
        Some(xdns_bytes.len() as u64),
        "XNST/base32 DNS name encoding",
        || {
            let name = xdns_domain.encode(black_box(&xdns_bytes)).expect("encode");
            observe(name.as_bytes());
            name.len() as u64
        },
    );
    runner.run(
        "FinalMask/XdnsDecode",
        "finalmask",
        Some(xdns_bytes.len() as u64),
        "",
        || {
            let decoded = xdns_domain
                .decode(black_box(xdns_name.as_str()))
                .expect("decode");
            observe(&decoded);
            decoded.len() as u64
        },
    );

    // --- util ------------------------------------------------------------
    let b64_input = vec![0xa5u8; 1024];
    let b64_text = STANDARD.encode(&b64_input);
    runner.run("Util/Base64Decode/1KiB", "util", Some(1024), "", || {
        let decoded = STANDARD
            .decode(black_box(b64_text.as_str()))
            .expect("decode");
        observe(&decoded);
        decoded.len() as u64
    });
    let b64_url = URL_SAFE_NO_PAD.encode(&b64_input[..32]);
    runner.run("Util/Base64URLDecode/32B", "util", Some(32), "", || {
        let decoded = URL_SAFE_NO_PAD
            .decode(black_box(b64_url.as_str()))
            .expect("decode");
        observe(&decoded);
        decoded.len() as u64
    });
}

fn render_table(results: &[BenchOutcome]) -> String {
    let mut out = String::from("benchmark\titer\tmedian_ns/op\tmean_ns/op\tMB/s\tpeak_rss_kb\n");
    for result in results {
        let dist = summarize(&result.samples);
        let mb = result
            .mb_per_sec
            .map(|value| format!("{value:.1}"))
            .unwrap_or_else(|| "-".into());
        let rss = result
            .hwm_kb
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "{}\t{}\t{:.2}\t{:.2}\t{}\t{}\n",
            result.name, result.iterations, dist.median, dist.mean, mb, rss
        ));
    }
    out
}

fn main() {
    let options = match parse_args() {
        Ok(options) => options,
        Err(error) => {
            eprintln!("xrustcore-bench: {error}");
            std::process::exit(2);
        }
    };
    if options.list {
        println!("benchmarks are registered in run_benchmarks()");
        return;
    }
    let started = Instant::now();
    let process_before = sample();
    let mut runner = Runner {
        options: &options,
        results: Vec::new(),
    };
    run_benchmarks(&mut runner);
    let process_after = sample();
    let elapsed = started.elapsed().as_secs_f64();

    let table = render_table(&runner.results);
    if let Some(path) = &options.text {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(path, &table).expect("write text results");
    }
    let json = json!({
        "schema": "xrustcore-m10-rust-bench-v1",
        "environment": env_info(),
        "methodology": {
            "warmup": "one calibration call + max(iterations/10, 1) warmup calls",
            "samples": options.samples,
            "target_ms_per_sample": options.target_ms,
            "iteration_scale": options.scale,
            "statistic": "median of per-sample ns/op; throughput median MB/s (1e6 B/s)",
            "rss_source": "/proc/self/status VmRSS/VmHWM",
            "timer": "std::time::Instant",
        },
        "process": {
            "rss_before_kb": process_before.rss_kb,
            "rss_after_kb": process_after.rss_kb,
            "peak_rss_kb": process_after.hwm_kb,
            "elapsed_sec": elapsed,
        },
        "benchmarks": runner.results.iter().map(to_json).collect::<Vec<_>>(),
    });
    if let Some(path) = &options.json {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(path, serde_json::to_string_pretty(&json).expect("json"))
            .expect("write json results");
    }
    print!("{table}");
}
