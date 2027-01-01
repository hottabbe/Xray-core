mod common;

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use xrustcore_tun::{
    Config, Engine, MemoryTun, MultiQueueDevice, Stack, TUN_F_CSUM, TUN_F_TSO4, TUN_F_TSO6,
    TunPacket, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VirtioNetHdr, ip::parse_ip_packet, tcp::parse_tcp_segment,
};
#[cfg(target_os = "linux")]
use xrustcore_tun::{DeviceError, InterfaceRef, IpDevice, NativeTun, NativeTunOptions};

const LIMIT: Duration = Duration::from_secs(15);

async fn echo(mut stream: xrustcore_tun::TcpStream) {
    let mut buf = vec![0u8; 8192];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let _ = stream.shutdown().await;
}

async fn pump_tun(from: MemoryTun, to: MemoryTun, gso_seen: Arc<AtomicUsize>) {
    while let Ok(packet) = from.recv_outbound_tun_packet().await {
        if packet.header.is_some() {
            gso_seen.fetch_add(1, Ordering::Relaxed);
        }
        if to.inject_tun_packet(packet).await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn stack_vnet_gro_tcp_echo_large() {
    for (client_addr, server_addr, v6) in [
        ("10.0.0.1", "10.0.0.2", false),
        ("fd00::1", "fd00::2", true),
    ] {
        let client_tun = MemoryTun::with_vnet_hdr(4096);
        let server_tun = MemoryTun::with_vnet_hdr(4096);
        let client_stack = Stack::start(
            Config::remote()
                .address(client_addr.parse().unwrap())
                .seed(11)
                .mtu(1400)
                .egress_gro(true)
                .idle_timeout(Some(Duration::from_secs(30))),
            client_tun.clone(),
        )
        .unwrap();
        let server_stack = Stack::start(
            Config::local()
                .address(server_addr.parse().unwrap())
                .seed(22)
                .mtu(1400)
                .idle_timeout(Some(Duration::from_secs(30))),
            server_tun.clone(),
        )
        .unwrap();
        let gso_seen = Arc::new(AtomicUsize::new(0));
        let p1 = tokio::spawn(pump_tun(
            client_tun.clone(),
            server_tun.clone(),
            gso_seen.clone(),
        ));
        let p2 = tokio::spawn(pump_tun(
            server_tun.clone(),
            client_tun.clone(),
            gso_seen.clone(),
        ));

        let target = if v6 {
            "[fd00::2]:80".parse().unwrap()
        } else {
            "10.0.0.2:80".parse().unwrap()
        };
        let size = 256 * 1024usize;
        let data: Vec<u8> = (0..size)
            .map(|i| ((i * 7 + usize::from(v6) * 13) % 251) as u8)
            .collect();
        let expected = data.clone();
        let server_stack_task = server_stack.clone();
        let server = tokio::spawn(async move {
            let incoming = timeout(LIMIT, server_stack_task.accept_tcp())
                .await
                .unwrap()
                .unwrap();
            echo(incoming.stream).await;
        });
        let stream = timeout(LIMIT, client_stack.dial_tcp(target))
            .await
            .unwrap()
            .unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let writer_data = data.clone();
        let writer_task = tokio::spawn(async move {
            writer.write_all(&writer_data).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let mut echoed = Vec::with_capacity(size);
        timeout(LIMIT, reader.read_to_end(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        writer_task.await.unwrap();
        server.await.unwrap();
        assert_eq!(echoed, expected);
        assert!(
            gso_seen.load(Ordering::Relaxed) > 0,
            "egress GRO should produce at least one GSO superpacket"
        );
        p1.abort();
        p2.abort();
        timeout(LIMIT, client_stack.close()).await.unwrap();
        timeout(LIMIT, server_stack.close()).await.unwrap();
        client_tun.close();
        server_tun.close();
    }
}

#[tokio::test]
async fn stack_segments_injected_tso_superpacket() {
    for (client, server, ip_version, gso_type) in [
        (
            "10.0.0.1:40000",
            "10.0.0.2:80",
            4u8,
            VIRTIO_NET_HDR_GSO_TCPV4,
        ),
        (
            "[fd00::1]:40000",
            "[fd00::2]:80",
            6u8,
            VIRTIO_NET_HDR_GSO_TCPV6,
        ),
    ] {
        let client_addr = addr(client);
        let server_addr = addr(server);
        let tun = MemoryTun::with_vnet_hdr(1024);
        let stack = Stack::start(
            Config::local()
                .address(server_addr.ip())
                .seed(3)
                .mtu(1500)
                .idle_timeout(None),
            tun.clone(),
        )
        .unwrap();

        // Handshake with raw packets.
        let syn = tcp_packet(client_addr, server_addr, 1000, 0, SYN, 65535, &[], &[]);
        tun.inject_tun_packet(TunPacket::raw(syn)).await.unwrap();
        let syn_ack_packet = timeout(LIMIT, tun.recv_outbound_tun_packet())
            .await
            .unwrap()
            .unwrap()
            .payload;
        let syn_ack = parse_tcp_out(&syn_ack_packet);
        assert_eq!(syn_ack.flags & (SYN | ACK), SYN | ACK);
        let server_isn = syn_ack.seq;
        let ack = tcp_packet(
            client_addr,
            server_addr,
            1001,
            server_isn.wrapping_add(1),
            ACK,
            65535,
            &[],
            &[],
        );
        tun.inject_tun_packet(TunPacket::raw(ack)).await.unwrap();
        let incoming = timeout(LIMIT, stack.accept_tcp()).await.unwrap().unwrap();

        // One GSO superpacket containing four 1000-byte TCP segments.
        let payload: Vec<u8> = (0..4000).map(|i| (i % 251) as u8).collect();
        let segment = xrustcore_tun::tcp::build_tcp_segment(
            client_addr.ip(),
            server_addr.ip(),
            client_addr.port(),
            server_addr.port(),
            1001,
            server_isn.wrapping_add(1),
            xrustcore_tun::tcp::TcpFlags(ACK | PSH),
            65535,
            &[],
            &payload,
        )
        .unwrap();
        let superpacket = xrustcore_tun::ip::build_ip_packet(
            client_addr.ip(),
            server_addr.ip(),
            xrustcore_tun::ip::PROTO_TCP,
            &segment,
        )
        .unwrap();
        let ip_header_len = if ip_version == 4 { 20u16 } else { 40u16 };
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type,
            hdr_len: ip_header_len + 20,
            gso_size: 1000,
            csum_start: ip_header_len,
            csum_offset: 16,
            num_buffers: 0,
        };
        tun.inject_tun_packet(TunPacket::with_header(header, superpacket.clone()))
            .await
            .unwrap();
        // Malformed virtio frames must be dropped without breaking the flow.
        let bad = TunPacket::with_header(
            VirtioNetHdr {
                csum_offset: 15,
                ..header
            },
            superpacket,
        );
        tun.inject_tun_packet(bad).await.unwrap();
        let mut reader = incoming.stream;
        let mut received = vec![0u8; 4000];
        timeout(LIMIT, reader.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload);
        // Response includes an ACK covering all segments.
        let mut acked = false;
        for _ in 0..32 {
            let Ok(packet) =
                tokio::time::timeout(Duration::from_millis(200), tun.recv_outbound_tun_packet())
                    .await
            else {
                break;
            };
            let Ok(packet) = packet else { break };
            let ip = parse_ip_packet(&packet.payload).unwrap();
            assert!(ip.verify_transport());
            let seg = parse_tcp_segment(ip.payload).unwrap();
            if seg.ack == 1001u32.wrapping_add(4000) {
                acked = true;
                break;
            }
        }
        assert!(acked, "server should acknowledge all segmented bytes");
        timeout(LIMIT, stack.close()).await.unwrap();
        tun.close();
    }
}

#[tokio::test]
async fn multiqueue_stack_fans_in_and_distributes_egress() {
    let q1 = MemoryTun::with_vnet_hdr(4096);
    let q2 = MemoryTun::with_vnet_hdr(4096);
    let server_device = MultiQueueDevice::new(vec![q1.clone(), q2.clone()]);
    let client_tun = MemoryTun::with_vnet_hdr(4096);
    let server_stack = Stack::start(
        Config::local()
            .address("10.0.0.2".parse().unwrap())
            .seed(4)
            .mtu(1400)
            .idle_timeout(Some(Duration::from_secs(30))),
        server_device,
    )
    .unwrap();
    let client_stack = Stack::start(
        Config::remote()
            .address("10.0.0.1".parse().unwrap())
            .seed(5)
            .mtu(1400)
            .idle_timeout(Some(Duration::from_secs(30))),
        client_tun.clone(),
    )
    .unwrap();
    let q1_sent = Arc::new(AtomicUsize::new(0));
    let q2_sent = Arc::new(AtomicUsize::new(0));
    let q1_pump = {
        let to = client_tun.clone();
        let count = q1_sent.clone();
        let from = q1.clone();
        tokio::spawn(async move {
            while let Ok(packet) = from.recv_outbound_tun_packet().await {
                count.fetch_add(1, Ordering::Relaxed);
                if to.inject_tun_packet(packet).await.is_err() {
                    break;
                }
            }
        })
    };
    let q2_pump = {
        let to = client_tun.clone();
        let count = q2_sent.clone();
        let from = q2.clone();
        tokio::spawn(async move {
            while let Ok(packet) = from.recv_outbound_tun_packet().await {
                count.fetch_add(1, Ordering::Relaxed);
                if to.inject_tun_packet(packet).await.is_err() {
                    break;
                }
            }
        })
    };
    let to_device = {
        let q1 = q1.clone();
        let q2 = q2.clone();
        let from = client_tun.clone();
        tokio::spawn(async move {
            let mut toggle = false;
            while let Ok(packet) = from.recv_outbound_tun_packet().await {
                let target = if toggle { &q1 } else { &q2 };
                toggle = !toggle;
                if target.inject_tun_packet(packet).await.is_err() {
                    break;
                }
            }
        })
    };

    let server = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let incoming = timeout(LIMIT, server_stack.accept_tcp())
                .await
                .unwrap()
                .unwrap();
            tasks.push(tokio::spawn(echo(incoming.stream)));
        }
        for task in tasks {
            task.await.unwrap();
        }
        timeout(LIMIT, server_stack.close()).await.unwrap();
    });
    let mut clients = Vec::new();
    for index in 0..4usize {
        let stack = client_stack.clone();
        clients.push(tokio::spawn(async move {
            let size = 48 * 1024 + index * 1024;
            let data: Vec<u8> = (0..size).map(|i| ((i + index * 31) % 251) as u8).collect();
            let stream = timeout(LIMIT, stack.dial_tcp("10.0.0.2:80".parse().unwrap()))
                .await
                .unwrap()
                .unwrap();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let writer_data = data.clone();
            let writer_task = tokio::spawn(async move {
                writer.write_all(&writer_data).await.unwrap();
                writer.shutdown().await.unwrap();
            });
            let mut echoed = Vec::with_capacity(size);
            timeout(LIMIT, reader.read_to_end(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            writer_task.await.unwrap();
            assert_eq!(echoed, data);
        }));
    }
    for client in clients {
        client.await.unwrap();
    }
    server.await.unwrap();
    assert!(
        q1_sent.load(Ordering::Relaxed) > 0 && q2_sent.load(Ordering::Relaxed) > 0,
        "egress must be distributed across both queues"
    );
    to_device.abort();
    q1_pump.abort();
    q2_pump.abort();
    timeout(LIMIT, client_stack.close()).await.unwrap();
    q1.close();
    q2.close();
    client_tun.close();
}

#[test]
fn engine_input_vnet_frame_and_malformed_frames() {
    let mut engine = Engine::new(
        Config::local()
            .address("10.0.0.2".parse::<IpAddr>().unwrap())
            .seed(9),
    )
    .unwrap();
    let syn = tcp_packet(
        addr("10.0.0.1:1234"),
        addr("10.0.0.2:80"),
        100,
        0,
        SYN,
        4096,
        &[],
        &[],
    );
    let mut frame = vec![0u8; 10];
    frame[0] = 0;
    frame.extend_from_slice(&syn);
    assert_eq!(
        engine.input_vnet_frame(&frame, 10, Duration::ZERO).unwrap(),
        1
    );
    assert!(engine.transmit_len() > 0);

    // A 12-byte v1 header with num_buffers also parses.
    let mut frame12 = vec![0u8; 12];
    frame12[10..12].copy_from_slice(&0u16.to_ne_bytes());
    frame12.extend_from_slice(&syn);
    let mut engine2 = Engine::new(
        Config::local()
            .address("10.0.0.2".parse::<IpAddr>().unwrap())
            .seed(9),
    )
    .unwrap();
    assert_eq!(
        engine2
            .input_vnet_frame(&frame12, 12, Duration::ZERO)
            .unwrap(),
        1
    );

    // Corrupt headers and payloads return errors (or are ignored), never panic.
    let mut state = 0xabcdu64;
    for _ in 0..2000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = (state as usize) % 80;
        let mut bytes = vec![0u8; len];
        for byte in &mut bytes {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 32) as u8;
        }
        let header_len = if state & 1 == 0 { 10 } else { 12 };
        let _ = engine.input_vnet_frame(&bytes, header_len, Duration::from_millis(1));
    }
}

#[test]
fn tun_feature_constants_for_memory_device() {
    let tun = MemoryTun::with_vnet_hdr_features(8, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6);
    assert_eq!(tun.vnet_hdr_len(), 10);
    assert_eq!(tun.offload_features(), TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn inherited_fd_rejects_non_tun_without_closing_original() {
    use std::os::fd::AsRawFd;

    let (a, b) = std::os::unix::net::UnixDatagram::pair().unwrap();
    assert!(NativeTun::from_inherited_fd(a.as_raw_fd(), "").is_err());
    a.send(b"open").unwrap();
    let mut buffer = [0; 8];
    assert_eq!(b.recv(&mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"open");
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Linux /dev/net/tun and CAP_NET_ADMIN in an isolated netns"]
async fn inherited_tun_fd_exposes_interface_without_taking_original_ownership() {
    use std::os::fd::AsRawFd;

    let mut queues = tokio_tun::TunBuilder::new()
        .name("xrtun-fd")
        .up()
        .build()
        .unwrap();
    let tun = queues.pop().unwrap();
    let fd = tun.as_raw_fd();
    assert!(NativeTun::from_inherited_fd(fd, "wrong-name").is_err());
    let adopted = NativeTun::from_inherited_fd(fd, tun.name()).unwrap();
    assert_eq!(
        adopted.interface_ref().unwrap(),
        InterfaceRef {
            name: tun.name().to_owned(),
            index: tun.index().unwrap(),
        }
    );
    adopted.close().await;
    drop(adopted);
    assert!(NativeTun::from_inherited_fd(fd, "").is_ok());
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Linux /dev/net/tun and CAP_NET_ADMIN"]
async fn native_tun_offload_and_multiqueue() {
    let name = format!("xroff{}", std::process::id() % 10_000);
    let tun = NativeTun::create_with_options(
        &name,
        1400,
        &[],
        false,
        NativeTunOptions::new().queues(2).offload(true),
    )
    .expect("create multi-queue offload TUN");
    assert_eq!(tun.len(), 2);
    let interface = tun[0].interface_ref().expect("native interface");
    assert_eq!(interface.name, name);
    for queue in &tun {
        assert_eq!(queue.vnet_hdr_len(), 10, "IFF_VNET_HDR should be enabled");
        let features = queue.offload_features();
        assert_ne!(
            features & TUN_F_CSUM,
            0,
            "TUN_F_CSUM missing: {features:#x}"
        );
        assert_ne!(
            features & TUN_F_TSO4,
            0,
            "TUN_F_TSO4 missing: {features:#x}"
        );
        assert_ne!(
            features & TUN_F_TSO6,
            0,
            "TUN_F_TSO6 missing: {features:#x}"
        );
        assert_eq!(queue.interface_ref().as_ref(), Some(&interface));
    }
    let device = MultiQueueDevice::new(tun);
    assert_eq!(device.queue_count(), 2);
    assert_eq!(device.vnet_hdr_len(), 10);
    assert!(device.offload_features() & TUN_F_CSUM != 0);
    device.close().await;
    drop(device);
    // Closing the last queue removes the non-persistent interface.
    for _ in 0..50 {
        if !std::path::Path::new(&format!("/sys/class/net/{name}")).exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !std::path::Path::new(&format!("/sys/class/net/{name}")).exists(),
        "interface {name} was not removed after close"
    );
}

#[cfg(target_os = "linux")]
struct RecordingTun {
    inner: NativeTun,
    gso_frames: Arc<AtomicUsize>,
    checksum_frames: Arc<AtomicUsize>,
    egress_gso: Arc<AtomicUsize>,
}

#[cfg(target_os = "linux")]
#[async_trait::async_trait]
impl IpDevice for RecordingTun {
    async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
        self.inner.read_packet().await
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
        self.inner.write_packet(packet).await
    }

    async fn close(&self) {
        self.inner.close().await;
    }

    fn interface_ref(&self) -> Option<InterfaceRef> {
        self.inner.interface_ref()
    }

    fn vnet_hdr_len(&self) -> usize {
        self.inner.vnet_hdr_len()
    }

    fn offload_features(&self) -> u32 {
        self.inner.offload_features()
    }

    async fn read_tun_packet(&self) -> Result<TunPacket, DeviceError> {
        let packet = self.inner.read_tun_packet().await?;
        if let Some(header) = packet.header {
            if header.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
                self.checksum_frames.fetch_add(1, Ordering::Relaxed);
            }
            if header.gso_type & !xrustcore_tun::VIRTIO_NET_HDR_GSO_ECN
                != xrustcore_tun::VIRTIO_NET_HDR_GSO_NONE
            {
                self.gso_frames.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(packet)
    }

    async fn write_tun_packet(&self, packet: TunPacket) -> Result<(), DeviceError> {
        if packet.header.is_some() {
            self.egress_gso.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.write_tun_packet(packet).await
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Linux /dev/net/tun, CAP_NET_ADMIN and 10.99.0.0/30 route (run in an isolated netns)"]
async fn native_tun_kernel_tso_is_segmented_by_stack() {
    use xrustcore_tun::IpPrefix;

    let name = format!("xrtso{}", std::process::id() % 10_000);
    let address = IpPrefix::new("10.99.0.1".parse().unwrap(), 30).unwrap();
    let tun = NativeTun::create(&name, 1400, &[address], true).expect("create offload TUN");
    assert_eq!(tun.vnet_hdr_len(), 10, "IFF_VNET_HDR should be enabled");
    let gso_frames = Arc::new(AtomicUsize::new(0));
    let checksum_frames = Arc::new(AtomicUsize::new(0));
    let egress_gso = Arc::new(AtomicUsize::new(0));
    let device = RecordingTun {
        inner: tun,
        gso_frames: gso_frames.clone(),
        checksum_frames: checksum_frames.clone(),
        egress_gso: egress_gso.clone(),
    };
    let stack = Stack::start(
        Config::local()
            .mtu(1400)
            .address("10.99.0.2".parse().unwrap())
            .seed(77)
            .idle_timeout(None)
            .egress_gro(true),
        device,
    )
    .unwrap();
    let stack_task = stack.clone();
    let server = tokio::spawn(async move {
        let incoming = timeout(LIMIT, stack_task.accept_tcp())
            .await
            .unwrap()
            .unwrap();
        echo(incoming.stream).await;
    });

    let stream = timeout(LIMIT, tokio::net::TcpStream::connect("10.99.0.2:80"))
        .await
        .unwrap()
        .unwrap();
    let payload: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
    let (mut reader, mut writer) = stream.into_split();
    let write_data = payload.clone();
    let writer_task = tokio::spawn(async move {
        writer.write_all(&write_data).await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut echoed = Vec::with_capacity(payload.len());
    timeout(LIMIT, reader.read_to_end(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    writer_task.await.unwrap();
    server.await.unwrap();
    timeout(LIMIT, stack.close()).await.unwrap();
    assert_eq!(echoed, payload);
    assert!(
        gso_frames.load(Ordering::Relaxed) > 0,
        "kernel should send TSO/GSO superpackets to the offload TUN"
    );
    assert!(
        checksum_frames.load(Ordering::Relaxed) > 0,
        "kernel should mark partial checksums on offload TUN packets"
    );
    assert!(
        egress_gso.load(Ordering::Relaxed) > 0,
        "egress GRO should write at least one GSO superpacket to the TUN"
    );
}
