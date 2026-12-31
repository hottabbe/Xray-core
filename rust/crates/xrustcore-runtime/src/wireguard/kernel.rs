use socket2::{Domain, SockRef, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use xrustcore_tun::{DeviceError, IpDevice, NativeTun, platform::BoundRoutes};
use xrustcore_wireguard::packet_addresses;

use super::{
    link::{Dialer, PacketLink},
    *,
};

pub(super) fn supported() -> bool {
    // Same effective capability check as Go KernelTunSupported, without a
    // raw capget call or a requirement to be UID 0.
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            let caps = status
                .lines()
                .find_map(|line| line.strip_prefix("CapEff:"))?;
            u64::from_str_radix(caps.trim(), 16).ok()
        })
        .is_some_and(|caps| caps & (1 << 12) != 0) // CAP_NET_ADMIN
}

pub(super) fn open(config: Arc<Config>) -> io::Result<(Dialer, PacketLink)> {
    let addrs: Vec<_> = config
        .local_addresses
        .iter()
        .map(|ip| IpPrefix::host(ip.address()))
        .collect();
    let ipv4 = addrs.iter().any(|ip| ip.address().is_ipv4());
    let tun = NativeTun::create("wg%d", config.mtu, &addrs, true)?;
    let interface = tun
        .interface_ref()
        .ok_or_else(|| io::Error::other("missing WireGuard TUN identity"))?;
    if ipv4 {
        // Linux takes max(all, interface). Use loose reverse path checking
        // only on our device when the host otherwise enforces strict mode.
        let path = format!("/proc/sys/net/ipv4/conf/{}/rp_filter", interface.name);
        let all = std::fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter")?;
        let local = std::fs::read_to_string(&path)?;
        if all.trim().max(local.trim()) == "1" {
            std::fs::write(path, "2")?;
        }
    }
    let routes = BoundRoutes::apply(&interface, &addrs)?;
    let (to_kernel, receive) = mpsc::channel(QUEUE);
    Ok((
        Dialer::Kernel(interface.name.into()),
        PacketLink::Kernel(Box::new(Packets {
            _routes: routes,
            tun,
            config,
            to_kernel,
            receive: Mutex::new(receive),
        })),
    ))
}

pub(super) struct Packets {
    // Rules must be removed before Linux forgets the interface.
    _routes: BoundRoutes,
    tun: NativeTun,
    config: Arc<Config>,
    to_kernel: mpsc::Sender<Vec<u8>>,
    receive: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl Packets {
    pub(super) async fn recv(&self) -> Result<Vec<u8>, DeviceError> {
        read_outgoing(&self.tun, &self.config).await
    }

    pub(super) fn deliver(&self, packet: Vec<u8>) {
        // A proxy outbound must not inject traffic for other host interfaces
        // or participate in system packet forwarding.
        if packet_addresses(&packet).is_ok_and(|(_, dst)| self.config.is_local_address(dst)) {
            let _ = self.to_kernel.try_send(packet);
        }
    }

    pub(super) async fn write_packets(&self) -> Result<(), DeviceError> {
        let mut receive = self.receive.lock().await;
        while let Some(packet) = receive.recv().await {
            self.tun.write_packet(&packet).await?;
        }
        Ok(())
    }
}

async fn read_outgoing(tun: &impl IpDevice, config: &Config) -> Result<Vec<u8>, DeviceError> {
    loop {
        let packet = tun.read_packet().await?;
        if packet_addresses(&packet)
            .is_ok_and(|(source, target)| config.source_for(target).is_ok_and(|ip| source == ip))
        {
            return Ok(packet);
        }
        tokio::task::yield_now().await;
    }
}

pub(super) async fn dial_tcp(
    name: &str,
    source: IpAddr,
    target: SocketAddr,
) -> io::Result<TcpStream> {
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    SockRef::from(&socket).bind_device(Some(name.as_bytes()))?;
    socket.bind(SocketAddr::new(source, 0))?;
    socket.connect(target).await
}

pub(super) async fn dial_udp(
    name: &str,
    source: IpAddr,
    target: SocketAddr,
) -> io::Result<KernelUdp> {
    let socket = socket2::Socket::new(Domain::for_address(target), Type::DGRAM, None)?;
    socket.bind_device(Some(name.as_bytes()))?;
    socket.bind(&SocketAddr::new(source, 0).into())?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect(target).await?;
    Ok(KernelUdp { socket, target })
}

pub(super) struct KernelUdp {
    socket: UdpSocket,
    target: SocketAddr,
}

#[async_trait]
impl UdpSession for KernelUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.socket.send(payload).await?;
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        Ok((self.socket.recv(buffer).await?, self.target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn raw_packet_reader_accepts_only_the_tunnel_source_and_routes() {
        let tun = MemoryTun::new(4);
        let mut config = Config::remote().route(Route::new("192.0.2.0/24".parse().unwrap()));
        config.local_addresses.push("10.7.0.2/32".parse().unwrap());
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[3] = 20;
        // A forwarded packet cannot leave via this outbound.
        packet[12..20].copy_from_slice(&[10, 7, 0, 3, 192, 0, 2, 9]);
        tun.inject(packet.clone()).await.unwrap();
        packet[15] = 2;
        packet[18] = 3;
        tun.inject(packet.clone()).await.unwrap();
        packet[18] = 2;
        tun.inject(packet.clone()).await.unwrap();
        assert_eq!(read_outgoing(&tun, &config).await.unwrap(), packet);
    }

    #[tokio::test]
    async fn raw_packet_reader_segments_vnet_gso_from_kernel_tun() {
        use xrustcore_tun::{
            TunPacket, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VirtioNetHdr,
            ip::{PROTO_TCP, build_ip_packet, parse_ip_packet},
            tcp::{TCP_ACK, TCP_PSH, TcpFlags, build_tcp_segment},
        };
        let mut config = Config::remote().route(Route::new("192.0.2.0/24".parse().unwrap()));
        config.local_addresses.push("10.7.0.2/32".parse().unwrap());
        let source: IpAddr = "10.7.0.2".parse().unwrap();
        let target: IpAddr = "192.0.2.9".parse().unwrap();
        let payload = vec![0x5au8; 300];
        let segment = build_tcp_segment(
            source,
            target,
            1234,
            80,
            7,
            0,
            TcpFlags(TCP_ACK | TCP_PSH),
            8192,
            &[],
            &payload,
        )
        .unwrap();
        let superpacket = build_ip_packet(source, target, PROTO_TCP, &segment).unwrap();
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
            num_buffers: 0,
        };
        let tun = MemoryTun::with_vnet_hdr(8);
        tun.inject_tun_packet(TunPacket::with_header(header, superpacket))
            .await
            .unwrap();
        // The raw WireGuard kernel path consumes ordinary IP packets; the
        // vnet-aware NativeTun/MemoryTun raw reader splits the GSO frame.
        for expected_seq in [7u32, 107, 207] {
            let packet = read_outgoing(&tun, &config).await.unwrap();
            assert_eq!(packet.len(), 40 + 100);
            let ip = parse_ip_packet(&packet).unwrap();
            assert_eq!(ip.protocol, PROTO_TCP);
            assert!(ip.verify_transport());
            let segment = xrustcore_tun::tcp::parse_tcp_segment(ip.payload).unwrap();
            assert_eq!(segment.seq, expected_seq);
            assert_eq!(segment.payload.len(), 100);
        }
    }
}
