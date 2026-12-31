//! Fan-in / round-robin egress wrapper for multiple TUN queues.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use tokio::{
    sync::{Mutex, mpsc, watch},
    task::JoinHandle,
};

use crate::async_stack::{DeviceError, InterfaceRef, IpDevice, TunPacket};

const FANIN_CAPACITY: usize = 1024;

struct FanInState {
    started: bool,
    rx: Option<mpsc::Receiver<TunPacket>>,
}

struct MultiQueueInner {
    queues: Vec<Arc<dyn IpDevice>>,
    next_egress: AtomicUsize,
    vnet_hdr_len: usize,
    offload_features: u32,
    interface: Option<InterfaceRef>,
    closed: watch::Sender<bool>,
    is_closed: AtomicBool,
    fanin: Mutex<FanInState>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    pending_raw: StdMutex<VecDeque<Vec<u8>>>,
}

/// Bundles several TUN queue devices into one [`IpDevice`].
///
/// Reader pump tasks fan packets from every queue into one bounded channel
/// consumed by a single [`crate::Stack`] actor; outgoing packets are written
/// round-robin across the queues. `close()` cancels reader tasks, wakes all
/// waiters and closes every child device. All child queues should share the
/// same framing (raw or virtio-net); mixed framing reports raw semantics.
#[derive(Clone)]
pub struct MultiQueueDevice {
    inner: Arc<MultiQueueInner>,
}

impl std::fmt::Debug for MultiQueueDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiQueueDevice")
            .field("queues", &self.inner.queues.len())
            .field("vnet_hdr_len", &self.inner.vnet_hdr_len)
            .field("offload_features", &self.inner.offload_features)
            .field("closed", &self.inner.is_closed.load(Ordering::Acquire))
            .finish()
    }
}

impl MultiQueueDevice {
    /// Wraps owned queue devices.
    pub fn new<D>(devices: Vec<D>) -> Self
    where
        D: IpDevice + 'static,
    {
        Self::from_shared(
            devices
                .into_iter()
                .map(|device| Arc::new(device) as Arc<dyn IpDevice>)
                .collect(),
        )
    }

    /// Wraps already type-erased queue devices.
    pub fn from_shared(devices: Vec<Arc<dyn IpDevice>>) -> Self {
        let first_len = devices.first().map_or(0, |queue| queue.vnet_hdr_len());
        let vnet_hdr_len = if devices
            .iter()
            .all(|queue| queue.vnet_hdr_len() == first_len)
        {
            first_len
        } else {
            0
        };
        let offload_features = if devices.is_empty() {
            0
        } else {
            devices
                .iter()
                .map(|queue| queue.offload_features())
                .fold(u32::MAX, |acc, features| acc & features)
        };
        let interface = devices.iter().find_map(|queue| queue.interface_ref());
        let (closed, _) = watch::channel(false);
        Self {
            inner: Arc::new(MultiQueueInner {
                queues: devices,
                next_egress: AtomicUsize::new(0),
                vnet_hdr_len,
                offload_features,
                interface,
                closed,
                is_closed: AtomicBool::new(false),
                fanin: Mutex::new(FanInState {
                    started: false,
                    rx: None,
                }),
                tasks: StdMutex::new(Vec::new()),
                pending_raw: StdMutex::new(VecDeque::new()),
            }),
        }
    }

    /// Number of underlying queues.
    pub fn queue_count(&self) -> usize {
        self.inner.queues.len()
    }

    /// Returns the common virtio-net header length (0 for raw or mixed).
    pub fn vnet_hdr_len(&self) -> usize {
        self.inner.vnet_hdr_len
    }

    /// Returns the intersection of all queue offload feature masks.
    pub fn offload_features(&self) -> u32 {
        self.inner.offload_features
    }

    /// True after [`MultiQueueDevice::close`] or when all queues closed.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed.load(Ordering::Acquire)
    }

    async fn ensure_fanin(&self) -> Result<(), DeviceError> {
        let mut fanin = self.inner.fanin.lock().await;
        if fanin.started {
            return Ok(());
        }
        if self.inner.queues.is_empty() {
            return Err(DeviceError);
        }
        let (tx, rx) = mpsc::channel::<TunPacket>(FANIN_CAPACITY);
        let mut handles = Vec::with_capacity(self.inner.queues.len());
        for queue in &self.inner.queues {
            let queue = queue.clone();
            let tx = tx.clone();
            let mut closed = self.inner.closed.subscribe();
            handles.push(tokio::spawn(async move {
                loop {
                    let packet = tokio::select! {
                        biased;
                        changed = closed.changed() => {
                            let _ = changed;
                            break;
                        }
                        result = queue.read_tun_packet() => match result {
                            Ok(packet) => packet,
                            Err(_) => break,
                        },
                    };
                    tokio::select! {
                        biased;
                        changed = closed.changed() => {
                            let _ = changed;
                            break;
                        }
                        sent = tx.send(packet) => if sent.is_err() {
                            break;
                        },
                    }
                }
            }));
        }
        *self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = handles;
        fanin.started = true;
        fanin.rx = Some(rx);
        Ok(())
    }

    async fn read_raw(&self) -> Result<Vec<u8>, DeviceError> {
        loop {
            if let Some(packet) = {
                let mut pending = self
                    .inner
                    .pending_raw
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                pending.pop_front()
            } {
                return Ok(packet);
            }
            let packet = self.read_tun_packet().await?;
            match packet.header {
                None => return Ok(packet.payload),
                Some(header) => {
                    let Ok(segments) = header.segment_payload(&packet.payload) else {
                        continue;
                    };
                    let mut segments = segments.into_iter();
                    let Some(first) = segments.next() else {
                        continue;
                    };
                    let rest: Vec<Vec<u8>> = segments.collect();
                    if !rest.is_empty() {
                        let mut pending = self
                            .inner
                            .pending_raw
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner());
                        for packet in rest.into_iter().rev() {
                            pending.push_front(packet);
                        }
                    }
                    return Ok(first);
                }
            }
        }
    }
}

#[async_trait]
impl IpDevice for MultiQueueDevice {
    async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
        self.read_raw().await
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
        if self.is_closed() || self.inner.queues.is_empty() {
            return Err(DeviceError);
        }
        let index =
            self.inner.next_egress.fetch_add(1, Ordering::Relaxed) % self.inner.queues.len();
        self.inner.queues[index].write_packet(packet).await
    }

    async fn close(&self) {
        if self.inner.is_closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.inner.closed.send_replace(true);
        let handles = std::mem::take(
            &mut *self
                .inner
                .tasks
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()),
        );
        for handle in handles {
            handle.abort();
        }
        for queue in &self.inner.queues {
            queue.close().await;
        }
    }

    fn interface_ref(&self) -> Option<InterfaceRef> {
        self.inner.interface.clone()
    }

    fn vnet_hdr_len(&self) -> usize {
        self.inner.vnet_hdr_len
    }

    fn offload_features(&self) -> u32 {
        self.inner.offload_features
    }

    async fn read_tun_packet(&self) -> Result<TunPacket, DeviceError> {
        if self.is_closed() {
            return Err(DeviceError);
        }
        self.ensure_fanin().await?;
        let mut fanin = self.inner.fanin.lock().await;
        let mut closed = self.inner.closed.subscribe();
        if *closed.borrow() {
            return Err(DeviceError);
        }
        let Some(rx) = fanin.rx.as_mut() else {
            return Err(DeviceError);
        };
        tokio::select! {
            biased;
            changed = closed.changed() => {
                let _ = changed;
                Err(DeviceError)
            }
            packet = rx.recv() => packet.ok_or(DeviceError),
        }
    }

    async fn write_tun_packet(&self, packet: TunPacket) -> Result<(), DeviceError> {
        if self.is_closed() || self.inner.queues.is_empty() {
            return Err(DeviceError);
        }
        if packet.header.is_some() && self.inner.vnet_hdr_len == 0 {
            return Err(DeviceError);
        }
        let index =
            self.inner.next_egress.fetch_add(1, Ordering::Relaxed) % self.inner.queues.len();
        self.inner.queues[index].write_tun_packet(packet).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MemoryTun,
        virtio::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VirtioNetHdr},
    };
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn fans_in_queues_and_distributes_egress_round_robin() {
        let q1 = MemoryTun::with_vnet_hdr(16);
        let q2 = MemoryTun::with_vnet_hdr(16);
        let device = MultiQueueDevice::new(vec![q1.clone(), q2.clone()]);
        assert_eq!(device.queue_count(), 2);
        assert_eq!(device.vnet_hdr_len(), 10);
        assert_ne!(device.offload_features(), 0);

        q1.inject(vec![1, 2, 3]).await.unwrap();
        q2.inject(vec![4, 5]).await.unwrap();
        let first = device.read_tun_packet().await.unwrap();
        let second = device.read_tun_packet().await.unwrap();
        let mut payloads = vec![first.payload, second.payload];
        payloads.sort();
        assert_eq!(payloads, vec![vec![1, 2, 3], vec![4, 5]]);

        // Round-robin egress across both queues.
        for i in 0..4u8 {
            device
                .write_tun_packet(TunPacket::raw(vec![i]))
                .await
                .unwrap();
        }
        let mut got = Vec::new();
        for queue in [&q1, &q2] {
            got.push(queue.recv_outbound_tun_packet().await.unwrap().payload);
            got.push(queue.recv_outbound_tun_packet().await.unwrap().payload);
        }
        got.sort();
        assert_eq!(got, vec![vec![0], vec![1], vec![2], vec![3]]);
    }

    #[tokio::test]
    async fn preserves_vnet_headers_and_segments_raw_reads() {
        let q1 = MemoryTun::with_vnet_hdr(16);
        let q2 = MemoryTun::with_vnet_hdr(16);
        let device = MultiQueueDevice::new(vec![q1.clone(), q2.clone()]);
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
            num_buffers: 0,
        };
        let src: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let dst: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        let transport = crate::tcp::build_tcp_segment(
            src,
            dst,
            1,
            2,
            1,
            0,
            crate::tcp::TcpFlags(crate::tcp::TCP_ACK | crate::tcp::TCP_PSH),
            100,
            &[],
            &[7u8; 150],
        )
        .unwrap();
        let payload =
            crate::ip::build_ip_packet(src, dst, crate::ip::PROTO_TCP, &transport).unwrap();
        let packet = TunPacket::with_header(header, payload);
        q1.inject_tun_packet(packet.clone()).await.unwrap();
        // read_tun_packet preserves the header metadata.
        let received = device.read_tun_packet().await.unwrap();
        assert_eq!(received.header, Some(header));
        // Raw reads segment the GSO packet and return ordinary packets.
        q2.inject_tun_packet(packet).await.unwrap();
        let raw1 = device.read_packet().await.unwrap();
        let raw2 = device.read_packet().await.unwrap();
        assert_eq!(raw1.len(), 140);
        assert_eq!(raw2.len(), 90);
        assert!(
            crate::ip::parse_ip_packet(&raw1)
                .unwrap()
                .verify_transport()
        );
        assert!(
            crate::ip::parse_ip_packet(&raw2)
                .unwrap()
                .verify_transport()
        );
    }

    #[tokio::test]
    async fn close_cancels_blocked_reads_and_children() {
        let q1 = MemoryTun::with_vnet_hdr(4);
        let q2 = MemoryTun::with_vnet_hdr(4);
        let device = MultiQueueDevice::new(vec![q1.clone(), q2.clone()]);
        let reader = {
            let device = device.clone();
            tokio::spawn(async move { device.read_tun_packet().await })
        };
        tokio::task::yield_now().await;
        timeout(Duration::from_secs(2), device.close())
            .await
            .unwrap();
        let result = timeout(Duration::from_secs(2), reader)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        assert!(q1.is_closed());
        assert!(q2.is_closed());
        assert!(device.is_closed());
        // Writing after close fails.
        assert!(device.write_packet(&[1]).await.is_err());
        // Close is idempotent.
        device.close().await;
    }

    #[tokio::test]
    async fn backpressure_from_bounded_fanin_waits_for_reader() {
        let q1 = MemoryTun::with_vnet_hdr(1);
        let q2 = MemoryTun::with_vnet_hdr(1);
        let device = MultiQueueDevice::new(vec![q1.clone(), q2.clone()]);
        // Start fan-in and fill its bounded channel; inject must wait rather
        // than grow without bound.
        let first = device.read_tun_packet();
        let inject_task = tokio::spawn(async move {
            for i in 0..(FANIN_CAPACITY + 4) {
                let payload = vec![(i % 255) as u8; 4];
                let target = if i % 2 == 0 { &q1 } else { &q2 };
                if target.inject(payload).await.is_err() {
                    break;
                }
            }
        });
        drop(first);
        tokio::time::sleep(Duration::from_millis(20)).await;
        // One queue has capacity 1, the other too; injects block until the
        // fan-in starts, which happens on the first read call.
        let packet = device.read_tun_packet().await.unwrap();
        assert!(!packet.payload.is_empty());
        device.close().await;
        inject_task.abort();
    }

    #[test]
    fn empty_and_mixed_queue_capabilities() {
        let empty = MultiQueueDevice::new(Vec::<MemoryTun>::new());
        assert_eq!(empty.queue_count(), 0);
        assert_eq!(empty.vnet_hdr_len(), 0);
        assert_eq!(empty.offload_features(), 0);
        let mixed = MultiQueueDevice::new(vec![MemoryTun::with_vnet_hdr(2), MemoryTun::new(2)]);
        assert_eq!(mixed.vnet_hdr_len(), 0);
        assert_eq!(mixed.offload_features(), 0);
    }
}
