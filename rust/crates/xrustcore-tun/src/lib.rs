//! Userspace TCP/IP stack core for XRustCore.
//!
//! `xrustcore-tun` implements IPv4/IPv6, TCP, UDP and ICMP packet codecs and a
//! single-owner protocol engine usable as a netstack for WireGuard, MASQUE,
//! TUN and future proxy/runtime integrations. The optional [`NativeTun`]
//! adapter and platform controls are separate from the userspace engine.
//!
//! # Layers
//!
//! * Packet codecs: [`ip`], [`tcp`], [`udp`], [`icmp`], [`checksum`].
//! * Deterministic engine: [`Engine`] with explicit `Duration` time, no
//!   background tasks, `input_packet` / `poll` / `poll_transmit`.
//! * Async driver: [`Stack`] over an [`IpDevice`] (with [`MemoryTun`] for
//!   in-memory links), async [`TcpStream`], [`UdpSocket`], [`UdpFlow`],
//!   [`IncomingTcp`] and [`IncomingUdp`].
//!
//! # Modes
//!
//! [`Mode::Local`] accepts incoming TCP SYNs and UDP datagrams for any unicast
//! destination and answers ICMP echo (TUN / WireGuard / MASQUE server).
//! [`Mode::Remote`] is the tunnel/client side: it verifies checksums, enables
//! RFC 7323 timestamps and a 1 MiB window, and dials through the tunnel.
//! `accept_incoming` overrides the mode default so both sides can accept.
//! `accept_tcp` returns connections only after the final handshake ACK; the
//! SYN-ACK itself is sent immediately when a SYN arrives (as in the Go stack),
//! subject to `max_handshakes` and `max_accept_backlog`.

#![cfg_attr(
    not(any(
        windows,
        target_os = "android",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos"
    )),
    forbid(unsafe_code)
)]
#![deny(unsafe_code)]

pub mod checksum;
pub mod gro;
pub mod icmp;
pub mod ip;
pub mod platform;
pub mod tcp;
pub mod udp;
pub mod virtio;

mod async_stack;
mod config;
mod device;
mod egress;
mod engine;
mod error;
mod multiqueue;
mod rng;
mod stream;
mod tcp_conn;

pub use async_stack::{DeviceError, InterfaceRef, IpDevice, MemoryTun, Stack, TunPacket};
pub use config::Reject443Event;
pub use config::{
    Config, DEFAULT_DELAYED_ACK, DEFAULT_IDLE_TIMEOUT, DEFAULT_LINGER_TIMEOUT,
    DEFAULT_MAX_ACCEPT_BACKLOG, DEFAULT_MAX_HANDSHAKES, DEFAULT_MAX_RETRANSMITS,
    DEFAULT_MAX_UDP_FLOWS, DEFAULT_PROBE_INTERVAL, DEFAULT_RECEIVE_WINDOW, DEFAULT_RTO_INITIAL,
    DEFAULT_RTO_MAX, DEFAULT_RTO_MIN, DEFAULT_SEND_BUFFER, DEFAULT_SYN_RETRIES,
    DEFAULT_UDP_IDLE_TIMEOUT, DEFAULT_UDP_QUEUE_BYTES, DEFAULT_UDP_QUEUE_DATAGRAMS, IpPrefix,
    LARGE_RECEIVE_WINDOW, LARGE_SEND_BUFFER, Mode, Route, WINDOW_SHIFT,
};
pub use device::{NativeTun, NativeTunOptions};
pub use engine::Engine;
pub use error::{Error, PacketError, Result};
pub use gro::{GroCoalescer, GroOptions};
pub use ip::{DEFAULT_FRAGMENT_TIMEOUT, DEFAULT_MAX_FRAGMENTS, DEFAULT_MTU};
pub use multiqueue::MultiQueueDevice;
pub use stream::{IncomingDatagram, IncomingTcp, IncomingUdp, TcpStream, UdpFlow, UdpSocket};
pub use virtio::{
    DEFAULT_OFFLOAD_FEATURES, MAX_GSO_SEGMENTS, TCP_OFFLOAD_FEATURES, TUN_F_CSUM, TUN_F_TSO_ECN,
    TUN_F_TSO4, TUN_F_TSO6, TUN_F_UFO, TUN_F_USO4, TUN_F_USO6, VIRTIO_NET_HDR_F_DATA_VALID,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_F_RSC_INFO, VIRTIO_NET_HDR_GSO_ECN,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_GSO_UDP, VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_HDR_LEN, VIRTIO_NET_HDR_V1_LEN,
    VirtioError, VirtioNetHdr,
};
