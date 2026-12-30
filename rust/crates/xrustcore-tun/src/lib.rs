//! Userspace TCP/IP stack core for XRustCore.
//!
//! `xrustcore-tun` implements IPv4/IPv6, TCP, UDP and ICMP packet codecs and a
//! single-owner protocol engine usable as a netstack for WireGuard, MASQUE,
//! TUN and future proxy/runtime integrations. It never touches an OS TUN
//! device and forbids unsafe code.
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

#![forbid(unsafe_code)]

pub mod checksum;
pub mod icmp;
pub mod ip;
pub mod platform;
pub mod tcp;
pub mod udp;

mod async_stack;
mod config;
mod device;
mod egress;
mod engine;
mod error;
mod rng;
mod stream;
mod tcp_conn;

pub use async_stack::{DeviceError, InterfaceRef, IpDevice, MemoryTun, Stack};
pub use config::Reject443Event;
pub use config::{
    Config, DEFAULT_DELAYED_ACK, DEFAULT_IDLE_TIMEOUT, DEFAULT_LINGER_TIMEOUT,
    DEFAULT_MAX_ACCEPT_BACKLOG, DEFAULT_MAX_HANDSHAKES, DEFAULT_MAX_RETRANSMITS,
    DEFAULT_MAX_UDP_FLOWS, DEFAULT_PROBE_INTERVAL, DEFAULT_RECEIVE_WINDOW, DEFAULT_RTO_INITIAL,
    DEFAULT_RTO_MAX, DEFAULT_RTO_MIN, DEFAULT_SEND_BUFFER, DEFAULT_SYN_RETRIES,
    DEFAULT_UDP_IDLE_TIMEOUT, DEFAULT_UDP_QUEUE_BYTES, DEFAULT_UDP_QUEUE_DATAGRAMS, IpPrefix,
    LARGE_RECEIVE_WINDOW, LARGE_SEND_BUFFER, Mode, Route, WINDOW_SHIFT,
};
pub use device::NativeTun;
pub use engine::Engine;
pub use error::{Error, PacketError, Result};
pub use ip::{DEFAULT_FRAGMENT_TIMEOUT, DEFAULT_MAX_FRAGMENTS, DEFAULT_MTU};
pub use stream::{IncomingDatagram, IncomingTcp, IncomingUdp, TcpStream, UdpFlow, UdpSocket};
