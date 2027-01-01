//! Outgoing packet construction and queue.

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
};

use crate::{
    config::Config,
    error::Error,
    ip::{PROTO_TCP, PROTO_UDP, fragment_packet, write_ipv4_header, write_ipv6_header},
    rng::Rng,
    udp::build_udp_datagram,
};

pub(crate) struct Egress {
    out: VecDeque<OutgoingPacket>,
    rng: Rng,
    identification: [u32; 64],
}

pub(crate) struct OutgoingPacket {
    pub(crate) bytes: Vec<u8>,
    pub(crate) reject_udp_443: bool,
}

impl Egress {
    pub(crate) fn new(mut rng: Rng) -> Self {
        let mut identification = [0u32; 64];
        for id in &mut identification {
            *id = rng.next_u32();
        }
        Self {
            out: VecDeque::new(),
            rng,
            identification,
        }
    }

    pub(crate) fn rng_mut(&mut self) -> &mut Rng {
        &mut self.rng
    }

    pub(crate) fn poll_transmit(&mut self) -> Option<OutgoingPacket> {
        self.out.pop_front()
    }

    pub(crate) fn transmit_len(&self) -> usize {
        self.out.len()
    }

    pub(crate) fn clear(&mut self) {
        self.out.clear();
    }

    pub(crate) fn push_packet(&mut self, packet: Vec<u8>) {
        self.out.push_back(OutgoingPacket {
            bytes: packet,
            reject_udp_443: false,
        });
    }

    pub(crate) fn mark_reject_udp_443(&mut self) {
        if let Some(packet) = self.out.back_mut() {
            packet.reject_udp_443 = true;
        }
    }

    fn next_identification(&mut self, destination: IpAddr) -> u32 {
        let (last, previous) = match destination {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                (octets[3], octets[2])
            }
            IpAddr::V6(v6) => {
                let octets = v6.octets();
                (octets[15], octets[14])
            }
        };
        let index = usize::from(last ^ (previous << 3)) % self.identification.len();
        let value = self.identification[index].wrapping_add(1);
        self.identification[index] = value;
        value
    }

    /// Writes an IP packet for a non-TCP protocol (UDP/ICMP), fragmenting it
    /// when it exceeds the MTU. Every packet receives the next identification
    /// from its destination bucket (used as IPv4 ID and IPv6 fragment ID).
    pub(crate) fn write_ip(
        &mut self,
        config: &Config,
        protocol: u8,
        source: IpAddr,
        destination: IpAddr,
        payload: &[u8],
    ) -> Result<(), Error> {
        let id = self.next_identification(destination);
        match (source, destination) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let total = 20usize
                    .checked_add(payload.len())
                    .filter(|&len| len <= usize::from(u16::MAX))
                    .ok_or(Error::Packet(crate::PacketError::Length))?;
                let mut packet = vec![0u8; total];
                let mut header = [0u8; 20];
                write_ipv4_header(
                    &mut header,
                    src,
                    dst,
                    protocol,
                    total as u16,
                    64,
                    id as u16,
                    0,
                    false,
                );
                packet[..20].copy_from_slice(&header);
                packet[20..].copy_from_slice(payload);
                if packet.len() > config.mtu {
                    let fragments = fragment_packet(&packet, config.mtu, Some(id))?;
                    for fragment in fragments {
                        self.push_packet(fragment);
                    }
                } else {
                    self.push_packet(packet);
                }
                Ok(())
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let payload_len = u16::try_from(payload.len())
                    .map_err(|_| Error::Packet(crate::PacketError::Length))?;
                let mut packet = vec![0u8; 40 + payload.len()];
                let mut header = [0u8; 40];
                write_ipv6_header(&mut header, src, dst, protocol, payload_len, 64);
                packet[..40].copy_from_slice(&header);
                packet[40..].copy_from_slice(payload);
                if packet.len() > config.mtu {
                    let fragments = fragment_packet(&packet, config.mtu, Some(id))?;
                    for fragment in fragments {
                        self.push_packet(fragment);
                    }
                } else {
                    self.push_packet(packet);
                }
                Ok(())
            }
            _ => Err(Error::Packet(crate::PacketError::Length)),
        }
    }

    pub(crate) fn write_udp(
        &mut self,
        config: &Config,
        payload: &[u8],
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<(), Error> {
        let segment = build_udp_datagram(
            source.ip(),
            destination.ip(),
            source.port(),
            destination.port(),
            payload,
        )?;
        self.write_ip(config, PROTO_UDP, source.ip(), destination.ip(), &segment)
    }

    /// Writes an unfragmented TCP segment with DF set (IPv4), matching the Go
    /// stack. Segments larger than the MTU are rejected.
    pub(crate) fn write_tcp(
        &mut self,
        config: &Config,
        local: SocketAddr,
        remote: SocketAddr,
        segment: &[u8],
    ) -> Result<(), Error> {
        match (local.ip(), remote.ip()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let total = 20usize
                    .checked_add(segment.len())
                    .filter(|&len| len <= usize::from(u16::MAX))
                    .ok_or(Error::Packet(crate::PacketError::Length))?;
                if total > config.mtu {
                    return Err(Error::Packet(crate::PacketError::Mtu));
                }
                let mut packet = vec![0u8; total];
                let mut header = [0u8; 20];
                write_ipv4_header(
                    &mut header,
                    src,
                    dst,
                    PROTO_TCP,
                    total as u16,
                    64,
                    0,
                    0,
                    true,
                );
                packet[..20].copy_from_slice(&header);
                packet[20..].copy_from_slice(segment);
                self.push_packet(packet);
                Ok(())
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let total = 40usize
                    .checked_add(segment.len())
                    .filter(|&len| len <= usize::from(u16::MAX))
                    .ok_or(Error::Packet(crate::PacketError::Length))?;
                if total > config.mtu {
                    return Err(Error::Packet(crate::PacketError::Mtu));
                }
                let payload_len = u16::try_from(segment.len())
                    .map_err(|_| Error::Packet(crate::PacketError::Length))?;
                let mut packet = vec![0u8; total];
                let mut header = [0u8; 40];
                write_ipv6_header(&mut header, src, dst, PROTO_TCP, payload_len, 64);
                packet[..40].copy_from_slice(&header);
                packet[40..].copy_from_slice(segment);
                self.push_packet(packet);
                Ok(())
            }
            _ => Err(Error::Packet(crate::PacketError::Length)),
        }
    }
}
