//! Linux descriptor operations for externally created TUN queues.

#![allow(unsafe_code)]

use std::{
    ffi::CStr,
    fs::File,
    io::{self, IoSlice, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

use nix::{libc, net::if_::if_nametoindex};
use tokio::io::unix::AsyncFd;

use crate::{InterfaceRef, TunPacket, VIRTIO_NET_HDR_LEN, VirtioNetHdr};

// Go reserves this much packet headroom and accepts any negotiated size
// between the base header length and this bound.
const MAX_VNET_LEN: usize = 16;

pub(super) fn vnet_len(fd: RawFd) -> io::Result<usize> {
    let mut len = 0i32;
    // SAFETY: TUNGETVNETHDRSZ writes one int to this live output slot.
    if unsafe { libc::ioctl(fd, libc::TUNGETVNETHDRSZ, &mut len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(len)
        .ok()
        .filter(|len| (VIRTIO_NET_HDR_LEN..=MAX_VNET_LEN).contains(len))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported virtio-net header size: {len}"),
            )
        })
}

/// tokio-tun's queue only supports a 10-byte header. Use raw packet I/O
/// for a wider inherited header without changing the owner's TUN settings.
pub(super) struct ExtendedQueue {
    fd: AsyncFd<File>,
    len: usize,
}

impl ExtendedQueue {
    pub(super) fn new(fd: OwnedFd, len: usize) -> io::Result<Self> {
        // SAFETY: fcntl only reads or updates status flags on this open fd.
        // As with tokio-tun, O_NONBLOCK also affects the owner's duplicate.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: File owns a stable descriptor now set to nonblocking mode.
        let fd = unsafe { AsyncFd::register(File::from(fd)) }.map_err(io::Error::from)?;
        Ok(Self { fd, len })
    }

    pub(super) async fn recv(&self, buf: &mut [u8]) -> io::Result<TunPacket> {
        let n = self
            .fd
            .async_io(tokio::io::Interest::READABLE, |mut file| file.read(buf))
            .await?;
        let frame = &buf[..n];
        let (header, _) = VirtioNetHdr::parse_prefix(frame, VIRTIO_NET_HDR_LEN)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let payload = frame.get(self.len..).ok_or(io::ErrorKind::InvalidData)?;
        Ok(TunPacket {
            header: Some(header),
            payload: payload.to_vec(),
        })
    }

    pub(super) async fn send(&self, header: Option<VirtioNetHdr>, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut bytes = [0; MAX_VNET_LEN];
        header
            .unwrap_or_default()
            .encode(&mut bytes, VIRTIO_NET_HDR_LEN)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let parts = [IoSlice::new(&bytes[..self.len]), IoSlice::new(data)];
        let n = self
            .fd
            .async_io(tokio::io::Interest::WRITABLE, |mut file| {
                file.write_vectored(&parts)
            })
            .await?;
        if n != self.len + data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

pub(super) fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC takes an integer and returns a fresh descriptor
    // owned by the caller, or -1. It never takes ownership of `fd`.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `copy` is the freshly allocated descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

pub(super) fn interface(fd: RawFd, require_no_pi: bool) -> io::Result<(InterfaceRef, bool)> {
    // SAFETY: ifreq is an array and a C union of POD fields; all zeroes are
    // valid and initialize the entire output buffer.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // SAFETY: a writable ifreq lives through this TUNGETIFF call.
    if unsafe { libc::ioctl(fd, libc::TUNGETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful TUNGETIFF initialized the flags member.
    let flags = unsafe { request.ifr_ifru.ifru_flags as u16 };
    if flags & libc::IFF_TUN as u16 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a TUN device",
        ));
    }
    let name_bytes = request.ifr_name.map(|byte| byte.to_ne_bytes()[0]);
    let name = CStr::from_bytes_until_nul(&name_bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        .to_str()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if require_no_pi {
        // TUNGETIFF can set IFF_NOFILTER, which aliases IFF_NO_PI. Prefer
        // the actual device flags from sysfs when they are available.
        let flags = std::fs::read_to_string(format!("/sys/class/net/{name}/tun_flags"))
            .ok()
            .and_then(|value| {
                let value = value.trim();
                let hex = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                    .unwrap_or(value);
                u32::from_str_radix(hex, 16).ok()
            })
            .unwrap_or(u32::from(flags));
        if flags & libc::IFF_NO_PI as u32 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN device must use IFF_NO_PI",
            ));
        }
    }
    Ok((
        InterfaceRef {
            name: name.to_owned(),
            index: if_nametoindex(name)?,
        },
        flags & libc::IFF_VNET_HDR as u16 != 0,
    ))
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;
    use crate::{IpDevice, NativeTun, VIRTIO_NET_HDR_F_NEEDS_CSUM};

    #[tokio::test]
    async fn extended_queue_keeps_ip_aligned_and_clears_padding() {
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 6,
            ..Default::default()
        };
        let data = b"\x45payload";
        for len in 11..=MAX_VNET_LEN {
            let (fd, peer) = UnixDatagram::pair().unwrap();
            let queue = ExtendedQueue::new(fd.into(), len).unwrap();
            let mut frame = header.to_bytes_10().unwrap().to_vec();
            frame.resize(len, 0xfd);
            frame.extend_from_slice(data);
            peer.send(&frame).unwrap();
            let mut buf = [0; 128];
            let received = queue.recv(&mut buf).await.unwrap();
            assert_eq!(received.header, Some(header));
            assert_eq!(received.payload, data);

            for outgoing in [None, Some(header)] {
                queue.send(outgoing, data).await.unwrap();
                let n = peer.recv(&mut buf).unwrap();
                assert_eq!(
                    &buf[..10],
                    &outgoing.unwrap_or_default().to_bytes_10().unwrap()
                );
                assert!(buf[10..len].iter().all(|byte| *byte == 0));
                assert_eq!(&buf[len..n], data);
            }

            peer.send(&frame[..len - 1]).unwrap();
            assert_eq!(
                queue.recv(&mut buf).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires Linux /dev/net/tun and CAP_NET_ADMIN in an isolated netns"]
    async fn adopts_extended_kernel_headers_without_reconfiguring_owner() {
        let mut queues = tokio_tun::TunBuilder::new()
            .name("xrtun-vnet")
            .offload()
            .build()
            .unwrap();
        let tun = queues.pop().unwrap();
        let fd = tun.as_raw_fd();
        for len in [12i32, 16] {
            // SAFETY: this test owns an unused TUN queue and passes a live int
            // to TUNSETVNETHDRSZ, which copies the new size from it.
            if unsafe { libc::ioctl(fd, libc::TUNSETVNETHDRSZ, &len) } < 0 {
                panic!("cannot set header size: {}", io::Error::last_os_error());
            }
            let inherited = NativeTun::from_inherited_fd(fd, tun.name()).unwrap();
            let adopted = NativeTun::from_owned_fd(duplicate(fd).unwrap()).unwrap();
            assert_eq!(inherited.vnet_hdr_len(), len as usize);
            assert_eq!(adopted.vnet_hdr_len(), len as usize);
            inherited.close().await;
            drop(inherited);
            drop(adopted);
            assert_eq!(vnet_len(fd).unwrap(), len as usize);
        }
    }
}
