//! Native OS TUN packet device backed by `tokio-tun` on Unix or Wintun on Windows.
//!
//! Linux can create a transient TUN interface from the configured name, MTU,
//! addresses and up state, optionally with `IFF_VNET_HDR`/`TUNSETOFFLOAD`
//! (TSO/GSO/GRO) and `IFF_MULTI_QUEUE` queues. macOS and FreeBSD create
//! transient single-queue tunnels. Unix targets can also adopt an
//! already-open descriptor through [`NativeTun::from_owned_fd`]. Linux and
//! Android can also duplicate an application-owned descriptor.

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
))]
mod fd {
    #![allow(unsafe_code)]

    use std::{
        io,
        os::fd::{FromRawFd, OwnedFd, RawFd},
    };

    pub(super) fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
        // SAFETY: F_DUPFD_CLOEXEC takes an integer and returns a fresh descriptor
        // owned by the caller, or -1. It never takes ownership of `fd`.
        let copy = unsafe { nix::libc::fcntl(fd, nix::libc::F_DUPFD_CLOEXEC, 0) };
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `copy` is the freshly allocated descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(copy) })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn interface(fd: RawFd) -> io::Result<(crate::InterfaceRef, u16)> {
        use nix::{libc, net::if_::if_nametoindex};
        use std::ffi::CStr;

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
        Ok((
            crate::InterfaceRef {
                name: name.to_owned(),
                index: if_nametoindex(name)?,
            },
            flags,
        ))
    }

    #[cfg(test)]
    #[test]
    fn duplicate_closes_only_its_own_descriptor() {
        use std::{os::fd::AsRawFd, os::unix::net::UnixDatagram};

        let (owner, peer) = UnixDatagram::pair().unwrap();
        let copy = duplicate(owner.as_raw_fd()).unwrap();
        assert_ne!(copy.as_raw_fd(), owner.as_raw_fd());
        // SAFETY: F_GETFD reads flags on the live descriptor.
        let flags = unsafe { nix::libc::fcntl(copy.as_raw_fd(), nix::libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & nix::libc::FD_CLOEXEC, 0);
        drop(copy);
        owner.send(b"still owned").unwrap();
        assert_eq!(peer.recv(&mut [0; 32]).unwrap(), 11);
        assert!(duplicate(-1).is_err());
    }
}

#[cfg(target_os = "linux")]
#[path = "linux_fd.rs"]
mod linux_fd;

/// Options for native TUN creation (offload and multiqueue are Linux-only).
///
/// Offload is enabled by default and falls back to TCP-only offload and then
/// plain packets if the running kernel rejects `TUNSETOFFLOAD`; `queues > 1`
/// opens an `IFF_MULTI_QUEUE` device with one queue descriptor per returned
/// [`NativeTun`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeTunOptions {
    pub queues: usize,
    pub offload: bool,
}

impl Default for NativeTunOptions {
    fn default() -> Self {
        Self {
            queues: 1,
            offload: true,
        }
    }
}

impl NativeTunOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn queues(mut self, queues: usize) -> Self {
        self.queues = queues;
        self
    }

    pub fn offload(mut self, offload: bool) -> Self {
        self.offload = offload;
        self
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
))]
mod native {
    use std::{
        collections::VecDeque,
        io,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use async_trait::async_trait;
    use tokio::sync::watch;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::os::fd::AsRawFd;

    use crate::{
        DeviceError, InterfaceRef, IpDevice, IpPrefix, NativeTunOptions, TunPacket,
        virtio::VirtioNetHdr,
    };

    /// Receive buffer large enough for the largest IP packet plus a Linux
    /// virtio-net header (GSO superpackets can be ~64 KiB).
    const PACKET_CAPACITY: usize = 66_000;

    enum Inner {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        Tun(tokio_tun::Tun),
        Queue(tokio_tun::TunQueue),
        #[cfg(target_os = "linux")]
        ExtendedQueue(super::linux_fd::ExtendedQueue),
    }

    /// A native TUN device implementing [`IpDevice`].
    pub struct NativeTun {
        inner: Inner,
        interface: Option<InterfaceRef>,
        closed: watch::Sender<bool>,
        is_closed: AtomicBool,
        vnet_len: usize,
        offload_mask: u32,
        pending_raw: Mutex<VecDeque<Vec<u8>>>,
    }

    impl std::fmt::Debug for NativeTun {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NativeTun")
                .field("closed", &self.is_closed.load(Ordering::Acquire))
                .field("vnet_hdr_len", &self.vnet_len)
                .field("offload_features", &self.offload_mask)
                .finish_non_exhaustive()
        }
    }

    #[cfg(target_os = "linux")]
    fn offload_unsupported(error: &io::Error) -> bool {
        use nix::errno::Errno;
        matches!(
            error.kind(),
            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
        ) || matches!(
            error.raw_os_error(),
            Some(code)
                if code == Errno::EINVAL as i32
                    || code == Errno::EOPNOTSUPP as i32
                    || code == Errno::ENOTSUP as i32
        )
    }

    impl NativeTun {
        /// Creates a new TUN device with the
        /// requested name, MTU, interface addresses and up state. Offload
        /// (`IFF_VNET_HDR` + `TUNSETOFFLOAD`) on Linux is attempted first and falls
        /// back to plain packet framing when unsupported. The first queue is
        /// returned for single-queue creation.
        ///
        /// Must be called inside a Tokio runtime with I/O enabled.
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        pub fn create(
            name: &str,
            mtu: usize,
            addresses: &[IpPrefix],
            up: bool,
        ) -> io::Result<Self> {
            let mut tuns =
                Self::create_with_options(name, mtu, addresses, up, NativeTunOptions::default())?;
            tuns.pop()
                .ok_or_else(|| io::Error::other("TUN creation returned no queues"))
        }

        /// Creates one or more Linux TUN queues. With `options.queues > 1`
        /// the interface is opened with `IFF_MULTI_QUEUE` and every returned
        /// `NativeTun` owns one queue descriptor of the same interface.
        ///
        /// Must be called inside a Tokio runtime with I/O enabled.
        #[cfg(target_os = "linux")]
        pub fn create_with_options(
            name: &str,
            mtu: usize,
            addresses: &[IpPrefix],
            up: bool,
            options: NativeTunOptions,
        ) -> io::Result<Vec<Self>> {
            if tokio::runtime::Handle::try_current().is_err() {
                return Err(io::Error::other(
                    "native TUN creation requires a Tokio runtime",
                ));
            }
            if !(1..=256).contains(&options.queues) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUN queue count must be between 1 and 256",
                ));
            }
            let mtu = i32::try_from(mtu).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU is out of range")
            })?;
            let build = |features: Option<u32>| -> io::Result<Vec<tokio_tun::Tun>> {
                let mut builder = tokio_tun::TunBuilder::new().name(name).mtu(mtu);
                if options.queues > 1 {
                    builder = builder.queues(options.queues);
                }
                for prefix in addresses {
                    builder = builder.address(prefix.address(), prefix.bits());
                }
                if up {
                    builder = builder.up();
                }
                if let Some(features) = features {
                    builder = builder.offload_features(features);
                }
                builder.build()
            };
            use crate::virtio::{DEFAULT_OFFLOAD_FEATURES, TCP_OFFLOAD_FEATURES};
            let attempts: &[Option<u32>] = if options.offload {
                &[
                    Some(DEFAULT_OFFLOAD_FEATURES),
                    Some(TCP_OFFLOAD_FEATURES),
                    None,
                ]
            } else {
                &[None]
            };
            let mut tuns = None;
            for &features in attempts {
                match build(features) {
                    Ok(built) => {
                        tuns = Some(built);
                        break;
                    }
                    Err(error)
                        if options.offload && features.is_some() && offload_unsupported(&error) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            let tuns = tuns.ok_or_else(|| {
                io::Error::other("TUN creation failed for every offload capability")
            })?;
            let first = tuns
                .first()
                .ok_or_else(|| io::Error::other("TUN builder returned no queues"))?;
            let iface_name = first.name().to_owned();
            let iface_index = first.index()?;
            let interface = Some(InterfaceRef {
                name: iface_name,
                index: iface_index,
            });
            let mut result = Vec::with_capacity(tuns.len());
            for tun in tuns {
                #[cfg(target_os = "linux")]
                let (vnet_hdr_len, offload_features) = (tun.vnet_hdr_len(), tun.offload_features());
                #[cfg(not(target_os = "linux"))]
                let (vnet_hdr_len, offload_features) = (0, 0);
                let (closed, _) = watch::channel(false);
                result.push(Self {
                    inner: Inner::Tun(tun),
                    interface: interface.clone(),
                    closed,
                    is_closed: AtomicBool::new(false),
                    vnet_len: vnet_hdr_len,
                    offload_mask: offload_features,
                    pending_raw: Mutex::new(VecDeque::new()),
                });
            }
            Ok(result)
        }

        /// Creates a single transient tunnel. BSD `addresses` are gateways,
        /// with the next IPv4 address assigned to the host. tokio-tun handles
        /// the four-byte big-endian AF header on utun and enables TUNSIFHEAD
        /// on FreeBSD, so recv/send below always see just the IP payload.
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        pub fn create_with_options(
            name: &str,
            mtu: usize,
            addresses: &[IpPrefix],
            up: bool,
            options: NativeTunOptions,
        ) -> io::Result<Vec<Self>> {
            tokio::runtime::Handle::try_current()
                .map_err(|_| io::Error::other("native TUN creation requires a Tokio runtime"))?;
            if options.queues != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "BSD TUN requires one queue",
                ));
            }
            let (tun, interface) = crate::platform::bsd::create(name, mtu, addresses, up)?;
            Ok(vec![Self {
                inner: Inner::Tun(tun),
                interface: Some(interface),
                closed: watch::channel(false).0,
                is_closed: AtomicBool::new(false),
                vnet_len: 0,
                offload_mask: 0,
                pending_raw: Mutex::default(),
            }])
        }

        /// Adopts an owned TUN queue descriptor (Linux, Android, macOS/iOS or
        /// FreeBSD). The descriptor must already be attached to a TUN device
        /// and carry raw IP packets; ownership transfers to this device.
        ///
        /// On Linux the virtio-net framing configured on the descriptor is
        /// detected through `TUNGETIFF`/`TUNGETVNETHDRSZ`; offload feature
        /// bits are unknown for an externally configured descriptor.
        ///
        /// Must be called inside a Tokio runtime with I/O enabled.
        #[cfg(unix)]
        pub fn from_owned_fd(fd: std::os::fd::OwnedFd) -> io::Result<Self> {
            if tokio::runtime::Handle::try_current().is_err() {
                return Err(io::Error::other(
                    "native TUN descriptor requires a Tokio runtime",
                ));
            }
            #[cfg(target_os = "linux")]
            let interface = match super::linux_fd::interface(fd.as_raw_fd(), false) {
                Ok((interface, true)) => {
                    let len = super::linux_fd::vnet_len(fd.as_raw_fd())?;
                    if len > crate::VIRTIO_NET_HDR_LEN {
                        super::linux_fd::interface(fd.as_raw_fd(), true)?;
                        return Self::wrap_extended_fd(fd, interface, len);
                    }
                    Some(interface)
                }
                Ok((interface, false)) => Some(interface),
                Err(_) => None,
            };
            #[cfg(target_os = "android")]
            let interface = super::fd::interface(fd.as_raw_fd())
                .ok()
                .map(|(iface, _)| iface);
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let interface = None;
            Self::wrap_fd(fd, interface)
        }

        /// Validates and duplicates an inherited Linux TUN queue. Closing
        /// this device leaves the original descriptor with its owner.
        #[cfg(target_os = "linux")]
        pub fn from_inherited_fd(fd: std::os::fd::RawFd, expected_name: &str) -> io::Result<Self> {
            if tokio::runtime::Handle::try_current().is_err() {
                return Err(io::Error::other(
                    "native TUN descriptor requires a Tokio runtime",
                ));
            }
            let fd = super::fd::duplicate(fd)?;
            let (interface, has_vnet) = super::linux_fd::interface(fd.as_raw_fd(), true)?;
            if !expected_name.is_empty() && expected_name != interface.name {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "TUN device name {} does not match configured name {expected_name}",
                        interface.name
                    ),
                ));
            }
            if has_vnet {
                let len = super::linux_fd::vnet_len(fd.as_raw_fd())?;
                if len > crate::VIRTIO_NET_HDR_LEN {
                    return Self::wrap_extended_fd(fd, interface, len);
                }
            }
            Self::wrap_fd(fd, Some(interface))
        }

        /// Duplicates a platform TUN descriptor. The application (for example
        /// Android's VpnService) retains ownership of its original descriptor.
        #[cfg(not(target_os = "linux"))]
        pub fn from_inherited_fd(fd: std::os::fd::RawFd) -> io::Result<Self> {
            Self::from_owned_fd(super::fd::duplicate(fd)?)
        }

        #[cfg(target_os = "linux")]
        fn wrap_extended_fd(
            fd: std::os::fd::OwnedFd,
            interface: InterfaceRef,
            len: usize,
        ) -> io::Result<Self> {
            Ok(Self {
                inner: Inner::ExtendedQueue(super::linux_fd::ExtendedQueue::new(fd, len)?),
                interface: Some(interface),
                closed: watch::channel(false).0,
                is_closed: AtomicBool::new(false),
                vnet_len: len,
                offload_mask: 0,
                pending_raw: Mutex::default(),
            })
        }

        fn wrap_fd(fd: std::os::fd::OwnedFd, interface: Option<InterfaceRef>) -> io::Result<Self> {
            let queue = tokio_tun::TunQueue::new(fd)?;
            #[cfg(target_os = "linux")]
            let vnet_hdr_len = queue.vnet_hdr_len();
            #[cfg(not(target_os = "linux"))]
            let vnet_hdr_len = 0;
            let (closed, _) = watch::channel(false);
            Ok(Self {
                inner: Inner::Queue(queue),
                interface,
                closed,
                is_closed: AtomicBool::new(false),
                vnet_len: vnet_hdr_len,
                offload_mask: 0,
                pending_raw: Mutex::new(VecDeque::new()),
            })
        }

        /// Adopts several owned queue descriptors sharing one multi-queue TUN
        /// interface. Each descriptor must carry the same framing.
        #[cfg(unix)]
        pub fn from_owned_fds(fds: Vec<std::os::fd::OwnedFd>) -> io::Result<Vec<Self>> {
            if fds.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "at least one TUN descriptor is required",
                ));
            }
            fds.into_iter().map(Self::from_owned_fd).collect()
        }

        fn is_closed(&self) -> bool {
            self.is_closed.load(Ordering::Acquire)
        }

        /// Returns whether this device carries Linux virtio-net headers.
        pub fn vnet_hdr_len(&self) -> usize {
            self.vnet_len
        }

        /// Returns the requested Linux offload feature mask (0 for raw queues
        /// and externally supplied descriptors).
        pub fn offload_features(&self) -> u32 {
            self.offload_mask
        }

        async fn recv_buf(&self, buf: &mut [u8]) -> io::Result<TunPacket> {
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
            let packet = match &self.inner {
                Inner::Tun(tun) => tun.recv(buf).await?,
                Inner::Queue(queue) => queue.recv(buf).await?,
                #[cfg(target_os = "linux")]
                Inner::ExtendedQueue(queue) => return queue.recv(buf).await,
            };
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let packet = match &self.inner {
                Inner::Queue(queue) => queue.recv(buf).await?,
            };
            #[cfg(target_os = "linux")]
            let header = packet.offload_header().map(|header| VirtioNetHdr {
                flags: header.flags,
                gso_type: header.gso_type,
                hdr_len: header.hdr_len,
                gso_size: header.gso_size,
                csum_start: header.csum_start,
                csum_offset: header.csum_offset,
                num_buffers: 0,
            });
            #[cfg(not(target_os = "linux"))]
            let header = None;
            Ok(TunPacket {
                header,
                payload: packet.payload().to_vec(),
            })
        }

        async fn send_parts(&self, header: Option<VirtioNetHdr>, payload: &[u8]) -> io::Result<()> {
            #[cfg(target_os = "linux")]
            if let Some(header) = header {
                let tokio_header = tokio_tun::VirtioNetHeader {
                    flags: header.flags,
                    gso_type: header.gso_type,
                    hdr_len: header.hdr_len,
                    gso_size: header.gso_size,
                    csum_start: header.csum_start,
                    csum_offset: header.csum_offset,
                };
                let packet = tokio_tun::Packet::with_offload(payload, tokio_header);
                return match &self.inner {
                    Inner::Tun(tun) => tun.send(packet).await,
                    Inner::Queue(queue) => queue.send(packet).await,
                    Inner::ExtendedQueue(queue) => queue.send(Some(header), payload).await,
                };
            }
            #[cfg(not(target_os = "linux"))]
            if header.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "virtio-net offload is not supported on this platform",
                ));
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
            match &self.inner {
                Inner::Tun(tun) => tun.send(payload).await,
                Inner::Queue(queue) => queue.send(payload).await,
                #[cfg(target_os = "linux")]
                Inner::ExtendedQueue(queue) => queue.send(None, payload).await,
            }
            #[cfg(any(target_os = "android", target_os = "ios"))]
            match &self.inner {
                Inner::Queue(queue) => queue.send(payload).await,
            }
        }

        async fn read_raw_packet(&self) -> Result<Vec<u8>, DeviceError> {
            loop {
                if self.is_closed() {
                    return Err(DeviceError);
                }
                if let Some(packet) = {
                    let mut pending = self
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

        async fn write_raw_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
            let mut closed = self.closed.subscribe();
            if self.is_closed() {
                return Err(DeviceError);
            }
            let result = tokio::select! {
                biased;
                changed = closed.changed() => {
                    let _ = changed;
                    return Err(DeviceError);
                }
                result = self.send_parts(None, packet) => result,
            };
            result.map_err(|_| DeviceError)
        }
    }

    #[async_trait]
    impl IpDevice for NativeTun {
        async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
            self.read_raw_packet().await
        }

        async fn write_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
            self.write_raw_packet(packet).await
        }

        async fn close(&self) {
            if !self.is_closed.swap(true, Ordering::AcqRel) {
                self.closed.send_replace(true);
            }
        }

        fn interface_ref(&self) -> Option<InterfaceRef> {
            self.interface.clone()
        }

        fn vnet_hdr_len(&self) -> usize {
            self.vnet_len
        }

        fn offload_features(&self) -> u32 {
            self.offload_mask
        }

        async fn read_tun_packet(&self) -> Result<TunPacket, DeviceError> {
            let mut closed = self.closed.subscribe();
            if self.is_closed() {
                return Err(DeviceError);
            }
            let mut buf = vec![0u8; PACKET_CAPACITY];
            let packet = tokio::select! {
                biased;
                changed = closed.changed() => {
                    let _ = changed;
                    return Err(DeviceError);
                }
                result = self.recv_buf(&mut buf) => match result {
                    Ok(packet) => packet,
                    Err(_) => return Err(DeviceError),
                },
            };
            if packet.payload.is_empty() {
                return Err(DeviceError);
            }
            Ok(packet)
        }

        async fn write_tun_packet(&self, packet: TunPacket) -> Result<(), DeviceError> {
            let mut closed = self.closed.subscribe();
            if self.is_closed() {
                return Err(DeviceError);
            }
            if packet.header.is_some() && self.vnet_len == 0 {
                return Err(DeviceError);
            }
            let result = tokio::select! {
                biased;
                changed = closed.changed() => {
                    let _ = changed;
                    return Err(DeviceError);
                }
                result = self.send_parts(packet.header, &packet.payload) => result,
            };
            result.map_err(|_| DeviceError)
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
))]
pub use native::NativeTun;

#[cfg(windows)]
pub use crate::platform::windows::NativeTun;

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
)))]
mod unsupported {
    use async_trait::async_trait;

    use crate::{DeviceError, IpDevice};

    /// Placeholder on platforms without a native TUN backend; attach a custom
    /// [`IpDevice`] through the runtime instead.
    #[derive(Debug, Default)]
    pub struct NativeTun;

    impl NativeTun {
        #[cfg(unix)]
        pub fn from_owned_fd(_fd: std::os::fd::OwnedFd) -> std::io::Result<Self> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "native TUN descriptor is not supported on this platform",
            ))
        }

        #[cfg(unix)]
        pub fn from_owned_fds(_fds: Vec<std::os::fd::OwnedFd>) -> std::io::Result<Vec<Self>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "native TUN descriptor is not supported on this platform",
            ))
        }

        pub fn vnet_hdr_len(&self) -> usize {
            0
        }

        pub fn offload_features(&self) -> u32 {
            0
        }
    }

    #[async_trait]
    impl IpDevice for NativeTun {
        async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
            Err(DeviceError)
        }

        async fn write_packet(&self, _packet: &[u8]) -> Result<(), DeviceError> {
            Err(DeviceError)
        }

        async fn close(&self) {}
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
)))]
pub use unsupported::NativeTun;

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd"
)))]
impl NativeTun {
    /// Creates a native TUN device when the current platform supports
    /// allocation; other platforms require an attached [`crate::IpDevice`].
    pub fn create(
        _name: &str,
        _mtu: usize,
        _addresses: &[crate::IpPrefix],
        _up: bool,
    ) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "native TUN creation is unavailable on this platform",
        ))
    }

    pub fn create_with_options(
        name: &str,
        mtu: usize,
        addresses: &[crate::IpPrefix],
        up: bool,
        _options: crate::NativeTunOptions,
    ) -> std::io::Result<Vec<Self>> {
        Self::create(name, mtu, addresses, up).map(|tun| vec![tun])
    }
}
