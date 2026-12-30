//! Native OS TUN packet device backed by the safe `tokio-tun` crate.
//!
//! Linux can create a transient TUN interface from the configured name, MTU,
//! addresses and up state. Unix targets can also adopt an already-open
//! descriptor through [`NativeTun::from_owned_fd`]; obtaining that descriptor
//! from an environment variable is left to an unsafe-capable embedding layer,
//! keeping this crate free of raw file descriptor conversion.

#[cfg(not(target_os = "linux"))]
use std::io;

#[cfg(not(target_os = "linux"))]
use crate::IpPrefix;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
))]
mod native {
    use std::{
        io,
        sync::atomic::{AtomicBool, Ordering},
    };

    use async_trait::async_trait;
    use tokio::sync::watch;

    use crate::{DeviceError, InterfaceRef, IpDevice, IpPrefix};

    /// Receive buffer large enough for the largest IP packet plus an optional
    /// Linux virtio-net/tun_pi prefix on an externally supplied descriptor.
    const PACKET_CAPACITY: usize = 65_550;

    enum Inner {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        Tun(tokio_tun::Tun),
        Queue(tokio_tun::TunQueue),
    }

    /// A native TUN device implementing [`IpDevice`].
    pub struct NativeTun {
        inner: Inner,
        interface: Option<InterfaceRef>,
        closed: watch::Sender<bool>,
        is_closed: AtomicBool,
    }

    impl std::fmt::Debug for NativeTun {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NativeTun")
                .field("closed", &self.is_closed.load(Ordering::Acquire))
                .finish_non_exhaustive()
        }
    }

    impl NativeTun {
        /// Creates a new Linux TUN device (`IFF_TUN | IFF_NO_PI`) with the
        /// requested name, MTU, interface addresses and up state.
        ///
        /// Must be called inside a Tokio runtime with I/O enabled.
        #[cfg(target_os = "linux")]
        pub fn create(
            name: &str,
            mtu: usize,
            addresses: &[IpPrefix],
            up: bool,
        ) -> io::Result<Self> {
            if tokio::runtime::Handle::try_current().is_err() {
                return Err(io::Error::other(
                    "native TUN creation requires a Tokio runtime",
                ));
            }
            let mtu = i32::try_from(mtu).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU is out of range")
            })?;
            let mut builder = tokio_tun::TunBuilder::new().name(name).mtu(mtu);
            for prefix in addresses {
                builder = builder.address(prefix.address(), prefix.bits());
            }
            if up {
                builder = builder.up();
            }
            let tun = builder.build_one()?;
            let name = tun.name().to_owned();
            let index = tun.index()?;
            let (closed, _) = watch::channel(false);
            Ok(Self {
                inner: Inner::Tun(tun),
                interface: Some(InterfaceRef { name, index }),
                closed,
                is_closed: AtomicBool::new(false),
            })
        }

        /// Adopts an owned TUN queue descriptor (Linux, Android, macOS/iOS or
        /// FreeBSD). The descriptor must already be attached to a TUN device
        /// and carry raw IP packets; ownership transfers to this device.
        ///
        /// Must be called inside a Tokio runtime with I/O enabled.
        #[cfg(unix)]
        pub fn from_owned_fd(fd: std::os::fd::OwnedFd) -> io::Result<Self> {
            if tokio::runtime::Handle::try_current().is_err() {
                return Err(io::Error::other(
                    "native TUN descriptor requires a Tokio runtime",
                ));
            }
            let queue = tokio_tun::TunQueue::new(fd)?;
            let (closed, _) = watch::channel(false);
            Ok(Self {
                inner: Inner::Queue(queue),
                interface: None,
                closed,
                is_closed: AtomicBool::new(false),
            })
        }

        fn is_closed(&self) -> bool {
            self.is_closed.load(Ordering::Acquire)
        }

        async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            let packet = match &self.inner {
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
                Inner::Tun(tun) => tun.recv(buf).await?,
                Inner::Queue(queue) => queue.recv(buf).await?,
            };
            Ok(packet.payload().len())
        }

        async fn send(&self, packet: &[u8]) -> io::Result<()> {
            match &self.inner {
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
                Inner::Tun(tun) => tun.send(packet).await,
                Inner::Queue(queue) => queue.send(packet).await,
            }
        }
    }

    #[async_trait]
    impl IpDevice for NativeTun {
        async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
            if self.is_closed() {
                return Err(DeviceError);
            }
            let mut closed = self.closed.subscribe();
            let mut buf = vec![0u8; PACKET_CAPACITY];
            let len = tokio::select! {
                biased;
                changed = closed.changed() => {
                    let _ = changed;
                    return Err(DeviceError);
                }
                result = self.recv(&mut buf) => match result {
                    Ok(len) => len,
                    Err(_) => return Err(DeviceError),
                },
            };
            if len == 0 {
                return Err(DeviceError);
            }
            buf.truncate(len);
            Ok(buf)
        }

        async fn write_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
            if self.is_closed() {
                return Err(DeviceError);
            }
            self.send(packet).await.map_err(|_| DeviceError)
        }

        async fn close(&self) {
            if !self.is_closed.swap(true, Ordering::AcqRel) {
                self.closed.send_replace(true);
            }
        }

        fn interface_ref(&self) -> Option<InterfaceRef> {
            self.interface.clone()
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

#[cfg(not(any(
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
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
)))]
pub use unsupported::NativeTun;

#[cfg(not(target_os = "linux"))]
impl NativeTun {
    /// Creates a native TUN device when the current platform supports
    /// allocation; other platforms require an attached [`crate::IpDevice`].
    pub fn create(
        _name: &str,
        _mtu: usize,
        _addresses: &[IpPrefix],
        _up: bool,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native TUN creation is only implemented on Linux",
        ))
    }
}
