//! Socket options shared by TCP/UDP listeners and dialers.
//!
//! The types mirror `xray.transport.internet.SocketConfig` without depending
//! on the generated protobuf crate. Platform-specific application lives in
//! this module so listeners and dialers validate options before touching a
//! socket.

use std::{io, net::SocketAddr, time::Duration};

use socket2::SockRef;

use crate::{
    Destination, Network, SocketError,
    keepalive::{TcpKeepAliveConfig, TcpKeepAliveError},
};

/// Xray `tproxy` mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TproxyMode {
    /// No transparent proxy handling.
    #[default]
    Off,
    /// Linux `IP_TRANSPARENT`: the accepted socket's local address is the
    /// original destination.
    Tproxy,
    /// Linux netfilter REDIRECT: query `SO_ORIGINAL_DST` on accepted sockets.
    Redirect,
}

impl TproxyMode {
    /// True for both transparent modes.
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// One `customSockopt` entry from the JSON/protobuf config.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CustomSockopt {
    pub system: String,
    pub network: String,
    pub level: String,
    pub opt: String,
    pub value: String,
    pub kind: String,
}

/// Resolved socket options from an inbound listener or outbound dialer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SocketOptions {
    pub mark: u32,
    pub interface: Option<String>,
    pub tproxy: TproxyMode,
    pub receive_original_destination: bool,
    /// Raw protobuf `tfo` value. Zero means "do not touch TFO", negative
    /// disables it, positive enables it (see [`Self::tfo_value`]).
    pub tcp_fast_open: i32,
    pub tcp_keepalive_idle: i32,
    pub tcp_keepalive_interval: i32,
    pub tcp_congestion: Option<String>,
    /// A positive TCP_WINDOW_CLAMP requires a safe setter, which the locked
    /// socket2, nix, and rustix versions do not provide.
    pub tcp_window_clamp: i32,
    pub tcp_user_timeout: i32,
    pub tcp_max_seg: i32,
    pub tcp_mptcp: bool,
    /// Arbitrary level/option pairs have no safe setter. Entries for other
    /// systems or socket families are ignored.
    pub custom_sockopt: Vec<CustomSockopt>,
}

impl SocketOptions {
    /// Go `SocketConfig.ParseTFOValue`: 0 is "leave untouched" (-1 here),
    /// negative disables (0), positive is the listen queue / enable value.
    pub const fn tfo_value(&self) -> i32 {
        match self.tcp_fast_open {
            0 => -1,
            value if value < 0 => 0,
            value => value,
        }
    }

    fn applicable_custom(&self, network: &str) -> Option<&CustomSockopt> {
        // Go only interprets custom options in these system socket callbacks.
        if !cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "windows"
        )) || network == "unix"
        {
            return None;
        }
        let current = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            std::env::consts::OS
        };
        self.custom_sockopt.iter().find(|custom| {
            (custom.system.is_empty() || custom.system == current)
                && network.starts_with(&custom.network)
        })
    }

    /// Whether any family-independent custom option applies on this target.
    pub fn has_applicable_custom_sockopt(&self, network: Network) -> bool {
        self.applicable_custom(network.as_str()).is_some()
    }

    fn validate_custom(&self, network: &str) -> Result<(), SocketError> {
        let Some(custom) = self.applicable_custom(network) else {
            return Ok(());
        };
        let reason = match (custom.opt.as_str(), custom.kind.as_str()) {
            ("", _) => "No opt!".into(),
            (_, "int" | "str") => {
                return Err(SocketError::UnsupportedOption {
                    option: "customSockopt",
                });
            }
            (_, kind) => format!("unknown CustomSockopt type: {kind}"),
        };
        Err(SocketError::InvalidOption {
            option: "customSockopt",
            reason,
        })
    }

    pub(crate) fn validate_custom_family(
        &self,
        network: Network,
        is_ipv6: bool,
    ) -> Result<(), SocketError> {
        self.validate_custom(match (network, is_ipv6) {
            (Network::Tcp, false) => "tcp4",
            (Network::Tcp, true) => "tcp6",
            (Network::Udp, false) => "udp4",
            (Network::Udp, true) => "udp6",
            (Network::Unix, _) => "unix",
        })
    }

    /// Validates options that cannot be applied on this target/role before
    /// any socket is created. `listener` selects inbound semantics.
    pub fn validate(
        &self,
        network: Network,
        listener: bool,
        outbound: bool,
    ) -> Result<(), SocketError> {
        let tcp = network == Network::Tcp;
        if tcp && self.tcp_window_clamp > 0 && cfg!(any(target_os = "linux", target_os = "android"))
        {
            return Err(SocketError::UnsupportedOption {
                option: "tcpWindowClamp",
            });
        }
        self.validate_custom(network.as_str())?;

        if tcp {
            let keepalive_ok =
                i64::from(self.tcp_keepalive_idle) * i64::from(self.tcp_keepalive_interval) >= 0;
            if !keepalive_ok {
                return Err(SocketError::InvalidOption {
                    option: "tcpKeepAliveIdle",
                    reason: TcpKeepAliveError {
                        idle: self.tcp_keepalive_idle,
                        interval: self.tcp_keepalive_interval,
                    }
                    .to_string(),
                });
            }
        }

        if self.tproxy.is_enabled() && !cfg!(any(target_os = "linux", target_os = "android")) {
            return Err(SocketError::UnsupportedOption { option: "tproxy" });
        }
        if listener
            && self.receive_original_destination
            && network == Network::Udp
            && !cfg!(any(target_os = "linux", target_os = "android"))
        {
            return Err(SocketError::UnsupportedOption {
                option: "receiveOriginalDestAddress",
            });
        }
        if self.mark != 0
            && !cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd"
            ))
        {
            return Err(SocketError::UnsupportedOption { option: "mark" });
        }
        if outbound
            && self
                .interface
                .as_deref()
                .is_some_and(|name| !name.is_empty())
            && !cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "fuchsia",
                target_os = "macos"
            ))
        {
            return Err(SocketError::UnsupportedOption {
                option: "interface",
            });
        }
        if tcp && listener && self.tfo_value() > 0 {
            // TCP_FASTOPEN (accept queue) is not exposed by socket2/nix/rustix
            // without an unsafe libc call. A negative value leaves the fresh
            // listener's queue at the kernel default (normally disabled).
            return Err(SocketError::UnsupportedOption {
                option: "tcpFastOpen",
            });
        }
        if tcp
            && outbound
            && self.tfo_value() >= 0
            && !cfg!(any(target_os = "linux", target_os = "android"))
        {
            return Err(SocketError::UnsupportedOption {
                option: "tcpFastOpen",
            });
        }
        if tcp
            && self
                .tcp_congestion
                .as_deref()
                .is_some_and(|name| !name.is_empty())
            && !cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd"
            ))
        {
            return Err(SocketError::UnsupportedOption {
                option: "tcpCongestion",
            });
        }
        if tcp
            && self.tcp_user_timeout > 0
            && !cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "fuchsia",
                target_os = "cygwin"
            ))
        {
            return Err(SocketError::UnsupportedOption {
                option: "tcpUserTimeout",
            });
        }
        Ok(())
    }

    /// Derives the Hray outbound keepalive policy (default 120s/60s).
    pub fn dial_keepalive(&self) -> Result<TcpKeepAliveConfig, TcpKeepAliveError> {
        crate::keepalive::hray_tcp_keepalive(
            Some(self.tcp_keepalive_idle),
            Some(self.tcp_keepalive_interval),
        )
    }

    pub(crate) fn apply_inbound(
        &self,
        socket: &SockRef<'_>,
        network: Network,
        is_ipv6: bool,
        explicit_keepalive: Option<TcpKeepAliveConfig>,
    ) -> io::Result<()> {
        if self.mark != 0 {
            // Go logs and continues when a non-bind socket option fails.
            let _ = set_mark(socket, self.mark);
        }
        if network == Network::Tcp {
            if let Some(keepalive) = explicit_keepalive {
                keepalive.apply(socket)?;
            } else if self.tcp_keepalive_idle != 0 || self.tcp_keepalive_interval != 0 {
                let _ = apply_sockopt_keepalive(
                    socket,
                    self.tcp_keepalive_idle,
                    self.tcp_keepalive_interval,
                );
            } else {
                // Preserve the existing XRustCore default (enabled 120s/60s)
                // for listeners without explicit keepalive options.
                TcpKeepAliveConfig::default().apply(socket)?;
            }
            if let Some(congestion) = self.tcp_congestion.as_deref().filter(|s| !s.is_empty()) {
                let _ = set_congestion(socket, congestion);
            }
            if self.tcp_user_timeout > 0 {
                let _ = set_user_timeout(socket, self.tcp_user_timeout);
            }
            if self.tcp_max_seg > 0 {
                let _ = set_max_seg(socket, self.tcp_max_seg);
            }
        }
        if self.tproxy.is_enabled() {
            let _ = set_transparent(socket, is_ipv6);
        }
        if self.receive_original_destination && network == Network::Udp {
            let _ = set_receive_original_destination(socket);
        }
        Ok(())
    }

    pub(crate) fn apply_outbound(
        &self,
        socket: &SockRef<'_>,
        network: Network,
        is_ipv6: bool,
    ) -> io::Result<()> {
        if self.mark != 0 {
            // Go logs and continues; only BindError fails a dial.
            let _ = set_mark(socket, self.mark);
        }
        if let Some(interface) = self.interface.as_deref().filter(|name| !name.is_empty()) {
            bind_interface(socket, interface, is_ipv6).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("failed to bind to interface {interface:?}: {error}"),
                )
            })?;
        }
        if network == Network::Tcp {
            let tfo = self.tfo_value();
            if tfo >= 0 {
                let _ = set_fastopen_connect(socket, tfo > 0);
            }
            if let Some(congestion) = self.tcp_congestion.as_deref().filter(|s| !s.is_empty()) {
                let _ = set_congestion(socket, congestion);
            }
            if self.tcp_user_timeout > 0 {
                let _ = set_user_timeout(socket, self.tcp_user_timeout);
            }
            if self.tcp_max_seg > 0 {
                let _ = set_max_seg(socket, self.tcp_max_seg);
            }
        }
        if self.tproxy.is_enabled() {
            let _ = set_transparent(socket, is_ipv6);
        }
        Ok(())
    }
}

fn apply_sockopt_keepalive(socket: &SockRef<'_>, idle: i32, interval: i32) -> io::Result<()> {
    if idle < 0 || interval < 0 {
        return socket.set_keepalive(false);
    }
    if idle == 0 && interval == 0 {
        return TcpKeepAliveConfig::default().apply(socket);
    }
    let mut params = socket2::TcpKeepalive::new();
    if idle > 0 {
        params = params.with_time(Duration::from_secs(idle as u64));
    }
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "emscripten",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "visionos",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "cygwin",
        target_os = "nuttx",
        all(target_os = "wasi", not(target_env = "p1")),
    ))]
    if interval > 0 {
        params = params.with_interval(Duration::from_secs(interval as u64));
    }
    let _ = interval;
    socket.set_tcp_keepalive(&params)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_mark(socket: &SockRef<'_>, mark: u32) -> io::Result<()> {
    socket.set_mark(mark)
}

#[cfg(target_os = "freebsd")]
fn set_mark(socket: &SockRef<'_>, mark: u32) -> io::Result<()> {
    nix::sys::socket::setsockopt(&**socket, nix::sys::socket::sockopt::UserCookie, &mark)
        .map_err(io::Error::from)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
fn set_mark(_socket: &SockRef<'_>, _mark: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_MARK is not supported on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
fn bind_interface(socket: &SockRef<'_>, interface: &str, _is_ipv6: bool) -> io::Result<()> {
    socket.bind_device(Some(interface.as_bytes()))
}

#[cfg(target_os = "macos")]
pub(crate) fn bind_interface(
    socket: &SockRef<'_>,
    interface: &str,
    is_ipv6: bool,
) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(interface)?;
    let index = std::num::NonZeroU32::new(index);
    if is_ipv6 {
        socket.bind_device_by_index_v6(index)
    } else {
        socket.bind_device_by_index_v4(index)
    }
}

#[cfg(windows)]
pub(crate) use windows::bind_interface;
#[cfg(windows)]
use windows::set_max_seg;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use socket2::{SockRef, Type};
    use std::{io, os::windows::io::AsRawSocket};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex},
        Networking::WinSock::*,
    };

    fn set(socket: &SockRef<'_>, level: i32, option: i32, value: u32) -> io::Result<()> {
        // SAFETY: the borrowed socket and four-byte option live through setsockopt.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                option,
                (&raw const value).cast(),
                4,
            )
        } == SOCKET_ERROR
        {
            // SAFETY: WSAGetLastError reads this thread's most recent Winsock error.
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }

    pub(super) fn set_max_seg(socket: &SockRef<'_>, mss: i32) -> io::Result<()> {
        set(socket, IPPROTO_TCP, TCP_MAXSEG, mss as u32)
    }

    pub(crate) fn bind_interface(
        socket: &SockRef<'_>,
        interface: &str,
        ipv6: bool,
    ) -> io::Result<()> {
        if interface.contains('\0') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let alias: Vec<u16> = interface.encode_utf16().chain([0]).collect();
        let mut luid = Default::default();
        let mut index = 0;
        // SAFETY: alias is NUL-terminated, both outputs are writable, and the
        // second call consumes the LUID only after successful conversion.
        unsafe {
            let status = ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid);
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let status = ConvertInterfaceLuidToIndex(&luid, &mut index);
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
        }
        let udp = socket.r#type()? == Type::DGRAM;
        if ipv6 {
            set(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index)?;
            if !udp {
                return Ok(());
            }
            socket.set_multicast_if_v6(index)?;
            if socket.only_v6()? {
                return Ok(());
            }
        }
        // Unlike IPv6, both IPv4 socket options expect a network-order index.
        set(socket, IPPROTO_IP, IP_UNICAST_IF, index.to_be())?;
        if udp {
            set(socket, IPPROTO_IP, IP_MULTICAST_IF, index.to_be())?;
        }
        Ok(())
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "fuchsia",
    target_os = "macos"
)))]
fn bind_interface(_socket: &SockRef<'_>, interface: &str, _is_ipv6: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("binding to interface {interface:?} is not supported on this platform"),
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_fastopen_connect(socket: &SockRef<'_>, enabled: bool) -> io::Result<()> {
    nix::sys::socket::setsockopt(
        &**socket,
        nix::sys::socket::sockopt::TcpFastOpenConnect,
        &enabled,
    )
    .map_err(io::Error::from)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_fastopen_connect(_socket: &SockRef<'_>, _enabled: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP_FASTOPEN_CONNECT is not supported on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn set_congestion(socket: &SockRef<'_>, congestion: &str) -> io::Result<()> {
    socket.set_tcp_congestion(congestion.as_bytes())
}

#[cfg(target_os = "android")]
fn set_congestion(socket: &SockRef<'_>, congestion: &str) -> io::Result<()> {
    rustix::net::sockopt::set_tcp_congestion(&**socket, congestion).map_err(io::Error::from)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
fn set_congestion(_socket: &SockRef<'_>, _congestion: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP_CONGESTION is not supported on this platform",
    ))
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "fuchsia",
    target_os = "cygwin"
))]
fn set_user_timeout(socket: &SockRef<'_>, timeout_ms: i32) -> io::Result<()> {
    socket.set_tcp_user_timeout(Some(Duration::from_millis(timeout_ms as u64)))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "fuchsia",
    target_os = "cygwin"
)))]
fn set_user_timeout(_socket: &SockRef<'_>, _timeout_ms: i32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP_USER_TIMEOUT is not supported on this platform",
    ))
}

#[cfg(not(any(windows, target_os = "redox", target_os = "wasi")))]
fn set_max_seg(socket: &SockRef<'_>, mss: i32) -> io::Result<()> {
    socket.set_tcp_mss(mss as u32)
}

#[cfg(any(target_os = "redox", target_os = "wasi"))]
fn set_max_seg(_socket: &SockRef<'_>, _mss: i32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP_MAXSEG is not supported on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_transparent(socket: &SockRef<'_>, is_ipv6: bool) -> io::Result<()> {
    socket.set_ip_transparent_v4(true)?;
    if is_ipv6 {
        socket.set_ip_transparent_v6(true)?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_transparent(_socket: &SockRef<'_>, _is_ipv6: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "transparent proxying is not supported on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_receive_original_destination(socket: &SockRef<'_>) -> io::Result<()> {
    let v4 =
        nix::sys::socket::setsockopt(&**socket, nix::sys::socket::sockopt::Ipv4OrigDstAddr, &true);
    #[cfg(target_env = "uclibc")]
    return v4.map_err(io::Error::from);
    #[cfg(not(target_env = "uclibc"))]
    let v6 =
        nix::sys::socket::setsockopt(&**socket, nix::sys::socket::sockopt::Ipv6OrigDstAddr, &true);
    #[cfg(not(target_env = "uclibc"))]
    match (v4, v6) {
        (Ok(()), _) | (_, Ok(())) => Ok(()),
        (Err(error), _) => Err(io::Error::from(error)),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_receive_original_destination(_socket: &SockRef<'_>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IP_RECVORIGDSTADDR is not supported on this platform",
    ))
}

/// Reads the original destination recorded by a transparent listener.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn tcp_original_destination(
    stream: &tokio::net::TcpStream,
    mode: TproxyMode,
) -> Option<Destination> {
    match mode {
        TproxyMode::Off => None,
        TproxyMode::Tproxy => {
            let local = stream.local_addr().ok()?;
            Some(ip_destination(local))
        }
        TproxyMode::Redirect => {
            let local = stream.local_addr().ok()?;
            let peer = stream.peer_addr().ok()?;
            let socket = SockRef::from(stream);
            let original = if peer.ip().to_canonical().is_ipv4() {
                socket.original_dst_v4().ok()?.as_socket()?
            } else {
                socket.original_dst_v6().ok()?.as_socket()?
            };
            if original == local {
                return None;
            }
            Some(ip_destination(original))
        }
    }
}

/// Non-Linux placeholder: no original destination is available.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn tcp_original_destination(
    _stream: &tokio::net::TcpStream,
    _mode: TproxyMode,
) -> Option<Destination> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn ip_destination(address: SocketAddr) -> Destination {
    Destination {
        network: Network::Tcp,
        address: address.ip().to_canonical().into(),
        port: crate::Port::new(address.port()),
    }
}

/// One UDP datagram with the original destination from a control message.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn recv_udp_with_original(
    socket: &tokio::net::UdpSocket,
    out: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<Destination>)> {
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{
        ControlMessageOwned, MsgFlags, SockaddrIn, SockaddrIn6, SockaddrStorage, recvmsg,
    };
    use tokio::io::Interest;

    #[repr(align(16))]
    struct AlignedCmsg([u8; 512]);
    let mut cmsg = AlignedCmsg([0; 512]);
    loop {
        socket.readable().await?;
        let result = socket.try_io(Interest::READABLE, || {
            let mut iov = [io::IoSliceMut::new(&mut *out)];
            let message = recvmsg::<SockaddrStorage>(
                socket.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg.0),
                MsgFlags::MSG_DONTWAIT,
            )
            .map_err(io::Error::from)?;
            let peer = message
                .address
                .as_ref()
                .and_then(|address| {
                    if let Some(v4) = address.as_sockaddr_in() {
                        return Some(SocketAddr::V4((*v4).into()));
                    }
                    if let Some(v6) = address.as_sockaddr_in6() {
                        return Some(SocketAddr::V6((*v6).into()));
                    }
                    None
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "UDP recvmsg has no sender address",
                    )
                })?;
            let mut original = None;
            if let Ok(cmsgs) = message.cmsgs() {
                for message in cmsgs {
                    match message {
                        ControlMessageOwned::Ipv4OrigDstAddr(sin) => {
                            let address: std::net::SocketAddrV4 = SockaddrIn::from(sin).into();
                            let mut destination = ip_destination(SocketAddr::V4(address));
                            destination.network = Network::Udp;
                            original = Some(destination);
                            break;
                        }
                        ControlMessageOwned::Ipv6OrigDstAddr(sin6) => {
                            let address: std::net::SocketAddrV6 = SockaddrIn6::from(sin6).into();
                            let mut destination = ip_destination(SocketAddr::V6(address));
                            destination.network = Network::Udp;
                            original = Some(destination);
                            break;
                        }
                        _ => {}
                    }
                }
            }
            Ok((message.bytes, peer, original))
        });
        match result {
            Ok(value) => return Ok(value),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Fallback without original-destination control messages.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn recv_udp_with_original(
    socket: &tokio::net::UdpSocket,
    out: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<Destination>)> {
    let (size, peer) = socket.recv_from(out).await?;
    Ok((size, peer, None))
}

/// Binds a transparent UDP socket at `address` (Go dokodemo `FakeUDP`).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn bind_transparent_udp(
    address: SocketAddr,
    mark: u32,
) -> io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    socket.set_nonblocking(true)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris")))]
    socket.set_reuse_port(true)?;
    {
        let reference = SockRef::from(&socket);
        if mark != 0 {
            set_mark(&reference, mark)?;
        }
        set_transparent(&reference, address.is_ipv6())?;
    }
    socket.bind(&address.into())?;
    tokio::net::UdpSocket::from_std(socket.into())
}

/// Non-Linux fallback.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn bind_transparent_udp(
    _address: SocketAddr,
    _mark: u32,
) -> io::Result<tokio::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "transparent UDP sockets are not supported on this platform",
    ))
}
