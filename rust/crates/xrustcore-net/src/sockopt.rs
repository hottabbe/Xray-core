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

enum CustomValue<'a> {
    Int(i32),
    Str(&'a str),
}

impl CustomSockopt {
    fn parse(&self) -> Result<(i32, i32, CustomValue<'_>), SocketError> {
        let invalid = |reason| SocketError::InvalidOption {
            option: "customSockopt",
            reason,
        };
        let number = |field, text: &str| {
            // Go's Atoi uses a signed machine-sized int; setsockopt takes
            // C ints. Reject parse errors rather than silently using zero.
            text.parse::<isize>()
                .map(|value| value as i32)
                .map_err(|error| invalid(format!("invalid {field} {text:?}: {error}")))
        };
        if self.opt.is_empty() {
            return Err(invalid("No opt!".into()));
        }
        let opt = number("opt", &self.opt)?;
        let level = if self.level.is_empty() {
            6 // IPPROTO_TCP
        } else {
            number("level", &self.level)?
        };
        let value = match self.kind.as_str() {
            "int" => CustomValue::Int(number("value", &self.value)?),
            "str" if cfg!(windows) => {
                return Err(SocketError::UnsupportedOption {
                    option: "customSockopt",
                });
            }
            "str" => CustomValue::Str(&self.value),
            kind => return Err(invalid(format!("unknown CustomSockopt type: {kind}"))),
        };
        Ok((level, opt, value))
    }
}

const SUPPORTS_FASTOPEN: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    windows
));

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
    /// A positive `TCP_WINDOW_CLAMP` on Linux/Android (bytes).
    pub tcp_window_clamp: i32,
    pub tcp_user_timeout: i32,
    pub tcp_max_seg: i32,
    pub tcp_mptcp: bool,
    /// Socket options applied in order. Entries for other systems or socket
    /// families are ignored.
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

    fn applicable_custom<'a>(
        &'a self,
        network: &'a str,
    ) -> impl Iterator<Item = &'a CustomSockopt> {
        // Go only interprets custom options in these IP socket callbacks.
        let supported = cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        )) && network != "unix";
        let current = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            std::env::consts::OS
        };
        self.custom_sockopt.iter().filter(move |custom| {
            supported
                && (custom.system.is_empty() || custom.system == current)
                && network.starts_with(&custom.network)
        })
    }

    /// Whether any family-independent custom option applies on this target.
    pub fn has_applicable_custom_sockopt(&self, network: Network) -> bool {
        self.applicable_custom(network.as_str()).next().is_some()
    }

    fn validate_custom(&self, network: &str) -> Result<(), SocketError> {
        for custom in self.applicable_custom(network) {
            custom.parse()?;
        }
        Ok(())
    }

    pub(crate) fn validate_custom_family(
        &self,
        network: Network,
        is_ipv6: bool,
    ) -> Result<(), SocketError> {
        self.validate_custom(socket_network(network, is_ipv6))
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
        if tcp
            && !SUPPORTS_FASTOPEN
            && (listener && self.tfo_value() > 0 || outbound && self.tfo_value() >= 0)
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
        // The default and explicit override are XRustCore listener policies.
        if network == Network::Tcp {
            if let Some(keepalive) = explicit_keepalive {
                keepalive.apply(socket)?;
            } else if self.tcp_keepalive_idle == 0 && self.tcp_keepalive_interval == 0 {
                TcpKeepAliveConfig::default().apply(socket)?;
            }
        }
        if let Err(error) =
            self.apply_inbound_options(socket, network, is_ipv6, explicit_keepalive.is_none())
        {
            tracing::info!(%error, "failed to apply incoming socket options");
        }
        Ok(())
    }

    fn apply_inbound_options(
        &self,
        socket: &SockRef<'_>,
        network: Network,
        is_ipv6: bool,
        use_configured_keepalive: bool,
    ) -> io::Result<()> {
        if self.mark != 0 {
            set_mark(socket, self.mark)?;
        }
        if network == Network::Tcp {
            set_fastopen(socket, self.tfo_value(), true)?;
            if use_configured_keepalive
                && (self.tcp_keepalive_idle != 0 || self.tcp_keepalive_interval != 0)
            {
                apply_sockopt_keepalive(
                    socket,
                    self.tcp_keepalive_idle,
                    self.tcp_keepalive_interval,
                )?;
            }
            self.apply_tcp_options(socket)?;
        }
        self.apply_custom(socket, network, is_ipv6)?;
        if self.tproxy.is_enabled() {
            set_transparent(socket, is_ipv6)?;
        }
        if self.receive_original_destination && network == Network::Udp {
            set_receive_original_destination(socket)?;
        }
        Ok(())
    }

    pub(crate) fn apply_outbound(
        &self,
        socket: &SockRef<'_>,
        network: Network,
        is_ipv6: bool,
    ) -> io::Result<()> {
        match self.apply_outbound_options(socket, network, is_ipv6) {
            Ok(()) => Ok(()),
            Err(OutboundOptionError::Bind(error)) => Err(error),
            Err(OutboundOptionError::Set(error)) => {
                tracing::info!(%error, "failed to apply outgoing socket options");
                Ok(())
            }
        }
    }

    fn apply_outbound_options(
        &self,
        socket: &SockRef<'_>,
        network: Network,
        is_ipv6: bool,
    ) -> Result<(), OutboundOptionError> {
        if self.mark != 0 {
            set_mark(socket, self.mark)?;
        }
        let tcp = network == Network::Tcp;
        if cfg!(target_os = "macos") && tcp {
            set_fastopen(socket, self.tfo_value(), false)?;
        }
        if let Some(interface) = self.interface.as_deref().filter(|name| !name.is_empty()) {
            bind_interface(socket, interface, is_ipv6).map_err(|error| {
                OutboundOptionError::Bind(io::Error::new(
                    error.kind(),
                    format!("failed to bind to interface {interface:?}: {error}"),
                ))
            })?;
        }
        if tcp {
            if !cfg!(target_os = "macos") {
                set_fastopen(socket, self.tfo_value(), false)?;
            }
            self.apply_tcp_options(socket)?;
        }
        self.apply_custom(socket, network, is_ipv6)?;
        if self.tproxy.is_enabled() {
            set_transparent(socket, is_ipv6)?;
        }
        Ok(())
    }

    fn apply_tcp_options(&self, socket: &SockRef<'_>) -> io::Result<()> {
        if let Some(congestion) = self.tcp_congestion.as_deref().filter(|s| !s.is_empty()) {
            set_congestion(socket, congestion)?;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.tcp_window_clamp > 0 {
            set_tcp_int(socket, nix::libc::TCP_WINDOW_CLAMP, self.tcp_window_clamp).map_err(
                |error| io::Error::other(format!("failed to set TCP_WINDOW_CLAMP: {error}")),
            )?;
        }
        if self.tcp_user_timeout > 0 {
            set_user_timeout(socket, self.tcp_user_timeout)?;
        }
        if self.tcp_max_seg > 0 {
            set_max_seg(socket, self.tcp_max_seg)?;
        }
        Ok(())
    }

    fn apply_custom(
        &self,
        socket: &SockRef<'_>,
        network: Network,
        is_ipv6: bool,
    ) -> io::Result<()> {
        for custom in self.applicable_custom(socket_network(network, is_ipv6)) {
            let (level, opt, value) = custom.parse().map_err(io::Error::other)?;
            let result = match value {
                CustomValue::Int(value) => set_raw_option(socket, level, opt, &value.to_ne_bytes()),
                // Go's SetsockoptString passes the exact bytes, without a NUL terminator.
                CustomValue::Str(value) => set_raw_option(socket, level, opt, value.as_bytes()),
            };
            result.map_err(|error| {
                io::Error::other(format!(
                    "failed to set customSockopt level {level} opt {opt}: {error}"
                ))
            })?;
        }
        Ok(())
    }
}

enum OutboundOptionError {
    Bind(io::Error),
    Set(io::Error),
}

impl From<io::Error> for OutboundOptionError {
    fn from(error: io::Error) -> Self {
        Self::Set(error)
    }
}

fn socket_network(network: Network, is_ipv6: bool) -> &'static str {
    match (network, is_ipv6) {
        (Network::Tcp, false) => "tcp4",
        (Network::Tcp, true) => "tcp6",
        (Network::Udp, false) => "udp4",
        (Network::Udp, true) => "udp6",
        (Network::Unix, _) => "unix",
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
use windows::{set_max_seg, set_raw_option};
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
        set_raw_option(socket, level, option, &value.to_ne_bytes())
    }

    pub(super) fn set_raw_option(
        socket: &SockRef<'_>,
        level: i32,
        option: i32,
        value: &[u8],
    ) -> io::Result<()> {
        let len = i32::try_from(value.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: the socket is borrowed and Winsock reads at most len bytes
        // from the live option buffer during this synchronous call.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                option,
                value.as_ptr(),
                len,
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

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
))]
#[allow(unsafe_code)]
fn set_raw_option(socket: &SockRef<'_>, level: i32, option: i32, value: &[u8]) -> io::Result<()> {
    use nix::libc;
    use std::{os::fd::AsRawFd, ptr};

    let len = libc::socklen_t::try_from(value.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let data = if value.is_empty() {
        ptr::null()
    } else {
        value.as_ptr().cast()
    };
    // SAFETY: the descriptor stays borrowed during the call, and data points
    // to len initialized bytes (or is null when len is zero). The kernel copies the buffer.
    if unsafe { libc::setsockopt(socket.as_raw_fd(), level, option, data, len) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
fn set_raw_option(
    _socket: &SockRef<'_>,
    _level: i32,
    _option: i32,
    _value: &[u8],
) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn set_tcp_int(socket: &SockRef<'_>, option: i32, value: i32) -> io::Result<()> {
    #[cfg(unix)]
    use nix::libc::IPPROTO_TCP;
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::IPPROTO_TCP;

    set_raw_option(socket, IPPROTO_TCP, option, &value.to_ne_bytes())
}

fn set_fastopen(socket: &SockRef<'_>, tfo: i32, listener: bool) -> io::Result<()> {
    if tfo < 0 {
        return Ok(());
    }
    set_fastopen_value(socket, tfo, listener)
        .map_err(|error| io::Error::other(format!("failed to set TCP_FASTOPEN: {error}")))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_fastopen_value(socket: &SockRef<'_>, tfo: i32, listener: bool) -> io::Result<()> {
    if listener {
        return set_tcp_int(socket, nix::libc::TCP_FASTOPEN, tfo);
    }
    nix::sys::socket::setsockopt(
        &**socket,
        nix::sys::socket::sockopt::TcpFastOpenConnect,
        &(tfo > 0),
    )
    .map_err(io::Error::from)
}

#[cfg(target_os = "macos")]
fn set_fastopen_value(socket: &SockRef<'_>, tfo: i32, listener: bool) -> io::Result<()> {
    const TCP_FASTOPEN_SERVER: i32 = 0x01;
    const TCP_FASTOPEN_CLIENT: i32 = 0x02;
    let value = match (tfo > 0, listener) {
        (false, _) => 0,
        (true, true) => TCP_FASTOPEN_SERVER,
        (true, false) => TCP_FASTOPEN_CLIENT,
    };
    set_tcp_int(socket, nix::libc::TCP_FASTOPEN, value)
}

#[cfg(target_os = "freebsd")]
fn set_fastopen_value(socket: &SockRef<'_>, tfo: i32, listener: bool) -> io::Result<()> {
    let value = if listener { tfo } else { i32::from(tfo > 0) };
    set_tcp_int(socket, nix::libc::TCP_FASTOPEN, value)
}

#[cfg(windows)]
fn set_fastopen_value(socket: &SockRef<'_>, tfo: i32, _listener: bool) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::TCP_FASTOPEN;

    set_tcp_int(socket, TCP_FASTOPEN, i32::from(tfo > 0))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
fn set_fastopen_value(_socket: &SockRef<'_>, _tfo: i32, _listener: bool) -> io::Result<()> {
    // Validation rejects unsupported enable requests. A negative inbound
    // setting can leave the fresh listener at its platform default.
    Ok(())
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

/// Go inbound.IsLocal checks exact interface addresses (not connected
/// prefixes or the whole of 127/8). Take a fresh snapshot in the caller's
/// network namespace, and fail open on enumeration errors as in Go.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn is_local_ip(ip: std::net::IpAddr) -> bool {
    let ip = ip.to_canonical();
    nix::ifaddrs::getifaddrs().is_ok_and(|addrs| {
        addrs.filter_map(|entry| entry.address).any(|addr| {
            addr.as_sockaddr_in().is_some_and(|v4| ip == v4.ip())
                || addr
                    .as_sockaddr_in6()
                    .is_some_and(|v6| ip == std::net::IpAddr::V6(v6.ip()).to_canonical())
        })
    })
}

/// Platforms without transparent listener support never capture a target.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn is_local_ip(ip: std::net::IpAddr) -> bool {
    ip.to_canonical().is_loopback()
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
            if ip_destination(original) == ip_destination(local) {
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

    // Leave room for both families' ORIGDSTADDR and PKTINFO, plus e.g.
    // timestamps enabled through custom sockopts. Never route a datagram
    // based on partial control data (or fall back to a rewrite for it).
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
            if message.flags.contains(MsgFlags::MSG_CTRUNC) {
                return Ok(None);
            }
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
            for message in message.cmsgs().map_err(io::Error::from)? {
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
            Ok(Some((message.bytes, peer, original)))
        });
        match result {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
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
