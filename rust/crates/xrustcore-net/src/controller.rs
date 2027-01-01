//! Process-wide hooks invoked on newly created TCP and UDP sockets.
//!
//! Both hooks are installed by embedders (for example libXray on Android) so
//! sockets can be protected before they are connected, bound or put into
//! listening state. The callbacks receive the raw file descriptor, transport
//! network and resolved target or local bind address.

use std::{
    io,
    net::SocketAddr,
    sync::{Arc, RwLock},
};

#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(not(unix))]
type RawFd = i32;

#[cfg(unix)]
use crate::diagnostics::{clear_socket_protect_failure, take_socket_protect_failure};
use crate::{DialDiagnostics, Network};

/// Callback invoked for every new TCP/UDP socket before connect/bind/listen.
///
/// Arguments are the socket's raw file descriptor, the transport network, and
/// the resolved remote target for dials or local bind address for listeners.
/// Returning `false` aborts the operation with a permission error and closes
/// the socket.
pub type SocketController = Arc<dyn Fn(RawFd, Network, SocketAddr) -> bool + Send + Sync>;

static DIALER_CONTROLLER: RwLock<Option<SocketController>> = RwLock::new(None);
static LISTENER_CONTROLLER: RwLock<Option<SocketController>> = RwLock::new(None);

/// Installs or clears the process-wide dialer socket controller.
pub fn set_dialer_controller(controller: Option<SocketController>) {
    *DIALER_CONTROLLER
        .write()
        .unwrap_or_else(|poison| poison.into_inner()) = controller;
}

/// Installs or clears the process-wide listener socket controller.
pub fn set_listener_controller(controller: Option<SocketController>) {
    *LISTENER_CONTROLLER
        .write()
        .unwrap_or_else(|poison| poison.into_inner()) = controller;
}

#[cfg(unix)]
fn controller(slot: &RwLock<Option<SocketController>>) -> Option<SocketController> {
    slot.read()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone()
}

#[cfg(unix)]
fn run_controller(
    slot: &RwLock<Option<SocketController>>,
    fd: RawFd,
    network: Network,
    address: SocketAddr,
    diagnostics: Option<&DialDiagnostics>,
) -> io::Result<()> {
    // Clone the Arc and release the lock before invoking user code so a
    // controller that updates the hook cannot deadlock.
    clear_socket_protect_failure();
    let Some(controller) = controller(slot) else {
        if let Some(diagnostics) = diagnostics {
            diagnostics.emit("protect", "skipped", "called=false reason=no_controller");
        }
        return Ok(());
    };
    if let Some(diagnostics) = diagnostics {
        diagnostics.emit("protect", "start", &format!("fd={fd} network={network}"));
    }
    let allowed = controller(fd, network, address);
    let failure = take_socket_protect_failure();
    if allowed {
        if let Some(diagnostics) = diagnostics {
            diagnostics.emit(
                "protect",
                "done",
                &format!("called=true result=true fd={fd} network={network}"),
            );
        }
        Ok(())
    } else {
        let reason = failure.unwrap_or("false");
        if let Some(diagnostics) = diagnostics {
            diagnostics.emit(
                "protect",
                "done",
                &format!("called=true result=false reason={reason} fd={fd} network={network}"),
            );
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket protection failed",
        ))
    }
}

#[cfg(unix)]
pub(crate) fn check_dialer(
    fd: RawFd,
    network: Network,
    address: SocketAddr,
    diagnostics: Option<&DialDiagnostics>,
) -> io::Result<()> {
    run_controller(&DIALER_CONTROLLER, fd, network, address, diagnostics)
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub(crate) fn check_dialer(
    _fd: i32,
    _network: Network,
    _address: SocketAddr,
    _diagnostics: Option<&DialDiagnostics>,
) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn check_listener(fd: RawFd, network: Network, address: SocketAddr) -> io::Result<()> {
    run_controller(&LISTENER_CONTROLLER, fd, network, address, None)
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub(crate) fn check_listener(_fd: i32, _network: Network, _address: SocketAddr) -> io::Result<()> {
    Ok(())
}
