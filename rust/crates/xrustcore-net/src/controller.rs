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

use crate::Network;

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
) -> io::Result<()> {
    // Clone the Arc and release the lock before invoking user code so a
    // controller that updates the hook cannot deadlock.
    if let Some(controller) = controller(slot)
        && !controller(fd, network, address)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket protection failed",
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn check_dialer(fd: RawFd, network: Network, address: SocketAddr) -> io::Result<()> {
    run_controller(&DIALER_CONTROLLER, fd, network, address)
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub(crate) fn check_dialer(_fd: i32, _network: Network, _address: SocketAddr) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn check_listener(fd: RawFd, network: Network, address: SocketAddr) -> io::Result<()> {
    run_controller(&LISTENER_CONTROLLER, fd, network, address)
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub(crate) fn check_listener(_fd: i32, _network: Network, _address: SocketAddr) -> io::Result<()> {
    Ok(())
}
