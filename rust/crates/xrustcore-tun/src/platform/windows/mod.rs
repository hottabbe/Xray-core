//! Windows TUN resources. The adapter owns the session, interface settings
//! and dynamic WFP policy. The runtime owns the separate outbound monitor.
use crate::IpPrefix;
use std::{io, net::IpAddr, path::PathBuf};

#[allow(unsafe_code)]
mod dll;
#[allow(unsafe_code)]
mod ip;
#[allow(unsafe_code)]
mod monitor;
#[allow(unsafe_code)]
mod wfp;
#[allow(unsafe_code)]
mod wintun;

pub use ip::{network_control, physical_dns};
pub use wintun::{NativeTun, WindowsAdapter};

#[derive(Clone, Debug, Default)]
pub struct WindowsOptions {
    pub name: String,
    pub desc: String,
    pub guid: String,
    pub mtu: usize,
    pub addresses: Vec<IpPrefix>,
    pub routes: Vec<IpPrefix>,
    pub dns: Vec<IpAddr>,
    pub leaks: Vec<String>,
    /// Absolute path to a trusted Wintun DLL. Otherwise search next to
    /// the executable and in System32, never the current directory.
    pub dll: Option<PathBuf>,
}

fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn wide(text: &str) -> io::Result<Vec<u16>> {
    if text.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(text.encode_utf16().chain([0]).collect())
}
