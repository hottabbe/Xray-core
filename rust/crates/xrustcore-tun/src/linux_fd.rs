//! Linux descriptor operations for externally created TUN queues.

#![allow(unsafe_code)]

use std::{
    ffi::CStr,
    io,
    os::fd::{FromRawFd, OwnedFd, RawFd},
};

use nix::{libc, net::if_::if_nametoindex};

use crate::InterfaceRef;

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

pub(super) fn interface(fd: RawFd, require_no_pi: bool) -> io::Result<InterfaceRef> {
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
    Ok(InterfaceRef {
        name: name.to_owned(),
        index: if_nametoindex(name)?,
    })
}
