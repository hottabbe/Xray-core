//! Narrow C ABI and raw file-descriptor boundary.
//!
//! This is the only module (together with `jni_bridge`) permitted to contain
//! `unsafe`. It owns three operations:
//!
//! * exporting the C `CGoInvoke`/`CGoFree` compatibility entry points;
//! * duplicating an Android `VpnService` TUN descriptor with
//!   `F_DUPFD_CLOEXEC` after enabling non-blocking mode (Go `AndroidTun.NewTun`);
//! * installing the duplicated-descriptor provider into `xrustcore-libxray`.
#![allow(unsafe_code)]

use std::{
    ffi::{CStr, CString, c_char},
    os::fd::{FromRawFd, OwnedFd},
    ptr,
    sync::{Arc, Once},
};

use xrustcore_libxray::{TunFdProvider, set_tun_fd_provider};

struct UnixFdProvider;

impl TunFdProvider for UnixFdProvider {
    fn duplicate_tun_fd(&self, raw_fd: i32) -> Result<OwnedFd, String> {
        if raw_fd < 3 {
            return Err(format!("xray.tun.fd must be >= 3 (got {raw_fd})"));
        }
        duplicate_tun_fd(raw_fd)
    }
}

#[cfg(unix)]
fn duplicate_tun_fd(raw_fd: i32) -> Result<OwnedFd, String> {
    // Go AndroidTun.NewTun: SetNonblock(fd, true), then
    // FcntlInt(fd, F_DUPFD_CLOEXEC, 0). The original descriptor stays owned by
    // the Android VpnService; only the duplicate is owned by XRustCore.
    let current_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if current_flags < 0 {
        return Err(format!(
            "xray.tun.fd: fcntl(F_GETFL) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let set_result =
        unsafe { libc::fcntl(raw_fd, libc::F_SETFL, current_flags | libc::O_NONBLOCK) };
    if set_result < 0 {
        return Err(format!(
            "xray.tun.fd: fcntl(F_SETFL, O_NONBLOCK) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let duplicate = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(format!(
            "xray.tun.fd: fcntl(F_DUPFD_CLOEXEC) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: fcntl just returned a new, owned, non-negative descriptor with
    // close-on-exec set. Ownership moves exclusively into OwnedFd.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

#[cfg(not(unix))]
fn duplicate_tun_fd(_raw_fd: i32) -> Result<OwnedFd, String> {
    Err("xray.tun.fd is only supported on Unix/Android".into())
}

/// Installs the TUN-descriptor provider once. Called from `JNI_OnLoad` and
/// every C entry point before xrustcore-libxray can start a TUN inbound.
pub(crate) fn install_tun_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| set_tun_fd_provider(Some(Arc::new(UnixFdProvider))));
}

/// C ABI `CGoInvoke` compatibility export. The caller owns the returned
/// string and must release it with [`CGoFree`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CGoInvoke(request_json: *const c_char) -> *mut c_char {
    install_tun_provider();
    if request_json.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: caller passes a NUL-terminated string per the C ABI contract.
    let request = unsafe { CStr::from_ptr(request_json) };
    let Ok(request) = request.to_str() else {
        return ptr::null_mut();
    };
    let response = xrustcore_libxray::invoke(request);
    match CString::new(response) {
        Ok(response) => response.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Releases a string returned by [`CGoInvoke`].
///
/// # Safety
///
/// `value` must be null or a pointer previously returned by [`CGoInvoke`]
/// and not yet released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CGoFree(value: *mut c_char) {
    if value.is_null() {
        return;
    }
    // SAFETY: CGoInvoke created this pointer with CString::into_raw; the
    // caller transfers ownership back exactly once.
    drop(unsafe { CString::from_raw(value) });
}

/// Returns the numeric libXray API version for C consumers.
#[unsafe(no_mangle)]
pub extern "C" fn XRustCoreLibXrayAPIVersion() -> i32 {
    xrustcore_libxray::API_VERSION
}
