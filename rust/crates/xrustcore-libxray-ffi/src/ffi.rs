//! Narrow C ABI boundary for the Go-compatible `CGoInvoke`/`CGoFree` exports.
#![allow(unsafe_code)]

use std::{
    ffi::{CStr, CString, c_char},
    ptr,
};

/// C ABI `CGoInvoke` compatibility export. The caller owns the returned
/// string and must release it with [`CGoFree`].
///
/// # Safety
///
/// `request_json` must be null or point to a readable NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CGoInvoke(request_json: *const c_char) -> *mut c_char {
    // C.GoString(nil) yields the empty string. Preserve the v3 error
    // envelope for malformed input rather than returning a null response.
    let response = if request_json.is_null() {
        xrustcore_libxray::invoke("")
    } else {
        // SAFETY: caller passes a NUL-terminated string per the C ABI contract.
        let request = unsafe { CStr::from_ptr(request_json) };
        xrustcore_libxray::invoke(&request.to_string_lossy())
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    fn call(request: *const c_char) -> String {
        // SAFETY: the tests pass only null or a live C string.
        let response = unsafe { CGoInvoke(request) };
        assert!(!response.is_null());
        // SAFETY: the response remains valid until CGoFree is called once.
        unsafe {
            let text = CStr::from_ptr(response).to_str().unwrap().to_owned();
            CGoFree(response);
            text
        }
    }

    #[test]
    fn returns_v3_json_envelopes_for_null_and_non_utf8_requests() {
        assert_eq!(XRustCoreLibXrayAPIVersion(), 3);
        assert_eq!(
            call(ptr::null()),
            r#"{"success":false,"data":null,"error":"unexpected end of JSON input"}"#
        );
        assert_eq!(
            call(c"{\"apiVersion\":3,\"method\":\"\xff\"}".as_ptr()),
            r#"{"success":false,"data":null,"error":"unknown method"}"#
        );
        assert_eq!(
            call(c"{\"apiVersion\":2,\"method\":\"xrayVersion\"}".as_ptr()),
            r#"{"success":false,"data":null,"error":"unsupported apiVersion"}"#
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inherited_fd_rejects_non_tun_sockets_without_taking_ownership() {
        use std::{os::fd::AsRawFd, os::unix::net::UnixDatagram};

        let (owner, peer) = UnixDatagram::pair().unwrap();
        let config = format!(
            r#"{{\"log\":{{\"loglevel\":\"none\"}},\"inbounds\":[{{\"tag\":\"tun\",\"protocol\":\"tun\",\"settings\":{{\"name\":\"xraytest\"}}}}],\"env\":{{\"XRAY_TUN_FD\":\"{}\"}}}}"#,
            owner.as_raw_fd()
        );
        let request = CString::new(format!(
            r#"{{"apiVersion":3,"method":"runXray","payload":{{"xrayJson":"{config}"}}}}"#
        ))
        .unwrap();
        let response = call(request.as_ptr());
        assert!(response.contains(r#""success":false"#), "{response}");
        assert!(response.contains("invalid xray.tun.fd"), "{response}");
        owner.send(b"still owned").unwrap();
        assert_eq!(peer.recv(&mut [0; 32]).unwrap(), 11);
    }
}
